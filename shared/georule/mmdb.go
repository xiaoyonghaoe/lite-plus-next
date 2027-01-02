package georule

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const (
	// MaxMMDBFileSize is the maximum allowed size (256 MiB) for MMDB files read from disk.
	MaxMMDBFileSize       = 256 << 20
	maxMMDBCollectionSize = 4096
	maxMMDBDecodeBudget   = 8192
	maxMMDBDecodeBytes    = 512 << 10
	maxMMDBRecursionDepth = 24
)

var mmdbMetadataMarker = []byte("\xab\xcd\xefMaxMind.com")

// mmdbReader is a shared zero-dependency pure-Go reader for MaxMind DB v2 files.
type mmdbReader struct {
	data             []byte
	nodeCount        uint32
	recordSize       uint32
	nodeByteSize     uint32
	ipVersion        uint16
	treeSize         uint64
	dataSectionStart uint64
	dataSectionEnd   uint64
}

// CountryMMDB is a zero-dependency pure-Go reader for MaxMind DB v2 Country.mmdb files.
type CountryMMDB struct {
	reader *mmdbReader
}

// ASNRecord holds a parsed Autonomous System Number and organization name.
type ASNRecord struct {
	Number uint32
	Org    string
}

// ASNMMDB is a zero-dependency pure-Go reader for MaxMind DB v2 ASN MMDB files.
type ASNMMDB struct {
	reader *mmdbReader
}

// OpenCountryMMDB loads a Country.mmdb file from disk.
func OpenCountryMMDB(path string) (*CountryMMDB, error) {
	b, err := openMMDBWithLimit(path, MaxMMDBFileSize)
	if err != nil {
		return nil, err
	}
	return ParseCountryMMDB(b)
}

// ParseCountryMMDB parses a raw MaxMind DB v2 byte slice as a Country database.
func ParseCountryMMDB(raw []byte) (*CountryMMDB, error) {
	r, err := parseMMDB(raw)
	if err != nil {
		return nil, err
	}
	return &CountryMMDB{reader: r}, nil
}

// OpenASNMMDB loads an ASN MMDB file from disk with regular-file and size checks.
func OpenASNMMDB(path string) (*ASNMMDB, error) {
	b, err := openMMDBWithLimit(path, MaxMMDBFileSize)
	if err != nil {
		return nil, err
	}
	return ParseASNMMDB(b)
}

// ParseASNMMDB parses a raw MaxMind DB v2 byte slice as an ASN database.
func ParseASNMMDB(raw []byte) (*ASNMMDB, error) {
	r, err := parseMMDB(raw)
	if err != nil {
		return nil, err
	}
	return &ASNMMDB{reader: r}, nil
}

func openMMDBWithLimit(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("mmdb: invalid max file size")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("mmdb: %q is not a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("mmdb: file size %d exceeds limit %d", info.Size(), maxBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("mmdb: file grew beyond limit %d while reading", maxBytes)
	}
	return b, nil
}

func parseMMDB(raw []byte) (*mmdbReader, error) {
	if len(raw) < 16 {
		return nil, errors.New("mmdb: file too short")
	}
	idx := bytes.LastIndex(raw, mmdbMetadataMarker)
	if idx < 0 {
		return nil, errors.New("mmdb: metadata marker not found")
	}
	metaStart := uint64(idx) + uint64(len(mmdbMetadataMarker))
	db := &mmdbReader{
		data:             raw,
		dataSectionStart: metaStart, // temporary base for metadata pointer resolution
		dataSectionEnd:   uint64(len(raw)),
	}
	budget := maxMMDBDecodeBudget
	byteBudget := maxMMDBDecodeBytes
	val, _, err := db.decodeValue(metaStart, 0, &budget, &byteBudget)
	if err != nil {
		return nil, fmt.Errorf("mmdb: decode metadata: %w", err)
	}
	meta, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("mmdb: metadata is not a map")
	}

	nodeCount, ok := asUint64(meta["node_count"])
	if !ok || nodeCount == 0 || nodeCount > math.MaxUint32 {
		return nil, errors.New("mmdb: invalid node_count")
	}
	recordSize, ok := asUint64(meta["record_size"])
	if !ok || (recordSize != 24 && recordSize != 28 && recordSize != 32) {
		return nil, fmt.Errorf("mmdb: unsupported record_size %v", meta["record_size"])
	}
	ipVer, ok := asUint64(meta["ip_version"])
	if !ok || (ipVer != 4 && ipVer != 6) {
		return nil, fmt.Errorf("mmdb: unsupported ip_version %v", meta["ip_version"])
	}

	nodeByteSize := uint32(recordSize * 2 / 8)
	if uint64(nodeByteSize) > math.MaxUint64/nodeCount {
		return nil, errors.New("mmdb: search tree size overflow")
	}
	treeSize := nodeCount * uint64(nodeByteSize)
	if treeSize > uint64(len(raw))-16 || uint64(idx) < treeSize+16 || metaStart <= treeSize+16 {
		return nil, errors.New("mmdb: truncated or overlapping search tree")
	}

	db.nodeCount = uint32(nodeCount)
	db.recordSize = uint32(recordSize)
	db.nodeByteSize = nodeByteSize
	db.ipVersion = uint16(ipVer)
	db.treeSize = treeSize
	db.dataSectionStart = treeSize + 16
	db.dataSectionEnd = uint64(idx)
	return db, nil
}

// LookupISO resolves an IP string (IPv4 or IPv6) to an uppercase 2-letter ISO country code (e.g. "US", "JP", "CN").
func (db *CountryMMDB) LookupISO(ipStr string) string {
	if db == nil || db.reader == nil {
		return ""
	}
	val, ok := db.reader.lookupIP(ipStr, func(v any) bool {
		return extractCountryISO(v) != ""
	})
	if !ok {
		return ""
	}
	return extractCountryISO(val)
}

// LookupASN resolves an IP string (IPv4 or IPv6) to its ASN record.
func (db *ASNMMDB) LookupASN(ipStr string) (ASNRecord, bool) {
	if db == nil || db.reader == nil {
		return ASNRecord{}, false
	}
	val, ok := db.reader.lookupIP(ipStr, func(v any) bool {
		_, valid := extractASNRecord(v)
		return valid
	})
	if !ok {
		return ASNRecord{}, false
	}
	return extractASNRecord(val)
}

func (db *mmdbReader) lookupIP(ipStr string, accept func(any) bool) (any, bool) {
	if db == nil {
		return nil, false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || addr.Zone() != "" {
		return nil, false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		v4 := addr.As4()
		if db.ipVersion == 4 {
			return db.lookupValue(v4[:])
		}
		// Standard MMDB v2 IPv6 tree stores IPv4 under ::/96 (96 leading zero bits).
		var v6 [16]byte
		copy(v6[12:], v4[:])
		if val, ok := db.lookupValue(v6[:]); ok && (accept == nil || accept(val)) {
			return val, true
		}
		// Fallback to IPv4-mapped ::ffff:0:0/96 for non-standard builders.
		v6[10] = 0xff
		v6[11] = 0xff
		return db.lookupValue(v6[:])
	}
	if db.ipVersion == 4 {
		return nil, false
	}
	v6 := addr.As16()
	return db.lookupValue(v6[:])
}

func (db *mmdbReader) lookupValue(ipBytes []byte) (any, bool) {
	var node uint32
	totalBits := len(ipBytes) * 8
	for i := 0; i < totalBits && node < db.nodeCount; i++ {
		bit := (ipBytes[i>>3] >> uint(7-(i&7))) & 1
		node = db.readNode(node, bit == 1)
	}
	// Reject not-found (node <= nodeCount) and targets inside the 16-byte zero separator.
	if node <= db.nodeCount || node-db.nodeCount < 16 {
		return nil, false
	}
	// Resolved offset = dataSectionStart + (node - nodeCount - 16) = treeSize + (node - nodeCount).
	offset := db.treeSize + uint64(node-db.nodeCount)
	if offset >= db.dataSectionEnd {
		return nil, false
	}
	budget := maxMMDBDecodeBudget
	byteBudget := maxMMDBDecodeBytes
	val, _, err := db.decodeValue(offset, 0, &budget, &byteBudget)
	if err != nil {
		return nil, false
	}
	return val, true
}

func (db *mmdbReader) readNode(node uint32, right bool) uint32 {
	off := uint64(node) * uint64(db.nodeByteSize)
	b := db.data[off : off+uint64(db.nodeByteSize)]
	switch db.recordSize {
	case 24:
		if !right {
			return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		}
		return uint32(b[3])<<16 | uint32(b[4])<<8 | uint32(b[5])
	case 28:
		if !right {
			return (uint32(b[3]&0xf0) << 20) | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		}
		return (uint32(b[3]&0x0f) << 24) | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
	case 32:
		if !right {
			return binary.BigEndian.Uint32(b[0:4])
		}
		return binary.BigEndian.Uint32(b[4:8])
	default:
		return db.nodeCount
	}
}

func (db *mmdbReader) decodeValue(offset uint64, depth int, budget *int, byteBudget *int) (any, uint64, error) {
	end := db.dataSectionEnd
	if end > uint64(len(db.data)) {
		end = uint64(len(db.data))
	}
	if depth > maxMMDBRecursionDepth || offset >= end {
		return nil, offset, errors.New("mmdb: out of bounds or recursion limit")
	}
	if budget != nil {
		if *budget <= 0 {
			return nil, offset, errors.New("mmdb: decode budget exceeded")
		}
		*budget--
	}
	ctrl := db.data[offset]
	offset++

	dataType := uint16(ctrl >> 5)
	// Pointer (type 1)
	if dataType == 1 {
		ptrSize := ((ctrl >> 3) & 0x03) + 1
		if uint64(ptrSize) > end-offset {
			return nil, offset, errors.New("mmdb: truncated pointer")
		}
		var ptr uint64
		switch ptrSize {
		case 1:
			ptr = uint64(ctrl&0x07)<<8 | uint64(db.data[offset])
		case 2:
			ptr = (uint64(ctrl&0x07)<<16 | uint64(db.data[offset])<<8 | uint64(db.data[offset+1])) + 2048
		case 3:
			ptr = (uint64(ctrl&0x07)<<24 | uint64(db.data[offset])<<16 | uint64(db.data[offset+1])<<8 | uint64(db.data[offset+2])) + 526336
		case 4:
			ptr = uint64(binary.BigEndian.Uint32(db.data[offset : offset+4]))
		}
		offset += uint64(ptrSize)
		if db.dataSectionStart > end || ptr > end-db.dataSectionStart {
			return nil, offset, errors.New("mmdb: pointer out of bounds")
		}
		val, _, err := db.decodeValue(db.dataSectionStart+ptr, depth+1, budget, byteBudget)
		return val, offset, err
	}

	// Extended type (type 0 -> next byte + 7)
	if dataType == 0 {
		if offset >= end {
			return nil, offset, errors.New("mmdb: truncated extended type")
		}
		ext := uint16(db.data[offset])
		if ext > 248 {
			return nil, offset, errors.New("mmdb: invalid extended type")
		}
		dataType = ext + 7
		offset++
	}

	size := uint64(ctrl & 0x1f)
	if dataType != 14 { // Boolean stores value in size bits directly
		switch size {
		case 29:
			if offset >= end {
				return nil, offset, errors.New("mmdb: truncated size29")
			}
			size = 29 + uint64(db.data[offset])
			offset++
		case 30:
			if 2 > end-offset {
				return nil, offset, errors.New("mmdb: truncated size30")
			}
			size = 285 + uint64(binary.BigEndian.Uint16(db.data[offset:offset+2]))
			offset += 2
		case 31:
			if 3 > end-offset {
				return nil, offset, errors.New("mmdb: truncated size31")
			}
			size = 65821 + (uint64(db.data[offset])<<16 | uint64(db.data[offset+1])<<8 | uint64(db.data[offset+2]))
			offset += 3
		}
	}

	remaining := end - offset
	switch dataType {
	case 2: // UTF-8 string
		if size > remaining {
			return nil, offset, errors.New("mmdb: truncated string")
		}
		if size > maxMMDBDecodeBytes {
			return nil, offset, errors.New("mmdb: string size exceeds limit")
		}
		if byteBudget != nil {
			if *byteBudget < 0 || size > uint64(*byteBudget) {
				return nil, offset, errors.New("mmdb: decode byte budget exceeded")
			}
			*byteBudget -= int(size)
		}
		s := string(db.data[offset : offset+size])
		return s, offset + size, nil
	case 3, 4, 8, 10, 15: // Double, Bytes, Int32, Uint128, Float (skip cleanly)
		if size > remaining {
			return nil, offset, errors.New("mmdb: truncated scalar")
		}
		return nil, offset + size, nil
	case 5, 6, 9: // Uint16, Uint32, Uint64
		if size > 8 || size > remaining {
			return nil, offset, errors.New("mmdb: truncated uint")
		}
		var v uint64
		for i := uint64(0); i < size; i++ {
			v = (v << 8) | uint64(db.data[offset+i])
		}
		return v, offset + size, nil
	case 7: // Map
		if size > maxMMDBCollectionSize {
			return nil, offset, errors.New("mmdb: map size exceeds limit")
		}
		capHint := size
		if capHint > remaining {
			capHint = remaining
		}
		m := make(map[string]any, capHint)
		for i := uint64(0); i < size; i++ {
			var k any
			var err error
			k, offset, err = db.decodeValue(offset, depth+1, budget, byteBudget)
			if err != nil {
				return nil, offset, err
			}
			var v any
			v, offset, err = db.decodeValue(offset, depth+1, budget, byteBudget)
			if err != nil {
				return nil, offset, err
			}
			if ks, ok := k.(string); ok {
				m[ks] = v
			}
		}
		return m, offset, nil
	case 11: // Array
		if size > maxMMDBCollectionSize {
			return nil, offset, errors.New("mmdb: array size exceeds limit")
		}
		capHint := size
		if capHint > remaining {
			capHint = remaining
		}
		arr := make([]any, 0, capHint)
		for i := uint64(0); i < size; i++ {
			var v any
			var err error
			v, offset, err = db.decodeValue(offset, depth+1, budget, byteBudget)
			if err != nil {
				return nil, offset, err
			}
			arr = append(arr, v)
		}
		return arr, offset, nil
	case 14: // Boolean
		return size != 0, offset, nil
	default:
		if size > remaining {
			return nil, offset, errors.New("mmdb: truncated unknown")
		}
		return nil, offset + size, nil
	}
}

func asUint64(v any) (uint64, bool) {
	u, ok := v.(uint64)
	return u, ok
}

func parseASNNumber(v any) (uint32, bool) {
	switch x := v.(type) {
	case uint64:
		if x == 0 || x > math.MaxUint32 {
			return 0, false
		}
		return uint32(x), true
	case string:
		s := strings.TrimSpace(x)
		if len(s) >= 2 && (s[0] == 'A' || s[0] == 'a') && (s[1] == 'S' || s[1] == 's') {
			s = strings.TrimSpace(s[2:])
		}
		if s == "" || (len(s) > 1 && s[0] == '0') {
			return 0, false
		}
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil || n == 0 {
			return 0, false
		}
		return uint32(n), true
	default:
		return 0, false
	}
}

func extractASNRecord(val any) (ASNRecord, bool) {
	m, ok := val.(map[string]any)
	if !ok {
		return ASNRecord{}, false
	}
	var rec ASNRecord
	if num, ok := asUint64(m["autonomous_system_number"]); ok && num > 0 && num <= math.MaxUint32 {
		rec.Number = uint32(num)
	} else if num, ok := parseASNNumber(m["asn"]); ok {
		rec.Number = num
	}

	if org, ok := m["autonomous_system_organization"].(string); ok {
		rec.Org = strings.TrimSpace(org)
	}
	if rec.Org == "" {
		for _, key := range []string{"as_name", "org"} {
			if org, ok := m[key].(string); ok {
				if trimmed := strings.TrimSpace(org); trimmed != "" {
					rec.Org = trimmed
					break
				}
			}
		}
	}

	if rec.Number == 0 && rec.Org == "" {
		return ASNRecord{}, false
	}
	return rec, true
}

func extractCountryISO(val any) string {
	m, ok := val.(map[string]any)
	if !ok {
		return ""
	}
	for _, key := range []string{"country", "registered_country"} {
		if sub, ok := m[key].(map[string]any); ok {
			if code, ok := sub["iso_code"].(string); ok && len(code) >= 2 {
				return strings.ToUpper(strings.TrimSpace(code))
			}
		}
	}
	if code, ok := m["iso_code"].(string); ok && len(code) >= 2 {
		return strings.ToUpper(strings.TrimSpace(code))
	}
	return ""
}
