package georule

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

var mmdbMetadataMarker = []byte("\xab\xcd\xefMaxMind.com")

// CountryMMDB is a zero-dependency pure-Go reader for MaxMind DB v2 Country.mmdb files.
type CountryMMDB struct {
	data             []byte
	nodeCount        uint32
	recordSize       uint32
	nodeByteSize     uint32
	ipVersion        uint16
	treeSize         uint64
	dataSectionStart uint64
}

// OpenCountryMMDB loads a Country.mmdb file from disk.
func OpenCountryMMDB(path string) (*CountryMMDB, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseCountryMMDB(b)
}

// ParseCountryMMDB parses a raw MaxMind DB v2 byte slice.
func ParseCountryMMDB(raw []byte) (*CountryMMDB, error) {
	idx := bytes.LastIndex(raw, mmdbMetadataMarker)
	if idx < 0 {
		return nil, errors.New("mmdb: metadata marker not found")
	}
	metaStart := uint64(idx + len(mmdbMetadataMarker))
	db := &CountryMMDB{
		data:             raw,
		dataSectionStart: metaStart, // temporary base for metadata pointer resolution
	}
	val, _, err := db.decodeValue(metaStart, 0)
	if err != nil {
		return nil, fmt.Errorf("mmdb: decode metadata: %w", err)
	}
	meta, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("mmdb: metadata is not a map")
	}

	nodeCount, ok := asUint64(meta["node_count"])
	if !ok || nodeCount == 0 {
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
	treeSize := nodeCount * uint64(nodeByteSize)
	if treeSize+16 > uint64(len(raw)) {
		return nil, errors.New("mmdb: truncated search tree")
	}

	db.nodeCount = uint32(nodeCount)
	db.recordSize = uint32(recordSize)
	db.nodeByteSize = nodeByteSize
	db.ipVersion = uint16(ipVer)
	db.treeSize = treeSize
	db.dataSectionStart = treeSize + 16
	return db, nil
}

// LookupISO resolves an IP string (IPv4 or IPv6) to an uppercase 2-letter ISO country code (e.g. "US", "JP", "CN").
func (db *CountryMMDB) LookupISO(ipStr string) string {
	if db == nil {
		return ""
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is4() {
		v4 := addr.As4()
		if db.ipVersion == 4 {
			return db.lookupBytes(v4[:])
		}
		// Standard MMDB v2 IPv6 tree stores IPv4 under ::/96 (96 leading zero bits).
		var v6 [16]byte
		copy(v6[12:], v4[:])
		if iso := db.lookupBytes(v6[:]); iso != "" {
			return iso
		}
		// Fallback to IPv4-mapped ::ffff:0:0/96 for non-standard builders.
		v6[10] = 0xff
		v6[11] = 0xff
		return db.lookupBytes(v6[:])
	}
	if db.ipVersion == 4 {
		return ""
	}
	v6 := addr.As16()
	return db.lookupBytes(v6[:])
}

func (db *CountryMMDB) lookupBytes(ipBytes []byte) string {
	var node uint32
	totalBits := len(ipBytes) * 8
	for i := 0; i < totalBits && node < db.nodeCount; i++ {
		bit := (ipBytes[i>>3] >> uint(7-(i&7))) & 1
		node = db.readNode(node, bit == 1)
	}
	if node == db.nodeCount || node < db.nodeCount {
		return ""
	}
	// Resolved offset = dataSectionStart + (node - nodeCount - 16) = treeSize + (node - nodeCount).
	offset := db.treeSize + uint64(node-db.nodeCount)
	if offset >= uint64(len(db.data)) {
		return ""
	}
	val, _, err := db.decodeValue(offset, 0)
	if err != nil {
		return ""
	}
	return extractCountryISO(val)
}

func (db *CountryMMDB) readNode(node uint32, right bool) uint32 {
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

func (db *CountryMMDB) decodeValue(offset uint64, depth int) (any, uint64, error) {
	if depth > 24 || offset >= uint64(len(db.data)) {
		return nil, offset, errors.New("mmdb: out of bounds or recursion limit")
	}
	ctrl := db.data[offset]
	offset++

	dataType := ctrl >> 5
	// Pointer (type 1)
	if dataType == 1 {
		ptrSize := ((ctrl >> 3) & 0x03) + 1
		if offset+uint64(ptrSize) > uint64(len(db.data)) {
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
		val, _, err := db.decodeValue(db.dataSectionStart+ptr, depth+1)
		return val, offset, err
	}

	// Extended type (type 0 -> next byte + 7)
	if dataType == 0 {
		if offset >= uint64(len(db.data)) {
			return nil, offset, errors.New("mmdb: truncated extended type")
		}
		dataType = db.data[offset] + 7
		offset++
	}

	size := uint64(ctrl & 0x1f)
	if dataType != 14 { // Boolean stores value in size bits directly
		switch size {
		case 29:
			if offset >= uint64(len(db.data)) {
				return nil, offset, errors.New("mmdb: truncated size29")
			}
			size = 29 + uint64(db.data[offset])
			offset++
		case 30:
			if offset+2 > uint64(len(db.data)) {
				return nil, offset, errors.New("mmdb: truncated size30")
			}
			size = 285 + uint64(binary.BigEndian.Uint16(db.data[offset:offset+2]))
			offset += 2
		case 31:
			if offset+3 > uint64(len(db.data)) {
				return nil, offset, errors.New("mmdb: truncated size31")
			}
			size = 65821 + (uint64(db.data[offset])<<16 | uint64(db.data[offset+1])<<8 | uint64(db.data[offset+2]))
			offset += 3
		}
	}

	switch dataType {
	case 2: // UTF-8 string
		if offset+size > uint64(len(db.data)) {
			return nil, offset, errors.New("mmdb: truncated string")
		}
		s := string(db.data[offset : offset+size])
		return s, offset + size, nil
	case 3, 4, 8, 10, 15: // Double, Bytes, Int32, Uint128, Float (skip cleanly)
		if offset+size > uint64(len(db.data)) {
			return nil, offset, errors.New("mmdb: truncated scalar")
		}
		return nil, offset + size, nil
	case 5, 6, 9: // Uint16, Uint32, Uint64
		if size > 8 || offset+size > uint64(len(db.data)) {
			return nil, offset, errors.New("mmdb: truncated uint")
		}
		var v uint64
		for i := uint64(0); i < size; i++ {
			v = (v << 8) | uint64(db.data[offset+i])
		}
		return v, offset + size, nil
	case 7: // Map
		m := make(map[string]any, size)
		for i := uint64(0); i < size; i++ {
			var k any
			var err error
			k, offset, err = db.decodeValue(offset, depth+1)
			if err != nil {
				return nil, offset, err
			}
			var v any
			v, offset, err = db.decodeValue(offset, depth+1)
			if err != nil {
				return nil, offset, err
			}
			if ks, ok := k.(string); ok {
				m[ks] = v
			}
		}
		return m, offset, nil
	case 11: // Array
		arr := make([]any, 0, size)
		for i := uint64(0); i < size; i++ {
			var v any
			var err error
			v, offset, err = db.decodeValue(offset, depth+1)
			if err != nil {
				return nil, offset, err
			}
			arr = append(arr, v)
		}
		return arr, offset, nil
	case 14: // Boolean
		return size != 0, offset, nil
	default:
		if offset+size > uint64(len(db.data)) {
			return nil, offset, errors.New("mmdb: truncated unknown")
		}
		return nil, offset + size, nil
	}
}

func asUint64(v any) (uint64, bool) {
	u, ok := v.(uint64)
	return u, ok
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
