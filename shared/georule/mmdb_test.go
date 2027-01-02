package georule

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCountryMMDBParser verifies pure-Go MaxMind DB v2 parsing (24-bit tree + pointer + map decoding).
func TestCountryMMDBParser(t *testing.T) {
	// Build a minimal valid IPv4 24-bit MMDB where 1.0.0.0/8 (bit0=0, bit7=1) -> {"country":{"iso_code":"CN"}}
	// Simplest: 1-node tree where bit 0 == 0 -> data offset 0 ("US"), bit 0 == 1 -> data offset 0 ("US").
	// Build data section:
	//   map(1): "country" -> map(1): "iso_code" -> "JP"
	var dataSec bytes.Buffer
	writeStr := func(s string) {
		dataSec.WriteByte(byte(2<<5) | byte(len(s)))
		dataSec.WriteString(s)
	}
	dataSec.WriteByte(byte(7<<5) | 1) // outer map, 1 entry
	writeStr("country")
	dataSec.WriteByte(byte(7<<5) | 1) // inner map, 1 entry
	writeStr("iso_code")
	writeStr("JP")

	// Metadata map: node_count=1, record_size=24, ip_version=4
	var metaSec bytes.Buffer
	metaSec.WriteByte(byte(7<<5) | 3)
	// node_count: 1 (uint32, type 6, size 1)
	metaSec.WriteByte(byte(2<<5) | byte(len("node_count")))
	metaSec.WriteString("node_count")
	metaSec.WriteByte(byte(6<<5) | 1)
	metaSec.WriteByte(1)
	// record_size: 24 (uint16, type 5, size 1)
	metaSec.WriteByte(byte(2<<5) | byte(len("record_size")))
	metaSec.WriteString("record_size")
	metaSec.WriteByte(byte(5<<5) | 1)
	metaSec.WriteByte(24)
	// ip_version: 4 (uint16, type 5, size 1)
	metaSec.WriteByte(byte(2<<5) | byte(len("ip_version")))
	metaSec.WriteString("ip_version")
	metaSec.WriteByte(byte(5<<5) | 1)
	metaSec.WriteByte(4)

	// 1 node (6 bytes): left = 1 + 16 + 0 = 17 (points to dataSec[0]), right = 1 (not found)
	var raw bytes.Buffer
	var node [6]byte
	binary.BigEndian.PutUint32(node[0:4], 17<<8)
	node[3] = 0
	node[4] = 0
	node[5] = 1
	raw.Write(node[:])
	raw.Write(make([]byte, 16)) // 16-byte separator
	raw.Write(dataSec.Bytes())
	raw.Write(mmdbMetadataMarker)
	raw.Write(metaSec.Bytes())

	db, err := ParseCountryMMDB(raw.Bytes())
	if err != nil {
		t.Fatalf("ParseCountryMMDB failed: %v", err)
	}
	// 1.2.3.4 has MSB 0 -> left branch -> "JP"
	if got := db.LookupISO("1.2.3.4"); got != "JP" {
		t.Fatalf("expected JP for 1.2.3.4, got %q", got)
	}
	// 200.1.2.3 has MSB 1 -> right branch -> not found ("")
	if got := db.LookupISO("200.1.2.3"); got != "" {
		t.Fatalf("expected empty for 200.1.2.3, got %q", got)
	}

	// Optional live MMDB smoke test when LITE_TEST_MMDB is set.
	if p := os.Getenv("LITE_TEST_MMDB"); p != "" {
		realDB, err := OpenCountryMMDB(p)
		if err != nil {
			t.Fatalf("OpenCountryMMDB(%s): %v", p, err)
		}
		if got := realDB.LookupISO("114.114.114.114"); got != "CN" {
			t.Fatalf("real MMDB 114.114.114.114: got %q want CN", got)
		}
	}
}

// --- MMDB v2 test fixture helpers ---

func mmdbWriteHeader(buf *bytes.Buffer, dataType uint8, size uint64) {
	var sizeBits uint8
	var ext []byte
	switch {
	case size < 29:
		sizeBits = uint8(size)
	case size < 285:
		sizeBits = 29
		ext = []byte{byte(size - 29)}
	case size < 65821:
		sizeBits = 30
		v := uint16(size - 285)
		ext = []byte{byte(v >> 8), byte(v)}
	default:
		sizeBits = 31
		v := uint32(size - 65821)
		ext = []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	}
	if dataType >= 7 && dataType != 7 {
		// Extended type (0) for types > 7.
		buf.WriteByte(sizeBits)
		buf.WriteByte(dataType - 7)
	} else {
		buf.WriteByte((dataType << 5) | sizeBits)
	}
	buf.Write(ext)
}

func mmdbEncStr(s string) []byte {
	var buf bytes.Buffer
	mmdbWriteHeader(&buf, 2, uint64(len(s)))
	buf.WriteString(s)
	return buf.Bytes()
}

func mmdbEncUint32(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	i := 0
	for i < len(b) && b[i] == 0 {
		i++
	}
	var buf bytes.Buffer
	mmdbWriteHeader(&buf, 6, uint64(len(b)-i))
	buf.Write(b[i:])
	return buf.Bytes()
}

func mmdbEncUint16(v uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	i := 0
	for i < len(b) && b[i] == 0 {
		i++
	}
	var buf bytes.Buffer
	mmdbWriteHeader(&buf, 5, uint64(len(b)-i))
	buf.Write(b[i:])
	return buf.Bytes()
}

func mmdbEncUint64(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	i := 0
	for i < len(b) && b[i] == 0 {
		i++
	}
	var buf bytes.Buffer
	mmdbWriteHeader(&buf, 9, uint64(len(b)-i))
	buf.Write(b[i:])
	return buf.Bytes()
}

func mmdbEncPtr32(ptr uint32) []byte {
	var b [5]byte
	b[0] = (1 << 5) | (3 << 3) // pointer type 1, size 4 bytes
	binary.BigEndian.PutUint32(b[1:], ptr)
	return b[:]
}

func mmdbEncPtr16(ptr uint32) []byte {
	// ptrSize=1 handles 0..2047.
	return []byte{(1 << 5) | byte((ptr>>8)&0x07), byte(ptr)}
}

type mmdbKV struct {
	key string
	val []byte
}

func mmdbEncMap(entries ...mmdbKV) []byte {
	var buf bytes.Buffer
	mmdbWriteHeader(&buf, 7, uint64(len(entries)))
	for _, e := range entries {
		buf.Write(mmdbEncStr(e.key))
		buf.Write(e.val)
	}
	return buf.Bytes()
}

func mmdbEncMeta(nodeCount uint64, recordSize uint16, ipVersion uint16) []byte {
	return mmdbEncMap(
		mmdbKV{"node_count", mmdbEncUint64(nodeCount)},
		mmdbKV{"record_size", mmdbEncUint16(recordSize)},
		mmdbKV{"ip_version", mmdbEncUint16(ipVersion)},
	)
}

func encodeNode32(left, right uint32) [8]byte {
	var b [8]byte
	binary.BigEndian.PutUint32(b[0:4], left)
	binary.BigEndian.PutUint32(b[4:8], right)
	return b
}

func buildMMDBRaw(nodes [][2]uint32, dataSec []byte, metaSec []byte) []byte {
	var raw bytes.Buffer
	for _, n := range nodes {
		nb := encodeNode32(n[0], n[1])
		raw.Write(nb[:])
	}
	raw.Write(make([]byte, 16))
	raw.Write(dataSec)
	raw.Write(mmdbMetadataMarker)
	raw.Write(metaSec)
	return raw.Bytes()
}

func TestASNMMDBLookupIPv4AndFallbackFields(t *testing.T) {
	// Build 4 data records for testing different field shapes.
	var dataSec bytes.Buffer
	recMaxMind := mmdbEncMap(
		mmdbKV{"autonomous_system_number", mmdbEncUint32(13335)},
		mmdbKV{"autonomous_system_organization", mmdbEncStr("Cloudflare, Inc.")},
	)
	recFallbackUint := mmdbEncMap(
		mmdbKV{"asn", mmdbEncUint32(15169)},
		mmdbKV{"as_name", mmdbEncStr("Google LLC")},
	)
	recFallbackStr := mmdbEncMap(
		mmdbKV{"asn", mmdbEncStr("AS64512")},
		mmdbKV{"org", mmdbEncStr("Example Org")},
	)
	recEmpty := mmdbEncMap()

	off0 := uint32(dataSec.Len())
	dataSec.Write(recMaxMind)
	off1 := uint32(dataSec.Len())
	dataSec.Write(recFallbackUint)
	off2 := uint32(dataSec.Len())
	dataSec.Write(recFallbackStr)
	off3 := uint32(dataSec.Len())
	dataSec.Write(recEmpty)

	// 4 nodes using 32-bit records (nodeCount = 4, data base = 4 + 16 = 20):
	// bit 0 == 0 -> node 1
	//   bit 1 == 0 (0.0.0.0/2) -> recMaxMind (AS13335)
	//   bit 1 == 1 (64.0.0.0/2) -> recFallbackUint (AS15169)
	// bit 0 == 1 -> node 2
	//   bit 1 == 0 (128.0.0.0/2) -> recFallbackStr (AS64512)
	//   bit 1 == 1 -> node 3
	//     bit 2 == 0 (192.0.0.0/3) -> recEmpty (invalid/empty -> false)
	//     bit 2 == 1 (224.0.0.0/3) -> nodeCount (not found -> false)
	const nodeCount = uint32(4)
	const dataBase = nodeCount + 16
	nodes := [][2]uint32{
		{1, 2},
		{dataBase + off0, dataBase + off1},
		{dataBase + off2, 3},
		{dataBase + off3, nodeCount},
	}
	raw := buildMMDBRaw(nodes, dataSec.Bytes(), mmdbEncMeta(uint64(nodeCount), 32, 4))

	db, err := ParseASNMMDB(raw)
	if err != nil {
		t.Fatalf("ParseASNMMDB failed: %v", err)
	}

	tests := []struct {
		ip   string
		want ASNRecord
		ok   bool
	}{
		{"1.1.1.1", ASNRecord{Number: 13335, Org: "Cloudflare, Inc."}, true},
		{"64.233.160.1", ASNRecord{Number: 15169, Org: "Google LLC"}, true},
		{"128.1.2.3", ASNRecord{Number: 64512, Org: "Example Org"}, true},
		{"192.0.2.1", ASNRecord{}, false},
		{"224.0.0.1", ASNRecord{}, false},
		{"not-an-ip", ASNRecord{}, false},
		{"2001:db8::1", ASNRecord{}, false}, // IPv6 against IPv4 tree
		{"1.1.1.1%eth0", ASNRecord{}, false},
	}
	for _, tc := range tests {
		got, ok := db.LookupASN(tc.ip)
		if ok != tc.ok || got != tc.want {
			t.Errorf("LookupASN(%q) = (%+v, %v), want (%+v, %v)", tc.ip, got, ok, tc.want, tc.ok)
		}
	}

	var nilDB *ASNMMDB
	if got, ok := nilDB.LookupASN("1.1.1.1"); ok || got != (ASNRecord{}) {
		t.Errorf("nil LookupASN = (%+v, %v), want zero/false", got, ok)
	}
}

func TestASNMMDBLookupIPv6AndMappedFallback(t *testing.T) {
	// Build a minimal IPv6 tree distinguishing:
	// - ::/96 path (first 96 bits = 0) -> empty or miss
	// - ::ffff:0:0/96 path (first 80 bits = 0, next 16 bits = 0xffff) -> recMapped
	// - 2001:db8::1 (bit 0 = 0, bit 1 = 0, bit 2 = 1) -> recV6
	var dataSec bytes.Buffer
	recV6 := mmdbEncMap(
		mmdbKV{"autonomous_system_number", mmdbEncUint32(4134)},
		mmdbKV{"autonomous_system_organization", mmdbEncStr("ChinaNet")},
	)
	recMapped := mmdbEncMap(
		mmdbKV{"asn", mmdbEncStr("2497")},
		mmdbKV{"as_name", mmdbEncStr("IIJ")},
	)
	recCompat := mmdbEncMap(
		mmdbKV{"autonomous_system_number", mmdbEncUint32(4837)},
		mmdbKV{"autonomous_system_organization", mmdbEncStr("ChinaUnicom")},
	)
	offV6 := uint32(dataSec.Len())
	dataSec.Write(recV6)
	offMapped := uint32(dataSec.Len())
	dataSec.Write(recMapped)
	offCompat := uint32(dataSec.Len())
	dataSec.Write(recCompat)

	// Nodes:
	// Build a 96-node chain for prefix 0..0 (96 zero bits):
	//   nodes 0..95 follow left child = i+1, except:
	//   node 2 right child = dataBase + offV6 (so 001... = 2001:db8::1 matches recV6)
	//   node 80 right child -> chain 96..110 (15 more 1-bits for ::ffff:0:0/96) -> dataBase + offMapped
	// Wait: node 95 left child is ::/96!
	// Let's make two trees:
	// 1) Tree A: ::/96 -> recCompat, ::ffff:0:0/96 -> recMapped, 2001:db8::1 -> recV6.
	//    IPv4 should prefer ::/96 (recCompat).
	// 2) Tree B: ::/96 -> nodeCount (miss), ::ffff:0:0/96 -> recMapped.
	//    IPv4 should fall back to ::ffff:0:0/96 (recMapped).
	buildV6Tree := func(compatTarget uint32) (*ASNMMDB, error) {
		nodeCount := uint32(96 + 15)
		dataBase := nodeCount + 16
		nodes := make([][2]uint32, nodeCount)
		for i := uint32(0); i < nodeCount; i++ {
			nodes[i] = [2]uint32{nodeCount, nodeCount}
		}
		for i := uint32(0); i < 95; i++ {
			nodes[i][0] = i + 1
		}
		nodes[95][0] = compatTarget // ::/96
		nodes[2][1] = dataBase + offV6
		// ::ffff:0:0/96: bit 0..79 are 0, bits 80..95 are 1 (16 ones)
		nodes[80][1] = 96
		for i := uint32(0); i < 14; i++ {
			nodes[96+i][1] = 96 + i + 1
		}
		nodes[110][1] = dataBase + offMapped
		raw := buildMMDBRaw(nodes, dataSec.Bytes(), mmdbEncMeta(uint64(nodeCount), 32, 6))
		return ParseASNMMDB(raw)
	}

	nodeCount := uint32(96 + 15)
	dataBase := nodeCount + 16

	dbA, err := buildV6Tree(dataBase + offCompat)
	if err != nil {
		t.Fatalf("buildV6Tree(A) failed: %v", err)
	}
	if got, ok := dbA.LookupASN("2001:db8::1"); !ok || got != (ASNRecord{Number: 4134, Org: "ChinaNet"}) {
		t.Fatalf("TreeA IPv6 got (%+v, %v), want AS4134 ChinaNet", got, ok)
	}
	if got, ok := dbA.LookupASN("1.2.3.4"); !ok || got != (ASNRecord{Number: 4837, Org: "ChinaUnicom"}) {
		t.Fatalf("TreeA IPv4 ::/96 got (%+v, %v), want AS4837 ChinaUnicom", got, ok)
	}
	if got, ok := dbA.LookupASN("2001:db8::1%eth0"); ok || got != (ASNRecord{}) {
		t.Fatalf("TreeA zone-ID got (%+v, %v), want empty/false", got, ok)
	}
	if got, ok := dbA.LookupASN("fe80::1%eth0"); ok || got != (ASNRecord{}) {
		t.Fatalf("TreeA link-local zone-ID got (%+v, %v), want empty/false", got, ok)
	}

	dbB, err := buildV6Tree(nodeCount)
	if err != nil {
		t.Fatalf("buildV6Tree(B) failed: %v", err)
	}
	if got, ok := dbB.LookupASN("1.2.3.4"); !ok || got != (ASNRecord{Number: 2497, Org: "IIJ"}) {
		t.Fatalf("TreeB IPv4 mapped fallback got (%+v, %v), want AS2497 IIJ", got, ok)
	}
	if got, ok := dbB.LookupASN("::ffff:1.2.3.4"); !ok || got != (ASNRecord{Number: 2497, Org: "IIJ"}) {
		t.Fatalf("TreeB IPv4-mapped literal got (%+v, %v), want AS2497 IIJ", got, ok)
	}
}

func TestASNMMDBOverflowASNRejected(t *testing.T) {
	var dataSec bytes.Buffer
	recOver := mmdbEncMap(
		mmdbKV{"autonomous_system_number", mmdbEncUint64(uint64(math.MaxUint32) + 1)},
	)
	recOverWithOrg := mmdbEncMap(
		mmdbKV{"autonomous_system_number", mmdbEncUint64(uint64(math.MaxUint32) + 1)},
		mmdbKV{"autonomous_system_organization", mmdbEncStr("Overflow Org")},
	)
	recFallbackOverStr := mmdbEncMap(
		mmdbKV{"asn", mmdbEncStr("AS4294967296")},
	)
	recInvalidStr := mmdbEncMap(
		mmdbKV{"asn", mmdbEncStr("AS0")},
	)
	off0 := uint32(dataSec.Len())
	dataSec.Write(recOver)
	off1 := uint32(dataSec.Len())
	dataSec.Write(recOverWithOrg)
	off2 := uint32(dataSec.Len())
	dataSec.Write(recFallbackOverStr)
	off3 := uint32(dataSec.Len())
	dataSec.Write(recInvalidStr)

	const nodeCount = uint32(3)
	const dataBase = nodeCount + 16
	nodes := [][2]uint32{
		{1, 2},
		{dataBase + off0, dataBase + off1},
		{dataBase + off2, dataBase + off3},
	}
	raw := buildMMDBRaw(nodes, dataSec.Bytes(), mmdbEncMeta(uint64(nodeCount), 32, 4))
	db, err := ParseASNMMDB(raw)
	if err != nil {
		t.Fatalf("ParseASNMMDB failed: %v", err)
	}
	if got, ok := db.LookupASN("1.1.1.1"); ok || got != (ASNRecord{}) {
		t.Errorf("overflow ASN without org: got (%+v, %v), want zero/false", got, ok)
	}
	if got, ok := db.LookupASN("64.1.1.1"); !ok || got.Number != 0 || got.Org != "Overflow Org" {
		t.Errorf("overflow ASN with org: got (%+v, %v), want Number=0 Org='Overflow Org'", got, ok)
	}
	if got, ok := db.LookupASN("128.1.1.1"); ok || got != (ASNRecord{}) {
		t.Errorf("overflow fallback ASN string: got (%+v, %v), want zero/false", got, ok)
	}
	if got, ok := db.LookupASN("192.1.1.1"); ok || got != (ASNRecord{}) {
		t.Errorf("AS0 string: got (%+v, %v), want zero/false", got, ok)
	}
}

func TestMMDBMalformedAndHardening(t *testing.T) {
	t.Run("missing metadata marker", func(t *testing.T) {
		if _, err := ParseASNMMDB([]byte("not an mmdb")); err == nil {
			t.Fatal("expected error for missing metadata marker")
		}
		if _, err := ParseCountryMMDB([]byte("not an mmdb")); err == nil {
			t.Fatal("expected error for missing metadata marker")
		}
	})

	t.Run("invalid record_size", func(t *testing.T) {
		raw := buildMMDBRaw([][2]uint32{{1, 1}}, nil, mmdbEncMeta(1, 16, 4))
		if _, err := ParseASNMMDB(raw); err == nil {
			t.Fatal("expected error for invalid record_size=16")
		}
	})

	t.Run("node_count zero and overflow MaxUint32", func(t *testing.T) {
		rawZero := buildMMDBRaw(nil, nil, mmdbEncMeta(0, 32, 4))
		if _, err := ParseASNMMDB(rawZero); err == nil {
			t.Fatal("expected error for node_count=0")
		}
		rawOver := buildMMDBRaw(nil, nil, mmdbEncMeta(uint64(math.MaxUint32)+1, 32, 4))
		if _, err := ParseASNMMDB(rawOver); err == nil {
			t.Fatal("expected error for node_count > MaxUint32")
		}
		if _, err := ParseCountryMMDB(rawOver); err == nil {
			t.Fatal("expected error for CountryMMDB node_count > MaxUint32")
		}
	})

	t.Run("metadata overlaps search tree or separator", func(t *testing.T) {
		// node_count=1, record_size=32 => treeSize=8, treeSize+16=24.
		// Place metadata marker at offset 8 (inside separator, before 24).
		var raw bytes.Buffer
		raw.Write(make([]byte, 8))
		raw.Write(mmdbMetadataMarker)
		raw.Write(mmdbEncMeta(1, 32, 4))
		if _, err := ParseASNMMDB(raw.Bytes()); err == nil {
			t.Fatal("expected error when metadata marker overlaps separator (idx < treeSize+16)")
		}
		if _, err := ParseCountryMMDB(raw.Bytes()); err == nil {
			t.Fatal("expected error for CountryMMDB when metadata marker overlaps separator")
		}
	})

	t.Run("separator region node target rejected", func(t *testing.T) {
		// nodeCount=1, target = nodeCount + 5 (inside 16-byte zero separator).
		nodes := [][2]uint32{{1 + 5, 1 + 5}}
		dataSec := mmdbEncMap(
			mmdbKV{"autonomous_system_number", mmdbEncUint32(64500)},
			mmdbKV{"country", mmdbEncMap(mmdbKV{"iso_code", mmdbEncStr("US")})},
		)
		raw := buildMMDBRaw(nodes, dataSec, mmdbEncMeta(1, 32, 4))
		asnDB, err := ParseASNMMDB(raw)
		if err != nil {
			t.Fatalf("ParseASNMMDB failed: %v", err)
		}
		if got, ok := asnDB.LookupASN("1.2.3.4"); ok || got != (ASNRecord{}) {
			t.Fatalf("expected separator target rejected, got (%+v, %v)", got, ok)
		}
		countryDB, err := ParseCountryMMDB(raw)
		if err != nil {
			t.Fatalf("ParseCountryMMDB failed: %v", err)
		}
		if got := countryDB.LookupISO("1.2.3.4"); got != "" {
			t.Fatalf("expected CountryMMDB separator target rejected, got %q", got)
		}
	})

	t.Run("pointer overflow rejected safely", func(t *testing.T) {
		// 4-byte pointer = 0xFFFFFFFF -> dataSectionStart + ptr would wrap uint64 if unchecked.
		dataSec := mmdbEncPtr32(0xFFFFFFFF)
		nodes := [][2]uint32{{1 + 16, 1}}
		raw := buildMMDBRaw(nodes, dataSec, mmdbEncMeta(1, 32, 4))
		db, err := ParseASNMMDB(raw)
		if err != nil {
			t.Fatalf("ParseASNMMDB failed: %v", err)
		}
		if got, ok := db.LookupASN("1.2.3.4"); ok || got != (ASNRecord{}) {
			t.Fatalf("expected false on pointer overflow, got (%+v, %v)", got, ok)
		}
	})

	t.Run("oversized map and array size31 rejected without OOM", func(t *testing.T) {
		var hugeMap bytes.Buffer
		mmdbWriteHeader(&hugeMap, 7, 1000000)
		nodes := [][2]uint32{{1 + 16, 1}}
		rawMap := buildMMDBRaw(nodes, hugeMap.Bytes(), mmdbEncMeta(1, 32, 4))
		dbMap, err := ParseASNMMDB(rawMap)
		if err != nil {
			t.Fatalf("ParseASNMMDB(hugeMap) failed: %v", err)
		}
		if got, ok := dbMap.LookupASN("1.2.3.4"); ok || got != (ASNRecord{}) {
			t.Fatalf("expected false on huge map, got (%+v, %v)", got, ok)
		}
		budget := maxMMDBDecodeBudget
		byteBudget := maxMMDBDecodeBytes
		if _, _, err := dbMap.reader.decodeValue(dbMap.reader.dataSectionStart, 0, &budget, &byteBudget); err == nil {
			t.Fatal("expected decodeValue error on oversized map")
		}

		var hugeArr bytes.Buffer
		mmdbWriteHeader(&hugeArr, 11, 1000000)
		rawArr := buildMMDBRaw(nodes, hugeArr.Bytes(), mmdbEncMeta(1, 32, 4))
		dbArr, err := ParseASNMMDB(rawArr)
		if err != nil {
			t.Fatalf("ParseASNMMDB(hugeArr) failed: %v", err)
		}
		budget = maxMMDBDecodeBudget
		byteBudget = maxMMDBDecodeBytes
		if _, _, err := dbArr.reader.decodeValue(dbArr.reader.dataSectionStart, 0, &budget, &byteBudget); err == nil {
			t.Fatal("expected decodeValue error on oversized array")
		}
	})

	t.Run("decode budget prevents exponential pointer amplification", func(t *testing.T) {
		// Create a tiny DAG: level 0 = empty map; level k = array of 8 pointers to level k-1.
		// 6 levels = 8^6 = 262,144 decoded visits from <150 bytes of input!
		var dataSec bytes.Buffer
		prevOff := uint32(0)
		dataSec.Write(mmdbEncMap())
		for lvl := 0; lvl < 6; lvl++ {
			curOff := uint32(dataSec.Len())
			mmdbWriteHeader(&dataSec, 11, 8)
			for i := 0; i < 8; i++ {
				dataSec.Write(mmdbEncPtr16(prevOff))
			}
			prevOff = curOff
		}
		nodes := [][2]uint32{{1 + 16 + prevOff, 1}}
		raw := buildMMDBRaw(nodes, dataSec.Bytes(), mmdbEncMeta(1, 32, 4))
		db, err := ParseASNMMDB(raw)
		if err != nil {
			t.Fatalf("ParseASNMMDB(dag) failed: %v", err)
		}
		budget := maxMMDBDecodeBudget
		byteBudget := maxMMDBDecodeBytes
		_, _, err = db.reader.decodeValue(db.reader.dataSectionStart+uint64(prevOff), 0, &budget, &byteBudget)
		if err == nil || !strings.Contains(err.Error(), "budget") {
			t.Fatalf("expected budget error on pointer DAG, got %v", err)
		}
	})

	t.Run("pointer self-loop hits recursion limit", func(t *testing.T) {
		dataSec := mmdbEncPtr16(0)
		nodes := [][2]uint32{{1 + 16, 1}}
		raw := buildMMDBRaw(nodes, dataSec, mmdbEncMeta(1, 32, 4))
		db, err := ParseASNMMDB(raw)
		if err != nil {
			t.Fatalf("ParseASNMMDB failed: %v", err)
		}
		budget := maxMMDBDecodeBudget
		byteBudget := maxMMDBDecodeBytes
		_, _, err = db.reader.decodeValue(db.reader.dataSectionStart, 0, &budget, &byteBudget)
		if err == nil || !strings.Contains(err.Error(), "recursion limit") {
			t.Fatalf("expected recursion limit error, got %v", err)
		}
	})

	t.Run("extended type overflow rejected", func(t *testing.T) {
		// Extended type byte 249 would wrap uint8(249 + 7) == 0 if unguarded.
		dataSec := []byte{0x00, 249}
		nodes := [][2]uint32{{1 + 16, 1}}
		raw := buildMMDBRaw(nodes, dataSec, mmdbEncMeta(1, 32, 4))
		db, err := ParseASNMMDB(raw)
		if err != nil {
			t.Fatalf("ParseASNMMDB failed: %v", err)
		}
		budget := maxMMDBDecodeBudget
		byteBudget := maxMMDBDecodeBytes
		_, _, err = db.reader.decodeValue(db.reader.dataSectionStart, 0, &budget, &byteBudget)
		if err == nil || !strings.Contains(err.Error(), "extended type") {
			t.Fatalf("expected invalid extended type error, got %v", err)
		}
	})

	t.Run("data section end blocks reading into metadata", func(t *testing.T) {
		// nodeCount=1, dataSec empty -> dataSectionEnd == treeSize + 16 == 24.
		// Target = nodeCount + 16 points right at metadata marker (offset 24).
		nodes := [][2]uint32{{1 + 16, 1}}
		raw := buildMMDBRaw(nodes, nil, mmdbEncMeta(1, 32, 4))
		db, err := ParseASNMMDB(raw)
		if err != nil {
			t.Fatalf("ParseASNMMDB failed: %v", err)
		}
		if got, ok := db.LookupASN("1.2.3.4"); ok || got != (ASNRecord{}) {
			t.Fatalf("expected metadata-boundary target rejected, got (%+v, %v)", got, ok)
		}
	})

	t.Run("open rejects directory and oversized file", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := OpenASNMMDB(dir); err == nil {
			t.Fatal("expected OpenASNMMDB to reject directory")
		}
		if _, err := OpenCountryMMDB(dir); err == nil {
			t.Fatal("expected OpenCountryMMDB to reject directory")
		}
		p := filepath.Join(dir, "small.mmdb")
		if err := os.WriteFile(p, bytes.Repeat([]byte("A"), 100), 0o600); err != nil {
			t.Fatalf("write temp file: %v", err)
		}
		if _, err := openMMDBWithLimit(p, 50); err == nil {
			t.Fatal("expected openMMDBWithLimit to reject file exceeding limit")
		}
		got, err := openMMDBWithLimit(p, 100)
		if err != nil || len(got) != 100 {
			t.Fatalf("expected openMMDBWithLimit(100) to succeed, got len=%d err=%v", len(got), err)
		}
	})
}

func TestMMDBPointerFanoutStringByteBudget(t *testing.T) {
	// 256 KiB string at offset 0 followed by an array of 1000 pointers to offset 0 (~258 KiB total).
	// Without byte budget, decoding would copy 256 MiB of string data from a ~258 KiB input.
	var dataSec bytes.Buffer
	bigStr := strings.Repeat("A", 256<<10)
	dataSec.Write(mmdbEncStr(bigStr))
	arrOff := uint32(dataSec.Len())
	mmdbWriteHeader(&dataSec, 11, 1000)
	for i := 0; i < 1000; i++ {
		dataSec.Write(mmdbEncPtr16(0))
	}
	nodes := [][2]uint32{{1 + 16 + arrOff, 1}}
	raw := buildMMDBRaw(nodes, dataSec.Bytes(), mmdbEncMeta(1, 32, 4))

	asnDB, err := ParseASNMMDB(raw)
	if err != nil {
		t.Fatalf("ParseASNMMDB failed: %v", err)
	}
	if got, ok := asnDB.LookupASN("1.2.3.4"); ok || got != (ASNRecord{}) {
		t.Fatalf("expected false on pointer fanout string bomb, got (%+v, %v)", got, ok)
	}
	budget := maxMMDBDecodeBudget
	byteBudget := maxMMDBDecodeBytes
	_, _, err = asnDB.reader.decodeValue(asnDB.reader.dataSectionStart+uint64(arrOff), 0, &budget, &byteBudget)
	if err == nil || !strings.Contains(err.Error(), "byte budget") {
		t.Fatalf("expected byte budget error, got %v", err)
	}

	countryDB, err := ParseCountryMMDB(raw)
	if err != nil {
		t.Fatalf("ParseCountryMMDB failed: %v", err)
	}
	if got := countryDB.LookupISO("1.2.3.4"); got != "" {
		t.Fatalf("expected empty ISO on pointer fanout string bomb, got %q", got)
	}
}

func TestParseASNNumberEdgeCases(t *testing.T) {
	tests := []struct {
		in   any
		want uint32
		ok   bool
	}{
		{"-123", 0, false},
		{"+123", 0, false},
		{"0123", 0, false},
		{"AS0123", 0, false},
		{"0", 0, false},
		{"AS0", 0, false},
		{"12a", 0, false},
		{"ASxyz", 0, false},
		{"", 0, false},
		{"AS", 0, false},
		{"4294967296", 0, false},
		{"13335", 13335, true},
		{"AS13335", 13335, true},
		{"as13335", 13335, true},
		{uint64(13335), 13335, true},
		{uint64(0), 0, false},
		{uint64(math.MaxUint32) + 1, 0, false},
	}
	for _, tc := range tests {
		got, ok := parseASNNumber(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseASNNumber(%#v) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestMMDBRecordSize28Lookup(t *testing.T) {
	// Record size 28 bits => 7 bytes per node:
	// left  = ((b[3] & 0xf0) << 20) | b[0]<<16 | b[1]<<8 | b[2]
	// right = ((b[3] & 0x0f) << 24) | b[4]<<16 | b[5]<<8 | b[6]
	var dataSec bytes.Buffer
	recLeft := mmdbEncMap(
		mmdbKV{"autonomous_system_number", mmdbEncUint32(13335)},
		mmdbKV{"autonomous_system_organization", mmdbEncStr("Left28")},
	)
	recRight := mmdbEncMap(
		mmdbKV{"autonomous_system_number", mmdbEncUint32(15169)},
		mmdbKV{"autonomous_system_organization", mmdbEncStr("Right28")},
	)
	offLeft := uint32(dataSec.Len())
	dataSec.Write(recLeft)
	offRight := uint32(dataSec.Len())
	dataSec.Write(recRight)

	const nodeCount = uint32(1)
	const dataBase = nodeCount + 16
	leftTarget := dataBase + offLeft
	rightTarget := dataBase + offRight
	var node [7]byte
	node[0] = byte(leftTarget >> 16)
	node[1] = byte(leftTarget >> 8)
	node[2] = byte(leftTarget)
	node[3] = byte(((leftTarget >> 24) & 0x0f) << 4) | byte((rightTarget>>24)&0x0f)
	node[4] = byte(rightTarget >> 16)
	node[5] = byte(rightTarget >> 8)
	node[6] = byte(rightTarget)

	var raw bytes.Buffer
	raw.Write(node[:])
	raw.Write(make([]byte, 16))
	raw.Write(dataSec.Bytes())
	raw.Write(mmdbMetadataMarker)
	raw.Write(mmdbEncMeta(uint64(nodeCount), 28, 4))

	db, err := ParseASNMMDB(raw.Bytes())
	if err != nil {
		t.Fatalf("ParseASNMMDB(28-bit) failed: %v", err)
	}
	if got, ok := db.LookupASN("1.2.3.4"); !ok || got != (ASNRecord{Number: 13335, Org: "Left28"}) {
		t.Fatalf("28-bit left got (%+v, %v), want AS13335 Left28", got, ok)
	}
	if got, ok := db.LookupASN("200.1.2.3"); !ok || got != (ASNRecord{Number: 15169, Org: "Right28"}) {
		t.Fatalf("28-bit right got (%+v, %v), want AS15169 Right28", got, ok)
	}
}

func TestASNMMDBLive(t *testing.T) {
	p := os.Getenv("LITE_TEST_ASN_MMDB")
	if p == "" {
		t.Skip("LITE_TEST_ASN_MMDB not set")
	}
	db, err := OpenASNMMDB(p)
	if err != nil {
		t.Fatalf("OpenASNMMDB(%s): %v", p, err)
	}
	rec, ok := db.LookupASN("1.1.1.1")
	if !ok || rec.Number == 0 {
		t.Fatalf("real ASN MMDB 1.1.1.1: got (%+v, %v), want valid ASN", rec, ok)
	}
}
