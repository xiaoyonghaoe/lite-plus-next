package georule

import (
	"bytes"
	"encoding/binary"
	"os"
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
