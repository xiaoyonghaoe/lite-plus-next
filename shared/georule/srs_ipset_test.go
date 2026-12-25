package georule

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"net/netip"
	"testing"
)

func buildTestBinaryIPSRS(t *testing.T, cidrs []string) []byte {
	t.Helper()
	var body bytes.Buffer
	writeVar := func(v uint64) {
		var buf [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(buf[:], v)
		body.Write(buf[:n])
	}
	writeVar(1) // 1 rule
	body.WriteByte(srsRuleTypeDefault)
	body.WriteByte(srsItemIPCIDR)
	body.WriteByte(1) // ipset v1
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(cidrs)))
	body.Write(lenBuf[:])
	for _, raw := range cidrs {
		pfx := netip.MustParsePrefix(raw).Masked()
		from, to := prefixToRange(pfx)
		fb := from.AsSlice()
		tb := to.AsSlice()
		writeVar(uint64(len(fb)))
		body.Write(fb)
		writeVar(uint64(len(tb)))
		body.Write(tb)
	}
	body.WriteByte(srsItemFinal)
	body.WriteByte(0)

	var out bytes.Buffer
	out.WriteString("SRS")
	out.WriteByte(1)
	zw := zlib.NewWriter(&out)
	_, _ = zw.Write(body.Bytes())
	_ = zw.Close()
	return out.Bytes()
}

func TestExtractSRSIPSetBinaryAndJSON(t *testing.T) {
	bin := buildTestBinaryIPSRS(t, []string{"1.0.1.0/24", "203.0.113.0/24", "2001:db8::/32"})
	v4, v6, err := ExtractSRSIPSet(bin)
	if err != nil {
		t.Fatalf("ExtractSRSIPSet binary failed: %v", err)
	}
	if len(v4) != 2 || v4[0] != "1.0.1.0/24" || v4[1] != "203.0.113.0/24" {
		t.Fatalf("unexpected v4: %v", v4)
	}
	if len(v6) != 1 || v6[0] != "2001:db8::/32" {
		t.Fatalf("unexpected v6: %v", v6)
	}

	jsonData := []byte(`{"version":1,"rules":[{"ip_cidr":["10.0.0.0/8","fc00::/7"]}]}`)
	v4j, v6j, err := ExtractSRSIPSet(jsonData)
	if err != nil {
		t.Fatalf("ExtractSRSIPSet json failed: %v", err)
	}
	if len(v4j) != 1 || v4j[0] != "10.0.0.0/8" || len(v6j) != 1 || v6j[0] != "fc00::/7" {
		t.Fatalf("unexpected json sets: v4=%v v6=%v", v4j, v6j)
	}
}

func TestSanitizeGeoSetIdent(t *testing.T) {
	if got := SanitizeGeoSetIdent("cn"); got != "cn" {
		t.Fatalf("got %q", got)
	}
	if got := SanitizeGeoSetIdent("geolocation-!cn"); got != "geolocation_not_cn" {
		t.Fatalf("got %q", got)
	}
}
