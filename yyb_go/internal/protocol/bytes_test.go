package protocol

import (
	"bytes"
	"strings"
	"testing"
)

func TestVarintHelpers(t *testing.T) {
	for _, n := range []uint64{0, 1, 127, 128, 300, 16384, 1 << 35, ^uint64(0) >> 1} {
		enc := varint(n)
		if got := appendVarint(nil, n); !bytes.Equal(got, enc) {
			t.Fatalf("appendVarint(%d) = %x, want %x", n, got, enc)
		}
		v, ni, err := readVarint(enc, 0)
		if err != nil || v != n || ni != len(enc) {
			t.Fatalf("readVarint(%d) = (%d, %d, %v)", n, v, ni, err)
		}
	}
	if _, _, err := readVarint([]byte{0x80}, 0); err == nil {
		t.Fatal("readVarint(truncated) = nil error, want error")
	}
	overflow := bytes.Repeat([]byte{0x80}, 12)
	if _, _, err := readVarint(overflow, 0); err == nil || !strings.Contains(err.Error(), "overflow") {
		t.Fatalf("readVarint(overflow) err = %v, want overflow", err)
	}
	// Reading from the middle of a buffer.
	enc := append([]byte{0xff}, varint(123456)...)
	if v, ni, err := readVarint(enc, 1); err != nil || v != 123456 || ni != len(enc) {
		t.Fatalf("readVarint(offset) = (%d, %d, %v)", v, ni, err)
	}
}

func TestPbParseEdgeCases(t *testing.T) {
	// Bad varint at start.
	if got := pbParse([]byte{0x80}); len(got) != 0 {
		t.Fatalf("pbParse(bad varint) = %v, want empty", got)
	}
	// Truncated length-delimited field.
	if got := pbParse([]byte{0x0a, 0x05, 'a'}); len(got) != 0 {
		t.Fatalf("pbParse(truncated len) = %v, want partial empty", got)
	}
	// Truncated varint value.
	if got := pbParse([]byte{0x08, 0x80}); len(got) != 0 {
		t.Fatalf("pbParse(truncated value) = %v, want empty", got)
	}
	// Unsupported wire type stops parsing.
	got := pbParse(append(pbVar(1, 7), 0x0d))
	if got[1] != int64(7) {
		t.Fatalf("pbParse(wire type) field 1 = %v", got[1])
	}
	// String values become []byte.
	got = pbParse(pbLen(2, []byte("hello")))
	if string(safeBytes(got[2])) != "hello" {
		t.Fatalf("pbParse string field = %v", got[2])
	}
}

func TestLZ4RoundTripAndErrors(t *testing.T) {
	for _, n := range []int{0, 1, 5, 14, 15, 16, 254, 255, 270, 300, 600, 70000} {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte(i*31 + 7)
		}
		comp := lz4AllLiteral(data)
		got, err := lz4Decompress(comp)
		if err != nil {
			t.Fatalf("lz4Decompress(len=%d) error = %v", n, err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("lz4Decompress roundtrip mismatch for len=%d", n)
		}
	}

	// A hand-built block with a match: 4 literals "abcd", then offset 4,
	// match length 4 (token low nibble 0).
	block := []byte{0x40, 'a', 'b', 'c', 'd', 0x04, 0x00}
	got, err := lz4Decompress(block)
	if err != nil || string(got) != "abcdabcd" {
		t.Fatalf("lz4Decompress(match) = (%q, %v), want abcdabcd", got, err)
	}

	// Extended match length with 0xf0 token and extra length bytes.
	block = []byte{0x4f, 'a', 'b', 'c', 'd', 0x04, 0x00}
	block = append(block, 20) // total matchLen = 15 + 4 + 20 = 39
	got, err = lz4Decompress(block)
	want := strings.Repeat("abcd", 10) + "abc" // 4 literals + 39 matched bytes
	if err != nil || string(got) != want {
		t.Fatalf("lz4Decompress(extended match) = (%q, %v), want %q", got, err, want)
	}

	cases := []struct {
		name string
		in   []byte
	}{
		{"truncated literal length", []byte{0xf0, 0xff}},
		{"truncated literals", []byte{0x50, 'a', 'b'}},
		{"truncated offset", []byte{0x10, 'a', 0x01}},
		{"invalid zero offset", []byte{0x40, 'a', 'b', 'c', 'd', 0x00, 0x00}},
		{"offset beyond output", []byte{0x40, 'a', 'b', 'c', 'd', 0x10, 0x00}},
		{"truncated match length", []byte{0x4f, 'a', 'b', 'c', 'd', 0x04, 0x00, 0xff}},
	}
	for _, tc := range cases {
		if _, err := lz4Decompress(tc.in); err == nil {
			t.Fatalf("lz4Decompress(%s) = nil error, want error", tc.name)
		}
	}
}

func TestProtobufToMapAndPrintable(t *testing.T) {
	if !isPrintableShort("{json}") {
		t.Fatal("isPrintableShort(json) = false")
	}
	if isPrintableShort("line1\nline2\ttab") != true {
		t.Fatal("isPrintableShort(whitespace controls) = false")
	}
	if isPrintableShort("hello\x01") {
		t.Fatal("isPrintableShort(control char) = true")
	}
	if isPrintableShort(strings.Repeat("a", 200)) {
		t.Fatal("isPrintableShort(long) = true")
	}
	if isPrintableShort("héllo") {
		t.Fatal("isPrintableShort(non-ascii) = true")
	}
	if !isPrintableShort("") {
		t.Fatal("isPrintableShort(empty) = false, want true (no disallowed rune)")
	}

	var buf []byte
	buf = append(buf, pbVar(1, 42)...)
	buf = append(buf, pbLen(2, []byte("plain text"))...)
	buf = append(buf, pbLen(3, []byte{0xff, 0x00, 0x01})...)
	// Nested message: field 4 contains a valid protobuf message with a
	// non-UTF8 payload so it takes the recursive branch.
	buf = append(buf, pbLen(4, pbLen(1, []byte{0xff, 0xfe}))...)
	// Nested non-decodable bytes fall back to hex.
	buf = append(buf, pbLen(5, []byte{0xff, 0xfe})...)
	out := protobufToMap(buf)
	if out["1"] != uint64(42) {
		t.Fatalf("protobufToMap varint = %v", out["1"])
	}
	if out["2"] != "plain text" {
		t.Fatalf("protobufToMap string = %v", out["2"])
	}
	if m, ok := out["3"].(map[string]any); !ok || m["__bytes__"] == "" {
		t.Fatalf("protobufToMap binary = %v", out["3"])
	}
	if sub, ok := out["4"].(map[string]any); !ok || sub["1"] == nil {
		t.Fatalf("protobufToMap nested = %v", out["4"])
	}
	// len raw >200 non-printable utf8 triggers nested attempt; invalid utf8 enters nested branch:
	if m, ok := out["5"].(map[string]any); !ok || m["__bytes__"] == nil {
		t.Fatalf("protobufToMap nested garbage = %v", out["5"])
	}

	// Truncated inputs return partial results.
	if got := protobufToMap([]byte{0x80}); len(got) != 0 {
		t.Fatalf("protobufToMap(bad varint) = %v", got)
	}
	if got := protobufToMap([]byte{0x08, 0x80}); len(got) != 0 {
		t.Fatalf("protobufToMap(truncated) = %v", got)
	}
	if got := protobufToMap([]byte{0x12, 0x05, 'a'}); len(got) != 0 {
		t.Fatalf("protobufToMap(truncated len) = %v", got)
	}
	if got := protobufToMap([]byte{0x0d}); len(got) != 0 {
		t.Fatalf("protobufToMap(unsupported wire) = %v", got)
	}
}

func TestSafeBytes(t *testing.T) {
	if got := safeBytes([]byte("x")); string(got) != "x" {
		t.Fatalf("safeBytes([]byte) = %q", got)
	}
	if got := safeBytes("y"); string(got) != "y" {
		t.Fatalf("safeBytes(string) = %q", got)
	}
	if got := safeBytes(42); got != nil {
		t.Fatalf("safeBytes(int) = %v, want nil", got)
	}
}
