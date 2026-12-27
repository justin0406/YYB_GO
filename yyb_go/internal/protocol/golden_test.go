package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad golden hex %q: %v", s, err)
	}
	return b
}

// TestGoldenWireBytes pins deterministic protocol encodings to byte literals
// captured before the performance work. Any change to these bytes is a wire
// format change and must be treated as a protocol regression.
func TestGoldenWireBytes(t *testing.T) {
	cases := []struct {
		name string
		got  []byte
		want string
	}{
		{
			name: "sessionWpkgHead default device",
			got:  sessionWpkgHead(123456789, []byte{1, 2, 3}, nil),
			want: "01010102959aef3a0300040005818220060b0700080009000a010b000c000d001100120114e00b150016959aef3a170019101a041c011d011e00000e001817696c696e6b6170705f30363030303062376239336636631b03010203005c",
		},
		{
			name: "sessionWpkgHead custom device",
			got:  sessionWpkgHead(1234567890123456789, []byte{0xaa, 0xbb, 0xcc, 0xdd}, []byte("dev-123")),
			want: "010101029582a6efc79e8491110300040005818220060b0700080009000a010b000c000d001100120114e00b1500169582a6efc79e849111170019101a041c011d011e00000e0018076465762d3132331b04aabbccdd0057",
		},
		{
			name: "sessionWpkgHead zero uin",
			got:  sessionWpkgHead(0, nil, []byte("x")),
			want: "01010102000300040005818220060b0700080009000a010b000c000d001100120114e00b15001600170019101a041c011d011e00000e001801781b00003d",
		},
		{
			name: "manualAuthHead",
			got:  manualAuthHead([]byte("device-1")),
			want: "01010102000300040005818220060b0700080009000a010b000c000d001100120114e00b15001600170019111a041c011d011e00000e0018086465766963652d311b000044",
		},
		{
			name: "buildShortlink",
			got:  buildShortlink(transferCmd, 0, []byte("body"), 0),
			want: "000000141110076d00000b4100000000626f6479",
		},
		{
			name: "lz4AllLiteral short",
			got:  lz4AllLiteral([]byte("hello")),
			want: "5068656c6c6f",
		},
		{
			name: "buildJSAPIPlaintext",
			got:  buildJSAPIPlaintext(998877665544332211, "wx123", nil, 0, nil, nil, []byte("AA-BB-CC-DD-EE-FF")),
			want: "0a360a0a73657373696f6e6b657910b3c7dde60c1a1141412d42422d43432d44442d45452d464620ff8d9c98062a0757696e646f77733000121b2f6367692d62696e2f6d6d62697a2d62696e2f6a732d6c6f67696e1a1277786434343937373332386233366536343720052a500a3f0a0a73657373696f6e6b657910b3c7dde60c1a1141412d42422d43432d44442d45452d464620ff8d9c98062a10556e6966696564504357696e646f777330001205777831323320012a00320038013205777831323338850840d1f28080064a1157696e646f777378576562506c7567696e50d1f2c49102",
		},
		{
			name: "buildPhoneRequest",
			got:  buildPhoneRequest(998877665544332211, "wx123", []byte("AA-BB-CC-DD-EE-FF")),
			want: "0a360a0a73657373696f6e6b657910b3c7dde60c1a1141412d42422d43432d44442d45452d464620ff8d9c98062a0757696e646f7773300012242f6367692d62696e2f6d6d62697a2d62696e2f6a732d67657475736572777870686f6e651a1277786434343937373332386233366536343720052a500a3f0a0a73657373696f6e6b657910b3c7dde60c1a1141412d42422d43432d44442d45452d464620ff8d9c98062a10556e6966696564504357696e646f777330001205777831323320012a00320038013205777831323338fc0740d1f28080064a1157696e646f777378576562506c7567696e50d1f2c49102",
		},
		{
			name: "sessionInfo",
			got:  sessionInfo(12345, []byte("Win"), []byte("Dev")),
			want: "0a0a73657373696f6e6b657910b9601a0344657620ff8d9c98062a0357696e3000",
		},
		{
			name: "buildManualAuthRequest",
			got:  mustManualAuthRequest(t),
			want: "0a0b0a0661707064657610ed0e1a0a0a087469636b65742d782004320038004006",
		},
		{
			name: "buildPSKClientHello",
			got:  mustPSKClientHello(t),
			want: "0000003d0103f10100a800000000000000000000000000000000000000000000000000000000000000006553f1000000000f010000000a000f0100000003090807",
		},
		{
			name: "buildClientHello",
			got:  mustClientHello(t),
			want: "000000d00103f101c02b00000000000000000000000000000000000000000000000000000000000000006553f100000000a2010000009d00100200000047000000010041000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40000000470000000200410708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464700000001",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := mustHex(t, tc.want)
			if !bytes.Equal(tc.got, want) {
				t.Fatalf("%s wire bytes changed:\n got %x\nwant %x", tc.name, tc.got, want)
			}
		})
	}

	if got := buildDNSQuery(0, "Windows", 0); got != "clientversion=0&devicetype=Windows&format=json&uin=0" {
		t.Fatalf("buildDNSQuery = %q", got)
	}
	post := httpPost("/mmtls/00000001", "shortcloud.weixin.com", []byte{1, 2, 3})
	wantPost := "POST /mmtls/00000001 HTTP/1.0\r\nAccept: */*\r\nCache-Control: no-cache\r\nConnection: close\r\nContent-Length: 3\r\nContent-Type: application/octet-stream\r\nHost: shortcloud.weixin.com\r\nUpgrade: mmtls\r\nUser-Agent: MicroMessenger Client\r\nX-Online-Host: shortcloud.weixin.com\r\n\r\n\x01\x02\x03"
	if string(post) != wantPost {
		t.Fatalf("httpPost bytes changed:\n got %q\nwant %q", post, wantPost)
	}
}

func buildGoldenLoginBuffer() string {
	raw := append(pbLen(1, []byte("ticket-x")), pbLen(2, []byte("device-1"))...)
	raw = append(raw, pbLen(3, []byte("wxhost"))...)
	return base64.StdEncoding.EncodeToString(raw)
}

func mustManualAuthRequest(t *testing.T) []byte {
	t.Helper()
	b, err := buildManualAuthRequest(buildGoldenLoginBuffer(), []byte("appdev"))
	if err != nil {
		t.Fatalf("buildManualAuthRequest: %v", err)
	}
	return b
}

func mustPSKClientHello(t *testing.T) []byte {
	t.Helper()
	b, err := buildPSKClientHello(make([]byte, 32), 1700000000, []byte{9, 8, 7})
	if err != nil {
		t.Fatalf("buildPSKClientHello: %v", err)
	}
	return b
}

func mustClientHello(t *testing.T) []byte {
	t.Helper()
	g1 := make([]byte, keyLen)
	g2 := make([]byte, keyLen)
	for i := range g1 {
		g1[i] = byte(i)
	}
	for i := range g2 {
		g2[i] = byte(i + 7)
	}
	b, err := buildClientHello(make([]byte, 32), 1700000000, g1, g2)
	if err != nil {
		t.Fatalf("buildClientHello: %v", err)
	}
	return b
}

// referenceSessionWpkgHead is the pre-optimization map-based encoder kept as
// an oracle: the optimized encoder must match it byte for byte.
func referenceSessionWpkgHead(uin int64, f9, deviceID []byte) []byte {
	if len(deviceID) == 0 {
		deviceID = ilinkDevice
	}
	ints := map[int]uint64{
		1: 1, 2: uint64(uin), 3: 0, 4: 0, 5: clientVersion, 6: 11, 7: 0, 8: 0, 9: 0,
		10: 1, 11: 0, 12: 0, 13: 0, 17: 0, 18: 1, 20: 1504, 21: 0, 22: uint64(uin),
		23: 0, 25: 16, 26: 4, 28: 1, 29: 1, 30: 0,
	}
	return wpkgHead(ints, map[int][]byte{14: []byte{}, 24: deviceID, 27: f9})
}

func TestSessionWpkgHeadMatchesReference(t *testing.T) {
	uins := []int64{0, 1, 127, 128, 300, 16383, 16384, 1 << 32, 1<<53 + 1, 9223372036854775807}
	devices := [][]byte{nil, {}, []byte("d"), bytes.Repeat([]byte("x"), 130)}
	f9s := [][]byte{nil, {}, {0}, {0xff, 0x00, 0x7f}, bytes.Repeat([]byte{0xab}, 300)}
	for _, uin := range uins {
		for _, dev := range devices {
			for _, f9 := range f9s {
				got := sessionWpkgHead(uin, f9, dev)
				want := referenceSessionWpkgHead(uin, f9, dev)
				if !bytes.Equal(got, want) {
					t.Fatalf("sessionWpkgHead(uin=%d, dev=%q, f9=%q) mismatch:\n got %x\nwant %x", uin, dev, f9, got, want)
				}
			}
		}
	}
}

func TestBuildTransferPacketRoundTrip(t *testing.T) {
	sess := AppSession{
		SendKey:  bytes.Repeat([]byte{0x11}, 16),
		RecvKey:  bytes.Repeat([]byte{0x22}, 16),
		UIN:      123456789012345,
		F9:       []byte{1, 2, 3},
		DeviceID: []byte("dev-123"),
	}
	plaintext := []byte("hello-transfer-plaintext")
	pkt, err := buildTransferPacket(sess, plaintext)
	if err != nil {
		t.Fatalf("buildTransferPacket: %v", err)
	}
	if int(binary.BigEndian.Uint32(pkt[:4])) != len(pkt)-4 {
		t.Fatalf("outer envelope length mismatch")
	}
	pos := 4
	urlLen := int(binary.BigEndian.Uint16(pkt[pos : pos+2]))
	pos += 2
	if !bytes.Equal(pkt[pos:pos+urlLen], transferURL) {
		t.Fatalf("transfer URL = %q", pkt[pos:pos+urlLen])
	}
	pos += urlLen
	hostLen := int(binary.BigEndian.Uint16(pkt[pos : pos+2]))
	pos += 2
	if !bytes.Equal(pkt[pos:pos+hostLen], transferHost) {
		t.Fatalf("transfer host = %q", pkt[pos:pos+hostLen])
	}
	pos += hostLen
	innerLen := int(binary.BigEndian.Uint32(pkt[pos : pos+4]))
	pos += 4
	inner := pkt[pos : pos+innerLen]
	sp, err := parseShortlink(inner)
	if err != nil {
		t.Fatalf("parseShortlink: %v", err)
	}
	if sp.Cmd != transferCmd || sp.Seq != 0 {
		t.Fatalf("shortlink header = cmd %x seq %x", sp.Cmd, sp.Seq)
	}
	head := referenceSessionWpkgHead(sess.UIN, sess.F9, sess.DeviceID)
	if !bytes.HasPrefix(sp.Body, head) {
		t.Fatalf("shortlink body does not start with expected wpkg head")
	}
	enc := sp.Body[len(head):]
	comp, err := aesGCMDecryptLayout(sess.SendKey, nil, enc)
	if err != nil {
		t.Fatalf("decrypt transfer payload: %v", err)
	}
	got, err := lz4Decompress(comp)
	if err != nil {
		t.Fatalf("lz4Decompress: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("transfer plaintext = %q, want %q", got, plaintext)
	}
}
