package protocol

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
)

func TestBuildParseRecords(t *testing.T) {
	rec, err := buildRecord(ctAppData, []byte("payload"))
	if err != nil {
		t.Fatalf("buildRecord: %v", err)
	}
	if rec[0] != ctAppData || binary.BigEndian.Uint16(rec[1:3]) != recordVersion || binary.BigEndian.Uint16(rec[3:5]) != 7 {
		t.Fatalf("buildRecord header = %x", rec[:5])
	}
	if _, err := buildRecord(ctAppData, make([]byte, 0x10000)); err == nil {
		t.Fatal("buildRecord(oversized) = nil error, want error")
	}
	multi := append(append([]byte{}, rec...), rec...)
	multi = append(multi, 0xde, 0xad) // trailing garbage stops parsing
	recs, consumed := parseRecords(multi)
	if len(recs) != 2 || consumed != 2*len(rec) {
		t.Fatalf("parseRecords = %d records, consumed %d", len(recs), consumed)
	}
	if string(recs[0].Payload) != "payload" || string(recs[1].Payload) != "payload" {
		t.Fatalf("parseRecords payload = %q", recs[0].Payload)
	}
	// Unknown content type / bad version / truncated length stop parsing.
	for _, bad := range [][]byte{
		{0x01, 0xf1, 0x03, 0x00, 0x00},
		{ctAppData, 0x00, 0x00, 0x00, 0x00},
		{ctAppData, 0xf1, 0x03, 0x00, 0x10, 1, 2},
		{ctAppData, 0xf1, 0x03},
	} {
		if rs, n := parseRecords(bad); len(rs) != 0 || n != 0 {
			t.Fatalf("parseRecords(bad %x) = (%v, %d)", bad, rs, n)
		}
	}
	for _, ct := range []byte{ctAlert, ctHandshake, ctAppData, ctPSKHandshake, 0x14} {
		if !knownContentType(ct) {
			t.Fatalf("knownContentType(%x) = false", ct)
		}
	}
	if knownContentType(0x99) {
		t.Fatal("knownContentType(0x99) = true")
	}
}

func TestHandshakeEncodingParsing(t *testing.T) {
	msg := buildHandshake(hsFinished, []byte{1, 2, 3})
	if mt, body, err := splitHandshake(msg); err != nil || mt != hsFinished || !bytes.Equal(body, []byte{1, 2, 3}) {
		t.Fatalf("splitHandshake = (%x, %x, %v)", mt, body, err)
	}
	if _, _, err := splitHandshake([]byte{1, 2}); err == nil {
		t.Fatal("splitHandshake(short) = nil error")
	}
	if _, _, err := splitHandshake([]byte{0, 0, 0, 0, 1}); err == nil {
		t.Fatal("splitHandshake(zero len) = nil error")
	}
	if _, _, err := splitHandshake([]byte{0, 0, 0, 5, 1, 2}); err == nil {
		t.Fatal("splitHandshake(truncated) = nil error")
	}

	fin, err := buildFinished(bytes.Repeat([]byte{0xaa}, 32))
	if err != nil {
		t.Fatalf("buildFinished: %v", err)
	}
	if _, err := buildFinished(make([]byte, 10)); err == nil {
		t.Fatal("buildFinished(short) = nil error")
	}
	mt, body, err := splitHandshake(fin)
	if err != nil || mt != hsFinished {
		t.Fatalf("splitHandshake(finished) = (%x, %v)", mt, err)
	}
	got, err := parseFinished(body)
	if err != nil || !bytes.Equal(got, bytes.Repeat([]byte{0xaa}, 32)) {
		t.Fatalf("parseFinished = (%x, %v)", got, err)
	}
	if _, err := parseFinished([]byte{1}); err == nil {
		t.Fatal("parseFinished(short) = nil error")
	}
	if _, err := parseFinished([]byte{0, 40, 1, 2}); err == nil {
		t.Fatal("parseFinished(truncated) = nil error")
	}

	random := bytes.Repeat([]byte{0x11}, 32)
	g1 := bytes.Repeat([]byte{0x01}, keyLen)
	g2 := bytes.Repeat([]byte{0x02}, keyLen)
	ch, err := buildClientHello(random, 123, g1, g2)
	if err != nil {
		t.Fatalf("buildClientHello: %v", err)
	}
	if mt, _, err := splitHandshake(ch); err != nil || mt != hsClientHello {
		t.Fatalf("buildClientHello header = (%x, %v)", mt, err)
	}
	if _, err := buildClientHello(random[:10], 0, g1, g2); err == nil {
		t.Fatal("buildClientHello(short random) = nil error")
	}
	if _, err := buildClientHello(random, 0, g1, g2[:10]); err == nil {
		t.Fatal("buildClientHello(short key) = nil error")
	}
	psk, err := buildPSKClientHello(random, 123, []byte{1, 2, 3})
	if err != nil {
		t.Fatalf("buildPSKClientHello: %v", err)
	}
	if mt, _, err := splitHandshake(psk); err != nil || mt != hsClientHello {
		t.Fatalf("buildPSKClientHello header = (%x, %v)", mt, err)
	}
	if _, err := buildPSKClientHello(random[:5], 0, nil); err == nil {
		t.Fatal("buildPSKClientHello(short random) = nil error")
	}
}

func serverHelloBody(extMode int, pub []byte) []byte {
	body := make([]byte, 0, 128)
	body = append(body, 0x03, 0xf1, 0x00, 0x2b)
	body = append(body, make([]byte, 32)...)
	if extMode == 0 {
		ext := []byte{extKeyShare, 0, 0, 0, 0, 0, 0}
		var g [4]byte
		binary.BigEndian.PutUint32(g[:], groupSecP256R1)
		ext = append(ext, g[:]...)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(pub)))
		ext = append(ext, l[:]...)
		ext = append(ext, pub...)
		var el [4]byte
		binary.BigEndian.PutUint32(el[:], uint32(len(ext)))
		body = append(body, el[:]...)
		body = append(body, ext...)
	} else {
		// Legacy key share list: 2 zero bytes + 0x41 + 0x04 + 65 byte pub key,
		// with a non-keyshare extension header that forces extractKeyShares.
		keys := append([]byte{0x00, 0x00, 0x41, 0x04}, pub[1:]...)
		keys = append(keys, make([]byte, 66)...)
		ext := append([]byte{0x05}, keys...)
		var el [4]byte
		binary.BigEndian.PutUint32(el[:], uint32(len(ext)))
		body = append(body, el[:]...)
		body = append(body, ext...)
	}
	return body
}

func TestParseServerHello(t *testing.T) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()

	sh, err := parseServerHello(serverHelloBody(0, pub))
	if err != nil {
		t.Fatalf("parseServerHello(extension) error = %v", err)
	}
	if sh.ServerGroup != groupSecP256R1 || !bytes.Equal(sh.ServerPubKey, pub) {
		t.Fatalf("parseServerHello(extension) = %+v", sh)
	}

	sh, err = parseServerHello(serverHelloBody(1, pub))
	if err != nil {
		t.Fatalf("parseServerHello(legacy list) error = %v", err)
	}
	if !bytes.Equal(sh.ServerPubKey, pub) {
		t.Fatalf("parseServerHello(legacy list) pub mismatch: %x vs %x", sh.ServerPubKey, pub)
	}

	// Direct extractKeyShares success.
	blob := append([]byte{0x00, 0x41, 0x04}, pub[1:]...)
	if keys := extractKeyShares(blob); len(keys) != 1 || !bytes.Equal(keys[0], pub) {
		t.Fatalf("extractKeyShares = %d keys", len(keys))
	}

	if _, err := parseServerHello(make([]byte, 10)); err == nil {
		t.Fatal("parseServerHello(short) = nil error")
	}
	// Extension length truncated.
	short := make([]byte, 40)
	binary.BigEndian.PutUint32(short[36:40], 100)
	if _, err := parseServerHello(short); err == nil {
		t.Fatal("parseServerHello(ext truncated) = nil error")
	}
	// Keyshare extension truncated at various points.
	for _, extLen := range []int{1, 4, 8, 10} {
		b := make([]byte, 40)
		b = append(b, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
		b = b[:40]
		var el [4]byte
		binary.BigEndian.PutUint32(el[:], uint32(extLen))
		copy(b[36:40], el[:])
		ext := []byte{extKeyShare, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		b = append(b, ext[:extLen]...)
		if _, err := parseServerHello(b); err == nil {
			t.Fatalf("parseServerHello(truncated ext len=%d) = nil error", extLen)
		}
	}
}

func TestParseNewSessionTicket(t *testing.T) {
	if got := parseNewSessionTicket(nil); got != nil {
		t.Fatalf("parseNewSessionTicket(nil) = %v", got)
	}
	entry := []byte{1, 0, 0, 0, 60, 0xaa, 0xbb}
	body := []byte{1}
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(entry)))
	body = append(body, l[:]...)
	body = append(body, entry...)
	// Second entry is malformed and stops parsing.
	body = append(body, 0, 0, 0, 2, 1, 2)
	tickets := parseNewSessionTicket(body)
	if len(tickets) != 1 || tickets[0].PSKType != 1 || tickets[0].Lifetime != 60 || !bytes.Equal(tickets[0].TicketEntry, entry) {
		t.Fatalf("parseNewSessionTicket = %+v", tickets)
	}
}

func TestShortlinkPacketEncoding(t *testing.T) {
	pkt := buildShortlink(cmdManualAuth, 7, []byte("body"), 0)
	if binary.BigEndian.Uint16(pkt[6:8]) != defaultVer {
		t.Fatalf("default ver = %x", binary.BigEndian.Uint16(pkt[6:8]))
	}
	sp, err := parseShortlink(pkt)
	if err != nil {
		t.Fatalf("parseShortlink: %v", err)
	}
	if sp.Cmd != cmdManualAuth || sp.Seq != 7 || string(sp.Body) != "body" || sp.TotalLen != len(pkt) {
		t.Fatalf("parseShortlink = %+v", sp)
	}
	if _, err := parseShortlink([]byte{1, 2}); err == nil {
		t.Fatal("parseShortlink(short) = nil error")
	}
	bad := append([]byte{}, pkt...)
	binary.BigEndian.PutUint32(bad[:4], uint32(len(pkt)+5))
	if _, err := parseShortlink(bad); err == nil {
		t.Fatal("parseShortlink(truncated) = nil error")
	}
}

func TestRecordAEADHelpers(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 16)
	iv := bytes.Repeat([]byte{0x44}, 12)
	plt := []byte("record secret")

	var nb [aesIVLen]byte
	n1 := append([]byte(nil), nonceInto(&nb, iv, 9)...)
	if len(n1) != 12 || bytes.Equal(n1, iv) {
		t.Fatalf("nonceInto = %x", n1)
	}
	if n2 := nonceInto(&nb, iv, 9); !bytes.Equal(n2, n1) {
		t.Fatalf("nonceInto not deterministic")
	}
	n3 := nonceInto(&nb, iv, 10)
	if bytes.Equal(n3, n1) {
		t.Fatalf("nonceInto same for different seq")
	}

	ct, err := encryptRecordPayload(key, iv, 3, ctAppData, plt)
	if err != nil {
		t.Fatalf("encryptRecordPayload: %v", err)
	}
	got, err := decryptRecordPayload(key, iv, 3, ctAppData, ct)
	if err != nil || !bytes.Equal(got, plt) {
		t.Fatalf("decryptRecordPayload = (%q, %v)", got, err)
	}
	if _, err := decryptRecordPayload(key, iv, 4, ctAppData, ct); err == nil {
		t.Fatal("decryptRecordPayload(wrong seq) = nil error")
	}
	if _, err := decryptRecordPayload(key, iv, 3, ctAlert, ct); err == nil {
		t.Fatal("decryptRecordPayload(wrong content type) = nil error")
	}
	if _, err := encryptRecordPayload([]byte("bad"), iv, 1, ctAppData, plt); err == nil {
		t.Fatal("encryptRecordPayload(bad key) = nil error")
	}
	if _, err := decryptRecordPayload([]byte("bad"), iv, 1, ctAppData, ct); err == nil {
		t.Fatal("decryptRecordPayload(bad key) = nil error")
	}

	g, err := newAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	ctAEAD, err := encryptRecordPayloadAEAD(g, iv, 5, ctHandshake, plt)
	if err != nil {
		t.Fatal(err)
	}
	got, err = decryptRecordPayloadAEAD(g, iv, 5, ctHandshake, ctAEAD)
	if err != nil || !bytes.Equal(got, plt) {
		t.Fatalf("AEAD record roundtrip = (%q, %v)", got, err)
	}
	if _, err := newAESGCM([]byte("short")); err == nil {
		t.Fatal("newAESGCM(short key) = nil error")
	}
}

func TestAESGCMLayout(t *testing.T) {
	key := bytes.Repeat([]byte{0x55}, 16)
	aad := []byte("aad")
	plt := []byte("layout plaintext")
	blob, err := aesGCMEncryptLayout(key, aad, plt)
	if err != nil {
		t.Fatalf("aesGCMEncryptLayout: %v", err)
	}
	if len(blob) != len(plt)+12+16 {
		t.Fatalf("layout len = %d, want %d", len(blob), len(plt)+28)
	}
	got, err := aesGCMDecryptLayout(key, aad, blob)
	if err != nil || !bytes.Equal(got, plt) {
		t.Fatalf("aesGCMDecryptLayout = (%q, %v)", got, err)
	}
	if _, err := aesGCMDecryptLayout(key, []byte("other"), blob); err == nil {
		t.Fatal("aesGCMDecryptLayout(wrong aad) = nil error")
	}
	if _, err := aesGCMDecryptLayout(key, aad, blob[:10]); err == nil {
		t.Fatal("aesGCMDecryptLayout(short) = nil error")
	}
	if _, err := aesGCMDecryptLayout([]byte("bad"), aad, blob); err == nil {
		t.Fatal("aesGCMDecryptLayout(bad key) = nil error")
	}
	if _, err := aesGCMEncryptLayout([]byte("bad"), aad, plt); err == nil {
		t.Fatal("aesGCMEncryptLayout(bad key) = nil error")
	}
	g, err := newAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aesGCMDecryptLayoutAEAD(g, aad, blob[:20]); err == nil {
		t.Fatal("aesGCMDecryptLayoutAEAD(short) = nil error")
	}
	blob2, err := aesGCMEncryptLayoutAEAD(g, nil, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := aesGCMDecryptLayoutAEAD(g, nil, blob2); err != nil || string(got) != "x" {
		t.Fatalf("AEAD layout roundtrip = (%q, %v)", got, err)
	}
}

func TestHKDAndPSKHelpers(t *testing.T) {
	secret := bytes.Repeat([]byte{0x11}, 32)
	hs := bytes.Repeat([]byte{0x22}, 32)
	master := deriveMaster(secret, hs)
	if len(master) != 32 {
		t.Fatalf("deriveMaster len = %d", len(master))
	}
	hk := deriveHandshakeKeys(secret, hs)
	if len(hk.ClientKey) != 16 || len(hk.ServerKey) != 16 || len(hk.ClientIV) != 12 || len(hk.ServerIV) != 12 {
		t.Fatalf("deriveHandshakeKeys = %+v", hk)
	}
	ak := deriveAppKeys(master, hs)
	if len(ak.ClientKey) != 16 || len(ak.ServerIV) != 12 {
		t.Fatalf("deriveAppKeys = %+v", ak)
	}
	if bytes.Equal(hk.ClientKey, hk.ServerKey) {
		t.Fatal("handshake client/server keys must differ")
	}
	vd1 := finishedVerifyData(secret, true, hs)
	vd2 := finishedVerifyData(secret, false, hs)
	if len(vd1) != 32 || bytes.Equal(vd1, vd2) {
		t.Fatalf("finishedVerifyData = %x / %x", vd1, vd2)
	}
	if bytes.Equal(derivePSK(secret, hs, 1), derivePSK(secret, hs, 2)) {
		t.Fatal("access/refresh PSK must differ")
	}
	one := derivePSKOneWayKeys(secret, labelEarlyKeys, hs)
	if len(one.Key) != 16 || len(one.IV) != 12 {
		t.Fatalf("derivePSKOneWayKeys = %+v", one)
	}
	if len(hkdfExtract(secret, hs)) != 32 {
		t.Fatal("hkdfExtract len != 32")
	}
}

func TestMmttlsSecret(t *testing.T) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := mmtlsSecret(priv, priv.PublicKey().Bytes())
	if err != nil || len(s) != 32 {
		t.Fatalf("mmtlsSecret = (%d, %v)", len(s), err)
	}
	if _, err := mmtlsSecret(priv, []byte{1, 2, 3}); err == nil {
		t.Fatal("mmtlsSecret(bad pub) = nil error")
	}
}

func TestShortlinkRejectionErrors(t *testing.T) {
	transport := &ShortlinkRejectedError{Code: 4, Transport: true}
	if transport.Error() != "shortlink transport rejected: code=4" {
		t.Fatalf("transport error text = %q", transport.Error())
	}
	if IsApplicationRequestRejection(transport) {
		t.Fatal("transport rejection classified as application rejection")
	}
	app := &ShortlinkRejectedError{Code: -14}
	if app.Error() != "shortlink application rejected: code=-14" {
		t.Fatalf("application error text = %q", app.Error())
	}
	if !IsApplicationRequestRejection(app) {
		t.Fatal("application rejection not classified as application rejection")
	}
	if IsApplicationRequestRejection(errors.New("other")) {
		t.Fatal("plain error classified as application rejection")
	}
}
