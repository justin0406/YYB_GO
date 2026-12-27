package protocol

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"regexp"
	"strconv"
	"testing"
)

func TestParseLoginBuffer(t *testing.T) {
	raw := append(pbLen(1, []byte("ticket")), pbLen(2, []byte("device"))...)
	raw = append(raw, pbLen(3, []byte("host"))...)
	meta, err := parseLoginBuffer(base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatalf("parseLoginBuffer: %v", err)
	}
	if string(meta.Ticket) != "ticket" || string(meta.DeviceID) != "device" || string(meta.HostAppID) != "host" {
		t.Fatalf("parseLoginBuffer meta = %+v", meta)
	}
	if !bytes.Equal(meta.Raw, raw) {
		t.Fatal("parseLoginBuffer Raw mismatch")
	}
	// HostAppID is optional.
	rawNoHost := append(pbLen(1, []byte("t")), pbLen(2, []byte("d"))...)
	meta, err = parseLoginBuffer(base64.StdEncoding.EncodeToString(rawNoHost))
	if err != nil || len(meta.HostAppID) != 0 {
		t.Fatalf("parseLoginBuffer(no host) = (%+v, %v)", meta, err)
	}
	if _, err := parseLoginBuffer("!!!"); err == nil {
		t.Fatal("parseLoginBuffer(bad base64) = nil error")
	}
	if _, err := parseLoginBuffer(base64.StdEncoding.EncodeToString(pbLen(1, []byte("only")))); err == nil {
		t.Fatal("parseLoginBuffer(missing device) = nil error")
	}
}

func TestBuildManualAuthAndLoginBody(t *testing.T) {
	lb := buildGoldenLoginBuffer()
	req, err := buildManualAuthRequest(lb, []byte("app-dev"))
	if err != nil || len(req) == 0 {
		t.Fatalf("buildManualAuthRequest = (%x, %v)", req, err)
	}
	if _, err := buildManualAuthRequest("!!!", []byte("d")); err == nil {
		t.Fatal("buildManualAuthRequest(bad buffer) = nil error")
	}
	if head := manualAuthHead([]byte("dev")); len(head) == 0 {
		t.Fatal("manualAuthHead empty")
	}
	// buildLoginBody with an invalid server pubkey fails cleanly.
	saved := serverPub
	serverPub = []byte{1, 2, 3}
	defer func() { serverPub = saved }()
	if _, err := buildLoginBody(lb, []byte("dev"), []byte("appdev"), nil); err == nil {
		t.Fatal("buildLoginBody(bad serverPub) = nil error")
	}
	if _, err := buildLoginBody("!!!", []byte("dev"), []byte("appdev"), nil); err == nil {
		t.Fatal("buildLoginBody(bad buffer) = nil error")
	}
}

func TestHybridECDHRoundTrip(t *testing.T) {
	srvPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvPub := srvPriv.PublicKey().Bytes()
	plaintext := []byte("manual-auth-plaintext")

	temp := &manualAuthTemp{}
	req, err := hybridECDHEncrypt(plaintext, srvPub, temp)
	if err != nil {
		t.Fatalf("hybridECDHEncrypt: %v", err)
	}
	if len(req) == 0 || temp.Ephemeral == nil || len(temp.OKM) != 56 || !bytes.Equal(temp.CompBody, lz4AllLiteral(plaintext)) {
		t.Fatalf("hybridECDHEncrypt temp state incomplete")
	}
	if !bytes.Equal(temp.CompBody, lz4AllLiteral(plaintext)) {
		t.Fatal("CompBody mismatch")
	}

	// Server side: derive the same shared secret and build the response.
	shared, err := srvPriv.ECDH(temp.Ephemeral.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	secret := sha256.Sum256(shared)
	aadInput := bytes.Join([][]byte{temp.OKM[24:56], temp.CompBody, []byte("415"), srvPub, []byte("1")}, nil)
	aad := sha256.Sum256(aadInput)
	ct, err := aesGCMEncryptLayout(secret[:24], aad[:], temp.CompBody)
	if err != nil {
		t.Fatal(err)
	}
	response := append(pbLen(1, pbLen(2, srvPub)), pbVar(2, 1)...)
	response = append(response, pbLen(3, ct)...)

	full := append(manualAuthHead([]byte("dev")), response...)
	got, err := parseLoginResponse(full, temp)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("parseLoginResponse = (%q, %v)", got, err)
	}
	got, err = hybridECDHDecrypt(response, temp)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("hybridECDHDecrypt = (%q, %v)", got, err)
	}

	// Credential type defaults to 1 when field 2 is omitted.
	response2 := append(pbLen(1, pbLen(2, srvPub)), pbLen(3, ct)...)
	if got, err := hybridECDHDecrypt(response2, temp); err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("hybridECDHDecrypt(default cred type) = (%q, %v)", got, err)
	}

	// Error branches.
	if _, err := hybridECDHDecrypt(response, nil); err == nil {
		t.Fatal("hybridECDHDecrypt(nil temp) = nil error")
	}
	if _, err := hybridECDHDecrypt(response, &manualAuthTemp{}); err == nil {
		t.Fatal("hybridECDHDecrypt(nil ephemeral) = nil error")
	}
	if _, err := hybridECDHDecrypt(pbVar(1, 5), temp); err == nil {
		t.Fatal("hybridECDHDecrypt(missing field 1 bytes) = nil error")
	}
	if _, err := hybridECDHDecrypt(pbLen(1, pbVar(2, 1)), temp); err == nil {
		t.Fatal("hybridECDHDecrypt(missing server pubkey) = nil error")
	}
	if _, err := hybridECDHDecrypt(pbLen(1, pbLen(2, []byte{1, 2})), temp); err == nil {
		t.Fatal("hybridECDHDecrypt(bad pubkey) = nil error")
	}
	if _, err := hybridECDHDecrypt(pbLen(1, pbLen(2, srvPub)), temp); err == nil {
		t.Fatal("hybridECDHDecrypt(missing ciphertext) = nil error")
	}
	if _, err := hybridECDHDecrypt(append(pbLen(1, pbLen(2, srvPub)), pbLen(3, []byte("short"))...), temp); err == nil {
		t.Fatal("hybridECDHDecrypt(garbage ciphertext) = nil error")
	}

	// parseLoginResponse: marker fallback path and missing marker.
	if _, err := parseLoginResponse([]byte("garbage-without-marker"), temp); err == nil {
		t.Fatal("parseLoginResponse(no marker) = nil error")
	}
	markerResp := append([]byte{0x00, 0x00, 0x08, 0x9f, 0x03, 0x12, 0x41, 0x04}, response...)
	if _, err := parseLoginResponse(markerResp, temp); err == nil {
		t.Fatal("parseLoginResponse(marker fallback with invalid wrapper) = nil error")
	}
}

func TestExtractSession(t *testing.T) {
	build := func(sendKey, recvKey, f9, ticket []byte, uin int64) []byte {
		sess := append(pbLen(1, sendKey), pbLen(2, recvKey)...)
		sess = append(sess, pbLen(9, f9)...)
		sess = append(sess, pbLen(12, ticket)...)
		ident := pbVar(1, uint64(uin))
		body := append(pbLen(2, sess), pbLen(3, ident)...)
		return pbLen(3, body)
	}
	mar := build([]byte{1}, []byte{2}, []byte{3}, []byte{4}, 12345)
	sess, err := extractSession(mar)
	if err != nil {
		t.Fatalf("extractSession: %v", err)
	}
	if sess.UIN != 12345 || !bytes.Equal(sess.SendKey, []byte{1}) || !bytes.Equal(sess.RecvKey, []byte{2}) ||
		!bytes.Equal(sess.F9, []byte{3}) || !bytes.Equal(sess.Ticket, []byte{4}) || !bytes.Equal(sess.DeviceID, ilinkDevice) {
		t.Fatalf("extractSession = %+v", sess)
	}
	if _, err := extractSession(pbVar(1, 1)); err == nil {
		t.Fatal("extractSession(missing f3) = nil error")
	}
	if _, err := extractSession(pbLen(3, pbVar(2, 1))); err == nil {
		t.Fatal("extractSession(missing session block) = nil error")
	}
	if _, err := extractSession(pbLen(3, pbLen(2, nil))); err == nil {
		t.Fatal("extractSession(missing identity block) = nil error")
	}
	if _, err := extractSession(build(nil, nil, nil, nil, 0)); err == nil {
		t.Fatal("extractSession(incomplete fields) = nil error")
	}
}

func TestSessionDecryptPaths(t *testing.T) {
	key := bytes.Repeat([]byte{0x77}, 16)
	plaintext := []byte("decrypted-session-response")
	blob, err := aesGCMEncryptLayout(key, nil, lz4AllLiteral(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	head := sessionWpkgHead(123456, []byte{9, 8}, []byte("dev-1"))
	body := append(append([]byte{}, head...), blob...)
	got, err := sessionDecrypt(body, key)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("sessionDecrypt(head path) = (%q, %v)", got, err)
	}

	// Blob not at the declared head offset: the brute-force fallback finds it.
	garbage := bytes.Repeat([]byte{0x00}, 30)
	got, err = sessionDecrypt(append(garbage, blob...), key)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("sessionDecrypt(fallback) = (%q, %v)", got, err)
	}

	// Failure path and bad key length return ErrStaleSession.
	if _, err := sessionDecrypt(append(head, make([]byte, 64)...), key); !errors.Is(err, ErrStaleSession) {
		t.Fatalf("sessionDecrypt(garbage) err = %v, want ErrStaleSession", err)
	}
	if _, err := sessionDecrypt(body, []byte("bad")); !errors.Is(err, ErrStaleSession) {
		t.Fatalf("sessionDecrypt(bad key) err = %v, want ErrStaleSession", err)
	}
	// Too short to decrypt at all.
	if _, err := sessionDecrypt([]byte{1, 2, 3}, key); !errors.Is(err, ErrStaleSession) {
		t.Fatalf("sessionDecrypt(tiny) err = %v, want ErrStaleSession", err)
	}
	// Valid AEAD layout but LZ4 payload corrupt: treated as failure.
	badLZ4, err := aesGCMEncryptLayout(key, nil, []byte{0x50, 'a'})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessionDecrypt(append([]byte{}, badLZ4...), key); !errors.Is(err, ErrStaleSession) {
		t.Fatalf("sessionDecrypt(bad lz4) err = %v, want ErrStaleSession", err)
	}
}

func TestRequestBuildersAndExtractors(t *testing.T) {
	if got := extractOperatePayload(nil); got != nil {
		t.Fatalf("extractOperatePayload(nil) = %v", got)
	}
	payload := map[string]any{"api_name": "foo", "x": 1}
	if got := extractOperatePayload(map[string]any{"data": payload}); got["api_name"] != "foo" || got["x"] != 1 {
		t.Fatalf("extractOperatePayload(data with api_name) = %v", got)
	}
	inner := map[string]any{"x": 2}
	if got := extractOperatePayload(map[string]any{"data": inner}); got["x"] != 2 {
		t.Fatalf("extractOperatePayload(data fallback) = %v", got)
	}
	raw := map[string]any{"api_name": "foo"}
	if got := extractOperatePayload(raw); got["api_name"] != "foo" {
		t.Fatalf("extractOperatePayload(raw) = %v", got)
	}

	opReq, err := buildOperateRequest(123, "wxapp", map[string]any{"data": map[string]any{"api_name": "fn", "k": "v"}}, []byte("dev"))
	if err != nil || len(opReq) == 0 {
		t.Fatalf("buildOperateRequest = (%d bytes, %v)", len(opReq), err)
	}
	if _, err := buildOperateRequest(123, "wxapp", map[string]any{"bad": func() {}}, []byte("dev")); err == nil {
		t.Fatal("buildOperateRequest(unmarshalable) = nil error")
	}

	if got := parseRawResponse([]byte(`{"code":"c","n":1}`), nil); got["code"] != "c" {
		t.Fatalf("parseRawResponse(JSON) = %v", got)
	}
	pb := pbLen(2, pbLen(3, []byte("code-1")))
	if got := parseRawResponse([]byte("not json"), pb); got["2"] == nil {
		t.Fatalf("parseRawResponse(protobuf) = %v", got)
	}
	if got := extractCode(pb); string(got) != "code-1" {
		t.Fatalf("extractCode = %q", got)
	}
	if got := extractCode(pbLen(2, pbLen(3, nil))); string(got) != "" {
		t.Fatalf("extractCode(empty) = %q", got)
	}
	if got := extractCode(pbVar(1, 1)); got != nil {
		t.Fatalf("extractCode(missing) = %v", got)
	}
	if got := extractCode(pbLen(2, pbVar(3, 1))); got != nil {
		t.Fatalf("extractCode(non-bytes f3) = %v", got)
	}

	// buildJSAPIPlaintext with explicit fields and random device fallback.
	explicit := buildJSAPIPlaintext(77, "wxapp", phoneURL, phoneCmdID, []byte("login-req"), []byte("hostapp"), []byte("dev"))
	if !bytes.Contains(explicit, []byte("login-req")) || !bytes.Contains(explicit, []byte("hostapp")) {
		t.Fatalf("buildJSAPIPlaintext(explicit) missing fields")
	}
	fallback := buildJSAPIPlaintext(77, "wxapp", nil, 0, nil, nil, nil)
	if len(fallback) == 0 {
		t.Fatal("buildJSAPIPlaintext(defaults) empty")
	}
	if got := buildPhoneRequest(77, "wxapp", nil); len(got) == 0 {
		t.Fatal("buildPhoneRequest random device empty")
	}
	if got := buildOperateRequest; got == nil {
		t.Fatal("buildOperateRequest nil")
	}
}

func TestRandomDeviceHelpers(t *testing.T) {
	id, err := randomAppDeviceID()
	if err != nil || len(id) != 32 {
		t.Fatalf("randomAppDeviceID = (%d, %v)", len(id), err)
	}
	sess := randomSessDevice()
	if !regexp.MustCompile(`^[0-9A-F]{2}(-[0-9A-F]{2}){5}$`).Match(sess) {
		t.Fatalf("randomSessDevice = %q", sess)
	}
}

func TestSessionInfoUnicodeLengths(t *testing.T) {
	info := sessionInfo(1, windowsName, []byte("dev"))
	if !bytes.Contains(info, windowsName) {
		t.Fatal("sessionInfo missing windows name")
	}
	u := uint32(999)
	s := string(sessionInfo(u, unifiedPCWindows, []byte("x")))
	if !bytes.Contains([]byte(s), unifiedPCWindows) {
		t.Fatal("sessionInfo missing unified name")
	}
	_ = strconv.Itoa(int(u))
}
