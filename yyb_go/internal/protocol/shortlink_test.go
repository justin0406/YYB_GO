package protocol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func testPSKEntry(t *testing.T) (pskEntry, []byte) {
	t.Helper()
	psk := bytes.Repeat([]byte{0x42}, 32)
	return pskEntry{
		PSKType:      1,
		PreSharedKey: hex.EncodeToString(psk),
		TicketEntry:  hex.EncodeToString([]byte("ticket-entry-1")),
		Lifetime:     300,
		ExpiredAt:    time.Now().Add(5 * time.Minute).Unix(),
	}, psk
}

func TestBuild0RTTRequest(t *testing.T) {
	entry, psk := testPSKEntry(t)
	envelope := []byte("envelope-bytes")
	body, gotPSK, pskCH, type8, err := build0RTTRequest(entry, envelope)
	if err != nil {
		t.Fatalf("build0RTTRequest: %v", err)
	}
	if !bytes.Equal(gotPSK, psk) || len(type8) == 0 {
		t.Fatalf("build0RTTRequest psk/type8 mismatch")
	}
	recs, consumed := parseRecords(body)
	if len(recs) != 4 || consumed != len(body) {
		t.Fatalf("build0RTTRequest records = %d consumed %d len %d", len(recs), consumed, len(body))
	}
	wantTypes := []byte{ctPSKHandshake, ctPSKHandshake, ctAppData, ctAlert}
	for i, r := range recs {
		if r.ContentType != wantTypes[i] {
			t.Fatalf("record %d type = %x, want %x", i, r.ContentType, wantTypes[i])
		}
	}
	if !bytes.Equal(recs[0].Payload, pskCH) {
		t.Fatal("first record payload != pskCH")
	}
	hEarly := sha256.Sum256(pskCH)
	ek := derivePSKOneWayKeys(psk, labelEarlyKeys, hEarly[:])
	gotType8, err := decryptRecordPayload(ek.Key, ek.IV, 1, ctPSKHandshake, recs[1].Payload)
	if err != nil || !bytes.Equal(gotType8, type8) {
		t.Fatalf("decrypt type8 = (%x, %v)", gotType8, err)
	}
	gotEnv, err := decryptRecordPayload(ek.Key, ek.IV, 2, ctAppData, recs[2].Payload)
	if err != nil || !bytes.Equal(gotEnv, envelope) {
		t.Fatalf("decrypt envelope = (%x, %v)", gotEnv, err)
	}
	gotAlert, err := decryptRecordPayload(ek.Key, ek.IV, 3, ctAlert, recs[3].Payload)
	if err != nil || !bytes.Equal(gotAlert, earlyAlert) {
		t.Fatalf("decrypt alert = (%x, %v)", gotAlert, err)
	}

	bad := entry
	bad.PreSharedKey = "zz"
	if _, _, _, _, err := build0RTTRequest(bad, envelope); err == nil {
		t.Fatal("build0RTTRequest(bad psk hex) = nil error")
	}
	bad = entry
	bad.TicketEntry = "zz"
	if _, _, _, _, err := build0RTTRequest(bad, envelope); err == nil {
		t.Fatal("build0RTTRequest(bad ticket hex) = nil error")
	}
}

func buildTest0RTTPayload(t *testing.T, psk, pskCH, sh []byte, ad []byte) []byte {
	t.Helper()
	trans := bytes.Join([][]byte{pskCH, sh}, nil)
	h := sha256.Sum256(trans)
	hk := derivePSKOneWayKeys(psk, labelHandshakeKeys, h[:])
	appdata, err := encryptRecordPayload(hk.Key, hk.IV, 1, ctAppData, ad)
	if err != nil {
		t.Fatal(err)
	}
	r0, err := buildRecord(ctHandshake, sh)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := buildRecord(ctAppData, appdata)
	if err != nil {
		t.Fatal(err)
	}
	return append(r0, r1...)
}

func TestParse0RTTResponsePaths(t *testing.T) {
	entry, psk := testPSKEntry(t)
	_, _, pskCH, type8, err := build0RTTRequest(entry, []byte("env"))
	if err != nil {
		t.Fatal(err)
	}
	recvKey := bytes.Repeat([]byte{0x24}, 16)

	// No ServerHello record at all.
	r, _ := buildRecord(ctAppData, []byte("x"))
	if _, _, err := parse0RTTResponse(r, psk, pskCH, type8, recvKey); err == nil || !strings.Contains(err.Error(), "missing ServerHello") {
		t.Fatalf("parse0RTTResponse(no hello) err = %v", err)
	}
	// ServerHello only (no appdata) is classified stale.
	r, _ = buildRecord(ctHandshake, []byte("sh"))
	if _, _, err := parse0RTTResponse(r, psk, pskCH, type8, recvKey); !errors.Is(err, ErrStaleSession) {
		t.Fatalf("parse0RTTResponse(no appdata) err = %v, want ErrStaleSession", err)
	}
	// Undecryptable appdata is stale.
	r2, _ := buildRecord(ctAppData, bytes.Repeat([]byte{0x99}, 40))
	if _, _, err := parse0RTTResponse(append(r, r2...), psk, pskCH, type8, recvKey); !errors.Is(err, ErrStaleSession) {
		t.Fatalf("parse0RTTResponse(garbage appdata) err = %v, want ErrStaleSession", err)
	}

	// Valid appdata: shortlink body = wpkg header + encrypted session response.
	respPlain := pbLen(2, pbLen(3, []byte("CODE-X")))
	blob, err := aesGCMEncryptLayout(recvKey, nil, lz4AllLiteral(respPlain))
	if err != nil {
		t.Fatal(err)
	}
	body := append(sessionWpkgHead(555, []byte{1}, []byte("dev")), blob...)
	ad := buildShortlink(transferCmd, 0, body, defaultVer)
	sh := []byte("server-hello")
	payload := buildTest0RTTPayload(t, psk, pskCH, sh, ad)
	code, resp, err := parse0RTTResponse(payload, psk, pskCH, type8, recvKey)
	if err != nil || string(code) != "CODE-X" || !bytes.Equal(resp, respPlain) {
		t.Fatalf("parse0RTTResponse(valid) = (%q, %x, %v)", code, resp, err)
	}

	// Valid appdata carrying an authenticated header rejection.
	rejectBody := wpkgHead(map[int]uint64{1: 1, 23: 14}, map[int][]byte{14: {}, 24: []byte("d"), 27: {}})
	ad = buildShortlink(transferCmd, 0, rejectBody, defaultVer)
	payload = buildTest0RTTPayload(t, psk, pskCH, sh, ad)
	_, _, err = parse0RTTResponse(payload, psk, pskCH, type8, recvKey)
	var rej *ShortlinkRejectedError
	if !errors.As(err, &rej) || rej.Code != 14 || rej.Transport || !IsApplicationRequestRejection(err) {
		t.Fatalf("parse0RTTResponse(rejection) err = %v", err)
	}
}

func TestShortlinkHeaderRejectionScan(t *testing.T) {
	head := wpkgHead(map[int]uint64{1: 1, 4: 7}, map[int][]byte{14: {}, 24: []byte("d"), 27: {}})
	err := shortlinkHeaderRejection(head)
	var rej *ShortlinkRejectedError
	if !errors.As(err, &rej) || rej.Code != 7 || !rej.Transport {
		t.Fatalf("shortlinkHeaderRejection(transport) = %v", err)
	}
	head = wpkgHead(map[int]uint64{1: 1, 23: 14}, map[int][]byte{14: {}, 24: []byte("d"), 27: {}})
	err = shortlinkHeaderRejection(head)
	if !errors.As(err, &rej) || rej.Code != 14 || rej.Transport {
		t.Fatalf("shortlinkHeaderRejection(application) = %v", err)
	}
	head = wpkgHead(map[int]uint64{1: 1}, map[int][]byte{14: {}, 24: []byte("d"), 27: {}})
	if err := shortlinkHeaderRejection(head); err != nil {
		t.Fatalf("shortlinkHeaderRejection(no code) = %v", err)
	}
	// Trailing bytes mean there is an encrypted payload: not a header-only rejection.
	if err := shortlinkHeaderRejection(append(append([]byte{}, head...), 1)); err != nil {
		t.Fatalf("shortlinkHeaderRejection(trailing) = %v", err)
	}
	for _, bad := range [][]byte{nil, {0x80}, {0x01, 0x08, 0x80}, {0x01, 0x08, 0x01, 0x00, 0x0a, 0x05, 1}} {
		if err := shortlinkHeaderRejection(bad); err != nil {
			t.Fatalf("shortlinkHeaderRejection(bad %x) = %v, want nil", bad, err)
		}
	}
}

// start0RTTServer starts a local HTTP/1.0 server that answers a 0-RTT request
// with a payload built by reply(pskCH) (or closes after reading when reply is nil).
func start0RTTServer(t *testing.T, reply func(pskCH []byte) []byte) (string, int) {
	t.Helper()
	return startTCPListener(t, func(conn net.Conn) {
		br := bufio.NewReader(conn)
		if _, err := br.ReadString('\n'); err != nil {
			return
		}
		contentLen := 0
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
			if strings.HasPrefix(strings.ToLower(line), "content-length:") {
				value := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(line), "content-length:"))
				// small helper avoiding strconv import noise
				n := 0
				for _, c := range value {
					if c < '0' || c > '9' {
						break
					}
					n = n*10 + int(c-'0')
				}
				contentLen = n
			}
		}
		body := make([]byte, contentLen)
		if _, err := io.ReadFull(br, body); err != nil {
			return
		}
		recs, _ := parseRecords(body)
		if len(recs) == 0 {
			return
		}
		out := reply(recs[0].Payload)
		if out == nil {
			return
		}
		_, _ = conn.Write(out)
	})
}

func TestSend0RTTEndToEnd(t *testing.T) {
	entry, psk := testPSKEntry(t)
	recvKey := bytes.Repeat([]byte{0x24}, 16)
	respPlain := pbLen(2, pbLen(3, []byte("E2E-CODE")))
	blob, err := aesGCMEncryptLayout(recvKey, nil, lz4AllLiteral(respPlain))
	if err != nil {
		t.Fatal(err)
	}
	sh := []byte("server-hello-e2e")
	body := append(sessionWpkgHead(777, []byte{5, 6}, []byte("dev-e2e")), blob...)
	ad := buildShortlink(transferCmd, 0, body, defaultVer)

	host, port := start0RTTServer(t, func(pskCH []byte) []byte {
		// Recompute the response using the client's actual pskCH.
		trans := bytes.Join([][]byte{pskCH, sh}, nil)
		h := sha256.Sum256(trans)
		hk := derivePSKOneWayKeys(psk, labelHandshakeKeys, h[:])
		appdata, _ := encryptRecordPayload(hk.Key, hk.IV, 2, ctAppData, ad)
		r0, _ := buildRecord(ctHandshake, sh)
		r1, _ := buildRecord(ctAppData, appdata)
		return append([]byte("HTTP/1.0 200 OK\r\n\r\n"), append(r0, r1...)...)
	})
	ctx := context.Background()
	code, resp, err := send0RTTRaw(ctx, Target{IP: host, Port: port}, entry, recvKey, []byte("envelope"), 2*time.Second, "", false)
	if err != nil || string(code) != "E2E-CODE" || !bytes.Equal(resp, respPlain) {
		t.Fatalf("send0RTTRaw = (%q, %x, %v)", code, resp, err)
	}

	// send0RTT skips a failing target and succeeds on the next one.
	deadHost, deadPort := startTCPListener(t, func(c net.Conn) {})
	code, _, err = send0RTT(ctx, []Target{{IP: deadHost, Port: deadPort}, {IP: host, Port: port}}, entry, recvKey, []byte("envelope"), 2*time.Second, "", false)
	if err != nil || string(code) != "E2E-CODE" {
		t.Fatalf("send0RTT(second target) = (%q, %v)", code, err)
	}
	if _, _, err := send0RTT(ctx, nil, entry, recvKey, []byte("e"), time.Second, "", false); err == nil || !strings.Contains(err.Error(), "no ShortLink targets") {
		t.Fatalf("send0RTT(no targets) err = %v", err)
	}

	// Server answering without appdata is classified as stale by send0RTT.
	staleHost, stalePort := start0RTTServer(t, func([]byte) []byte {
		r0, _ := buildRecord(ctHandshake, []byte("sh"))
		return append([]byte("HTTP/1.0 200 OK\r\n\r\n"), r0...)
	})
	_, _, err = send0RTT(ctx, []Target{{IP: staleHost, Port: stalePort}}, entry, recvKey, []byte("e"), time.Second, "", false)
	if !errors.Is(err, ErrStaleSession) {
		t.Fatalf("send0RTT(stale) err = %v, want ErrStaleSession", err)
	}

	// Empty HTTP body is an error.
	emptyHost, emptyPort := start0RTTServer(t, func([]byte) []byte {
		return []byte("HTTP/1.0 200 OK\r\n\r\n")
	})
	if _, _, err := send0RTTRaw(ctx, Target{IP: emptyHost, Port: emptyPort}, entry, recvKey, []byte("e"), time.Second, "", false); err == nil {
		t.Fatal("send0RTTRaw(empty body) = nil error")
	}

	// Invalid PSK entry fails before dialing.
	bad := entry
	bad.TicketEntry = "zz"
	if _, _, err := send0RTTRaw(ctx, Target{IP: host, Port: port}, bad, recvKey, []byte("e"), time.Second, "", false); err == nil {
		t.Fatal("send0RTTRaw(bad entry) = nil error")
	}
}
