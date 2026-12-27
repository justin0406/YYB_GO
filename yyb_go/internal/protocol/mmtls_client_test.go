package protocol

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func readPipeRecord(c net.Conn) (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return 0, nil, err
	}
	if binary.BigEndian.Uint16(hdr[1:3]) != recordVersion {
		return 0, nil, errors.New("bad record version")
	}
	ln := int(binary.BigEndian.Uint16(hdr[3:5]))
	payload := make([]byte, ln)
	if _, err := io.ReadFull(c, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

func TestMmtlsClientRecordIO(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = serverConn.SetDeadline(time.Now().Add(5 * time.Second))

	c := newMmtlsClient(clientConn, time.Second)
	key := bytes.Repeat([]byte{0x31}, 16)
	iv := bytes.Repeat([]byte{0x32}, 12)
	g, err := newAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, p1, err := readPipeRecord(serverConn)
		if err != nil || string(p1) != "plain-1" {
			return
		}
		_, p2, err := readPipeRecord(serverConn)
		if err != nil {
			return
		}
		if pt, err := decryptRecordPayload(key, iv, 1, ctAppData, p2); err != nil || string(pt) != "secret-1" {
			return
		}
		// Send two plain records in one write followed by an encrypted one.
		r1, _ := buildRecord(ctHandshake, []byte("srv-1"))
		r2, _ := buildRecord(ctAlert, []byte("srv-2"))
		ct, _ := encryptRecordPayload(key, iv, 2, ctAppData, []byte("srv-3"))
		r3, _ := buildRecord(ctAppData, ct)
		_, _ = serverConn.Write(append(append(r1, r2...), r3...))
		_ = serverConn.Close()
	}()

	if err := c.sendPlain(ctHandshake, []byte("plain-1")); err != nil {
		t.Fatalf("sendPlain: %v", err)
	}
	if c.txSeq != 1 {
		t.Fatalf("txSeq after sendPlain = %d", c.txSeq)
	}
	if err := c.sendEncrypted(ctAppData, []byte("secret-1"), g, iv); err != nil {
		t.Fatalf("sendEncrypted: %v", err)
	}
	if c.txSeq != 2 {
		t.Fatalf("txSeq after sendEncrypted = %d", c.txSeq)
	}
	if err := c.sendEncrypted(ctAppData, []byte("x"), nil, iv); err == nil {
		t.Fatal("sendEncrypted(nil aead) = nil error")
	}
	if err := c.sendEncrypted(ctAppData, make([]byte, 0x10000), g, iv); err == nil {
		t.Fatal("sendEncrypted(oversized) = nil error")
	}

	if ct, payload, err := c.recvPlain(); err != nil || ct != ctHandshake || string(payload) != "srv-1" {
		t.Fatalf("recvPlain = (%x, %q, %v)", ct, payload, err)
	}
	if ct, payload, err := c.recvPlain(); err != nil || ct != ctAlert || string(payload) != "srv-2" {
		t.Fatalf("recvPlain(second) = (%x, %q, %v)", ct, payload, err)
	}
	ct, payload, err := c.recvDecrypt(g, iv)
	if err != nil || ct != ctAppData || string(payload) != "srv-3" {
		t.Fatalf("recvDecrypt = (%x, %q, %v)", ct, payload, err)
	}
	if c.rxSeq != 3 {
		t.Fatalf("rxSeq = %d, want 3", c.rxSeq)
	}
	if _, _, err := c.recvDecrypt(nil, iv); err == nil {
		t.Fatal("recvDecrypt(nil aead) = nil error")
	}
	if _, _, err := c.recvDecrypt(g, iv); err == nil {
		t.Fatal("recvDecrypt(after peer closed) = nil error")
	}
	c.feed([]byte("abc"))
	if len(c.transcriptHash()) != 32 {
		t.Fatal("transcriptHash len != 32")
	}
	c.close()
}

func TestMmtlsClientTimeoutAndEOF(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	c := newMmtlsClient(clientConn, 50*time.Millisecond)
	_, _, err := c.recvPlain()
	if err == nil {
		t.Fatal("recvPlain(silent peer) = nil error")
	}
	_ = serverConn.Close()
	// EOF path: peer closed and no buffered data.
	_ = clientConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, _, err = c.recvPlain()
	if err == nil {
		t.Fatal("recvPlain(closed peer) = nil error")
	}
	_ = clientConn.Close()

	// nextRecord returns io.EOF on an empty read (n==0 without error is rare
	// but handled: use a conn returning 0,nil once).
	zero := &zeroReadConn{}
	c2 := newMmtlsClient(zero, 0)
	_ = c2.sendRaw([]byte("x")) // zeroReadConn write returns nil
	zero.readErr = io.EOF
	if _, err := c2.nextRecord(); err != io.EOF {
		t.Fatalf("nextRecord(zero read then EOF) err = %v, want io.EOF", err)
	}
}

type zeroReadConn struct {
	readErr error
	writes  int
}

func (z *zeroReadConn) Read(p []byte) (int, error) {
	if z.readErr != nil {
		return 0, z.readErr
	}
	z.readErr = errors.New("again")
	return 0, nil
}
func (z *zeroReadConn) Write(p []byte) (int, error) { z.writes++; return len(p), nil }
func (z *zeroReadConn) Close() error                { return nil }
func (z *zeroReadConn) LocalAddr() net.Addr         { return nil }
func (z *zeroReadConn) RemoteAddr() net.Addr        { return nil }
func (z *zeroReadConn) SetDeadline(time.Time) error { return nil }
func (z *zeroReadConn) SetReadDeadline(time.Time) error {
	return nil
}
func (z *zeroReadConn) SetWriteDeadline(time.Time) error { return nil }

func TestMmtlsClientFullHandshakeAndAppData(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = clientConn.SetDeadline(deadline)
	_ = serverConn.SetDeadline(deadline)
	defer clientConn.Close()
	defer serverConn.Close()

	srvPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvPub := srvPriv.PublicKey().Bytes()
	shBody := make([]byte, 0, 120)
	shBody = append(shBody, 0x03, 0xf1, 0x00, 0x2b)
	shBody = append(shBody, bytes.Repeat([]byte{0x5a}, 32)...)
	ext := []byte{extKeyShare, 0, 0, 0, 0, 0, 0}
	var tmp4 [4]byte
	var tmp2 [2]byte
	binary.BigEndian.PutUint32(tmp4[:], groupSecP256R1)
	ext = append(ext, tmp4[:]...)
	binary.BigEndian.PutUint16(tmp2[:], uint16(len(srvPub)))
	ext = append(ext, tmp2[:]...)
	ext = append(ext, srvPub...)
	binary.BigEndian.PutUint32(tmp4[:], uint32(len(ext)))
	shBody = append(shBody, tmp4[:]...)
	shBody = append(shBody, ext...)
	shMsg := buildHandshake(hsServerHello, shBody)

	// NST body with one PSK access entry.
	ticketEntry := []byte{1, 0, 0, 0, 60, 0xaa, 0xbb, 0xcc}
	nstBody := []byte{1}
	binary.BigEndian.PutUint32(tmp4[:], uint32(len(ticketEntry)))
	nstBody = append(nstBody, tmp4[:]...)
	nstBody = append(nstBody, ticketEntry...)
	nstMsg := buildHandshake(hsNewSessionTicket, nstBody)
	certMsg := buildHandshake(hsCertVerify, []byte("cert-verify-body"))

	serverErr := make(chan error, 1)
	go func() {
		fail := func(err error) { serverErr <- err }
		// Read ClientHello (plain record).
		recType, ch, err := readPipeRecord(serverConn)
		if err != nil {
			fail(err)
			return
		}
		if recType != ctHandshake || len(ch) < 130 {
			fail(errors.New("unexpected client hello record"))
			return
		}
		// Extract g1 public key (first key share offer) from ClientHello.
		g1Pub := append([]byte(nil), ch[68:68+65]...)
		clientPub, err := ecdh.P256().NewPublicKey(g1Pub)
		if err != nil {
			fail(err)
			return
		}
		shared, err := srvPriv.ECDH(clientPub)
		if err != nil {
			fail(err)
			return
		}
		secret := sha256.Sum256(shared)

		// Send ServerHello as plain record.
		shRec, _ := buildRecord(ctHandshake, shMsg)
		if _, err := serverConn.Write(shRec); err != nil {
			fail(err)
			return
		}
		transcript := sha256.Sum256(append(append([]byte{}, ch...), shMsg...))
		hk := deriveHandshakeKeys(secret[:], transcript[:])

		// Encrypted handshake records: CertVerify (seq 1), NST (seq 2), Finished (seq 3).
		sendHandshakeRec := func(seq uint64, msg []byte) error {
			ct, err := encryptRecordPayload(hk.ServerKey, hk.ServerIV, seq, ctHandshake, msg)
			if err != nil {
				return err
			}
			rec, err := buildRecord(ctHandshake, ct)
			if err != nil {
				return err
			}
			_, err = serverConn.Write(rec)
			return err
		}
		if err := sendHandshakeRec(1, certMsg); err != nil {
			fail(err)
			return
		}
		if err := sendHandshakeRec(2, nstMsg); err != nil {
			fail(err)
			return
		}
		hFinal := sha256.Sum256(append(append(append(append([]byte{}, ch...), shMsg...), certMsg...), nstMsg...))
		master := deriveMaster(secret[:], hFinal[:])
		ak := deriveAppKeys(master, hFinal[:])
		vd := finishedVerifyData(secret[:], false, hFinal[:])
		finMsg, _ := buildFinished(vd)
		if err := sendHandshakeRec(3, finMsg); err != nil {
			fail(err)
			return
		}

		// Read and verify ClientFinished (client seq 1).
		if _, ctFin, err := readPipeRecord(serverConn); err != nil {
			fail(err)
			return
		} else {
			pt, err := decryptRecordPayload(hk.ClientKey, hk.ClientIV, 1, ctHandshake, ctFin)
			if err != nil {
				fail(err)
				return
			}
			mt, body, err := splitHandshake(pt)
			if err != nil || mt != hsFinished {
				fail(errors.New("bad client finished record"))
				return
			}
			got, err := parseFinished(body)
			if err != nil {
				fail(err)
				return
			}
			want := finishedVerifyData(secret[:], true, hFinal[:])
			if !bytes.Equal(got, want) {
				fail(errors.New("client finished verify_data mismatch"))
				return
			}
		}

		// App data: read client packet (seq 2), verify, send response (seq 4).
		if _, ctApp, err := readPipeRecord(serverConn); err != nil {
			fail(err)
			return
		} else {
			pt, err := decryptRecordPayload(ak.ClientKey, ak.ClientIV, 2, ctAppData, ctApp)
			if err != nil {
				fail(err)
				return
			}
			sp, err := parseShortlink(pt)
			if err != nil || sp.Cmd != 0x1234 || sp.Seq != 0 || string(sp.Body) != "app-body" {
				fail(errors.New("unexpected app packet"))
				return
			}
		}
		respPkt := buildShortlink(0x1234, 7, []byte("resp-body"), defaultVer)
		ctResp, err := encryptRecordPayload(ak.ServerKey, ak.ServerIV, 4, ctAppData, respPkt)
		if err != nil {
			fail(err)
			return
		}
		respRec, _ := buildRecord(ctAppData, ctResp)
		if _, err := serverConn.Write(respRec); err != nil {
			fail(err)
			return
		}
		serverErr <- nil
	}()

	mc := newMmtlsClient(clientConn, 2*time.Second)
	if err := mc.doHandshake(); err != nil {
		var sErr error
		select {
		case sErr = <-serverErr:
		case <-time.After(200 * time.Millisecond):
		}
		t.Fatalf("doHandshake: %v (server: %v)", err, sErr)
	}
	psks, err := mc.extractPSKs()
	if err != nil || len(psks) != 1 {
		t.Fatalf("extractPSKs = (%+v, %v)", psks, err)
	}
	if psks[0].PSKType != 1 || psks[0].Lifetime != 60 || psks[0].TicketEntry != "010000003caabbcc" && len(psks[0].TicketEntry) == 0 {
		t.Fatalf("extractPSKs entry = %+v", psks[0])
	}
	if len(psks[0].PreSharedKey) != 64 {
		t.Fatalf("PreSharedKey len = %d, want 64 hex chars", len(psks[0].PreSharedKey))
	}
	entry, ok := pickAccessPSK(psks)
	if !ok || entry.PreSharedKey != psks[0].PreSharedKey {
		t.Fatalf("pickAccessPSK = (%+v, %v)", entry, ok)
	}
	if _, ok := pickAccessPSK([]pskEntry{{PSKType: 1, ExpiredAt: 1}}); ok {
		t.Fatal("pickAccessPSK(expired) = true")
	}
	if _, ok := pickAccessPSK([]pskEntry{{PSKType: 2, ExpiredAt: time.Now().Add(time.Hour).Unix()}}); ok {
		t.Fatal("pickAccessPSK(wrong type) = true")
	}

	if err := mc.sendApp(0x1234, []byte("app-body")); err != nil {
		t.Fatalf("sendApp: %v", err)
	}
	pkt, err := mc.recvApp()
	if err != nil || pkt.Cmd != 0x1234 || pkt.Seq != 7 || string(pkt.Body) != "resp-body" {
		t.Fatalf("recvApp = (%+v, %v)", pkt, err)
	}
	if mc.appSeq != 1 || mc.txSeq != 3 || mc.rxSeq != 5 {
		t.Fatalf("sequence counters appSeq=%d txSeq=%d rxSeq=%d", mc.appSeq, mc.txSeq, mc.rxSeq)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server side: %v", err)
	}

	// extractPSKs without a handshake fails cleanly.
	empty := newMmtlsClient(nil, 0)
	if _, err := empty.extractPSKs(); err == nil {
		t.Fatal("extractPSKs(no handshake) = nil error")
	}
}
