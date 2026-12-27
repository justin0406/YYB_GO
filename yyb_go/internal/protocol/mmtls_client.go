package protocol

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

type pskEntry struct {
	PSKType      int    `json:"psk_type"`
	PreSharedKey string `json:"pre_shared_key"`
	TicketEntry  string `json:"ticket_entry"`
	Lifetime     int64  `json:"lifetime"`
	ExpiredAt    int64  `json:"expired_at"`
}

type mmtlsClient struct {
	conn    net.Conn
	timeout time.Duration

	g1Priv *ecdh.PrivateKey
	g1Pub  []byte
	g2Pub  []byte

	serverPub []byte
	secret    []byte
	master    []byte

	transcript []byte
	hCertV     []byte
	hFinal     []byte
	nstEntries []pskTicket

	hsCKey, hsCIV   []byte
	hsSKey, hsSIV   []byte
	appCKey, appCIV []byte
	appSKey, appSIV []byte

	// Cached AEAD states for the four traffic directions: the AES key
	// schedule is derived once per handshake instead of per record.
	hsCAEAD  cipher.AEAD
	hsSAEAD  cipher.AEAD
	appCAEAD cipher.AEAD
	appSAEAD cipher.AEAD

	txSeq  uint64
	rxSeq  uint64
	appSeq uint32

	rxbuf   []byte
	readBuf []byte
	recq    []record
}

func newMmtlsClient(conn net.Conn, timeout time.Duration) *mmtlsClient {
	return &mmtlsClient{conn: conn, timeout: timeout}
}

func (m *mmtlsClient) close() {
	if m.conn != nil {
		_ = m.conn.Close()
	}
}

func (m *mmtlsClient) feed(payload []byte) {
	m.transcript = append(m.transcript, payload...)
}

func (m *mmtlsClient) transcriptHash() []byte {
	sum := sha256.Sum256(m.transcript)
	return sum[:]
}

func (m *mmtlsClient) nextRecord() (record, error) {
	for len(m.recq) == 0 {
		recs, consumed := parseRecords(m.rxbuf)
		if len(recs) > 0 {
			m.recq = append(m.recq, recs...)
			m.rxbuf = m.rxbuf[consumed:]
			break
		}
		if m.timeout > 0 {
			_ = m.conn.SetReadDeadline(time.Now().Add(m.timeout))
		}
		if m.readBuf == nil {
			m.readBuf = make([]byte, 65536)
		}
		n, err := m.conn.Read(m.readBuf)
		if err != nil {
			return record{}, err
		}
		if n == 0 {
			return record{}, io.EOF
		}
		m.rxbuf = append(m.rxbuf, m.readBuf[:n]...)
	}
	r := m.recq[0]
	m.recq = m.recq[1:]
	return r, nil
}

func (m *mmtlsClient) sendRaw(data []byte) error {
	if m.timeout > 0 {
		_ = m.conn.SetWriteDeadline(time.Now().Add(m.timeout))
	}
	_, err := m.conn.Write(data)
	return err
}

func (m *mmtlsClient) sendPlain(contentType byte, payload []byte) error {
	rec, err := buildRecord(contentType, payload)
	if err != nil {
		return err
	}
	if err = m.sendRaw(rec); err != nil {
		return err
	}
	m.txSeq++
	return nil
}

func (m *mmtlsClient) sendEncrypted(contentType byte, plaintext []byte, g cipher.AEAD, iv []byte) error {
	if g == nil {
		return fmt.Errorf("record cipher not ready")
	}
	ctLen := len(plaintext) + gcmTagLen
	if ctLen > 0xffff {
		return fmt.Errorf("record payload too long: %d", ctLen)
	}
	rec := make([]byte, 5+ctLen)
	rec[0] = contentType
	binary.BigEndian.PutUint16(rec[1:3], recordVersion)
	binary.BigEndian.PutUint16(rec[3:5], uint16(ctLen))
	var nb [aesIVLen]byte
	var aad [13]byte
	g.Seal(rec[5:5], nonceInto(&nb, iv, m.txSeq), plaintext, recordAAD(&aad, m.txSeq, contentType, ctLen))
	if err := m.sendRaw(rec); err != nil {
		return err
	}
	m.txSeq++
	return nil
}

func (m *mmtlsClient) recvPlain() (byte, []byte, error) {
	r, err := m.nextRecord()
	if err != nil {
		return 0, nil, err
	}
	m.rxSeq++
	return r.ContentType, r.Payload, nil
}

func (m *mmtlsClient) recvDecrypt(g cipher.AEAD, iv []byte) (byte, []byte, error) {
	if g == nil {
		return 0, nil, fmt.Errorf("record cipher not ready")
	}
	r, err := m.nextRecord()
	if err != nil {
		return 0, nil, err
	}
	pt, err := decryptRecordPayloadAEAD(g, iv, m.rxSeq, r.ContentType, r.Payload)
	if err != nil {
		return 0, nil, err
	}
	m.rxSeq++
	return r.ContentType, pt, nil
}

func (m *mmtlsClient) buildClientHello() ([]byte, error) {
	priv, g1, err := generateECDH()
	if err != nil {
		return nil, err
	}
	_, g2, err := generateECDH()
	if err != nil {
		return nil, err
	}
	randomBytes := make([]byte, 32)
	if _, err = rand.Read(randomBytes); err != nil {
		return nil, err
	}
	ch, err := buildClientHello(randomBytes, uint32(time.Now().Unix()), g1, g2)
	if err != nil {
		return nil, err
	}
	m.g1Priv = priv
	m.g1Pub = g1
	m.g2Pub = g2
	return ch, nil
}

func (m *mmtlsClient) sendClientHello() error {
	ch, err := m.buildClientHello()
	if err != nil {
		return err
	}
	m.feed(ch)
	return m.sendPlain(ctHandshake, ch)
}

func (m *mmtlsClient) recvServerFlight() error {
	_, payload, err := m.recvPlain()
	if err != nil {
		return err
	}
	mt, body, err := splitHandshake(payload)
	if err != nil {
		return err
	}
	if mt != hsServerHello {
		return fmt.Errorf("expected ServerHello, got 0x%02x", mt)
	}
	m.feed(payload)
	sh, err := parseServerHello(body)
	if err != nil {
		return err
	}
	if sh.ServerGroup != groupSecP256R1 {
		return fmt.Errorf("server group %d is not P-256", sh.ServerGroup)
	}
	m.serverPub = sh.ServerPubKey
	m.secret, err = mmtlsSecret(m.g1Priv, sh.ServerPubKey)
	if err != nil {
		return err
	}
	hChSh := m.transcriptHash()
	hk := deriveHandshakeKeys(m.secret, hChSh)
	m.hsCKey, m.hsCIV = hk.ClientKey, hk.ClientIV
	m.hsSKey, m.hsSIV = hk.ServerKey, hk.ServerIV
	if m.hsCAEAD, err = newAESGCM(m.hsCKey); err != nil {
		return err
	}
	if m.hsSAEAD, err = newAESGCM(m.hsSKey); err != nil {
		return err
	}

	for {
		_, pt, err := m.recvDecrypt(m.hsSAEAD, m.hsSIV)
		if err != nil {
			return err
		}
		mt, mbody, err := splitHandshake(pt)
		if err != nil {
			return err
		}
		if mt == hsFinished {
			m.hFinal = m.transcriptHash()
			m.master = deriveMaster(m.secret, m.hFinal)
			ak := deriveAppKeys(m.master, m.hFinal)
			m.appCKey, m.appCIV = ak.ClientKey, ak.ClientIV
			m.appSKey, m.appSIV = ak.ServerKey, ak.ServerIV
			if m.appCAEAD, err = newAESGCM(m.appCKey); err != nil {
				return err
			}
			if m.appSAEAD, err = newAESGCM(m.appSKey); err != nil {
				return err
			}
			got, err := parseFinished(mbody)
			if err != nil {
				return err
			}
			want := finishedVerifyData(m.secret, false, m.hFinal)
			if !bytes.Equal(got, want) {
				return fmt.Errorf("ServerFinished verification failed")
			}
			m.feed(pt)
			return nil
		}
		m.feed(pt)
		switch mt {
		case hsCertVerify:
			m.hCertV = m.transcriptHash()
		case hsNewSessionTicket:
			m.nstEntries = parseNewSessionTicket(mbody)
		}
	}
}

func (m *mmtlsClient) sendClientFinished() error {
	if m.hFinal == nil {
		return fmt.Errorf("H_final is not ready")
	}
	vd := finishedVerifyData(m.secret, true, m.hFinal)
	msg, err := buildFinished(vd)
	if err != nil {
		return err
	}
	return m.sendEncrypted(ctHandshake, msg, m.hsCAEAD, m.hsCIV)
}

func (m *mmtlsClient) doHandshake() error {
	if err := m.sendClientHello(); err != nil {
		return err
	}
	if err := m.recvServerFlight(); err != nil {
		return err
	}
	return m.sendClientFinished()
}

func (m *mmtlsClient) extractPSKs() ([]pskEntry, error) {
	if m.secret == nil || m.hCertV == nil {
		return nil, fmt.Errorf("handshake secret/h_certv not ready")
	}
	now := time.Now().Unix()
	out := make([]pskEntry, 0, len(m.nstEntries))
	for _, e := range m.nstEntries {
		psk := derivePSK(m.secret, m.hCertV, e.PSKType)
		out = append(out, pskEntry{
			PSKType:      e.PSKType,
			PreSharedKey: fmt.Sprintf("%x", psk),
			TicketEntry:  fmt.Sprintf("%x", e.TicketEntry),
			Lifetime:     e.Lifetime,
			ExpiredAt:    now + e.Lifetime,
		})
	}
	return out, nil
}

func pickAccessPSK(entries []pskEntry) (pskEntry, bool) {
	now := time.Now().Unix()
	for _, e := range entries {
		if e.PSKType == 1 && e.ExpiredAt > now {
			return e, true
		}
	}
	return pskEntry{}, false
}

func (m *mmtlsClient) sendApp(cmd uint32, body []byte) error {
	pkt := buildShortlink(cmd, m.appSeq, body, defaultVer)
	m.appSeq++
	return m.sendEncrypted(ctAppData, pkt, m.appCAEAD, m.appCIV)
}

func (m *mmtlsClient) recvApp() (shortlinkPacket, error) {
	ct, pt, err := m.recvDecrypt(m.appSAEAD, m.appSIV)
	if err != nil {
		return shortlinkPacket{}, err
	}
	if ct != ctAppData {
		return shortlinkPacket{}, fmt.Errorf("expected AppData, got 0x%02x", ct)
	}
	return parseShortlink(pt)
}

func connectMmtls(ctx context.Context, target Target, timeout time.Duration, tcpProxy string, fallbackDirect bool) (*mmtlsClient, error) {
	conn, err := dialTCP(ctx, target.IP, target.Port, timeout, tcpProxy, fallbackDirect)
	if err != nil {
		return nil, err
	}
	mc := newMmtlsClient(conn, timeout)
	if err = mc.doHandshake(); err != nil {
		mc.close()
		return nil, err
	}
	return mc, nil
}
