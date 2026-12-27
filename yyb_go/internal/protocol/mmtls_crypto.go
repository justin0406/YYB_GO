package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const (
	aesKeyLen = 16
	aesIVLen  = 12
	gcmTagLen = 16
)

var (
	labelExpandedSecret = []byte("expanded secret")
	labelHandshakeKeys  = []byte("handshake key expansion")
	labelAppDataKeys    = []byte("application data key expansion")
	labelEarlyKeys      = []byte("early data key expansion")
	labelClientFinished = []byte("client finished")
	labelServerFinished = []byte("server finished")
	labelPSKAccess      = []byte("PSK_ACCESS")
	labelPSKRefresh     = []byte("PSK_REFRESH")
	ilinkHKDFSalt       = []byte("security hdkf expand")
)

func hkdfExpand(prk, info []byte, length int) []byte {
	out := make([]byte, 0, length)
	t := []byte{}
	for counter := byte(1); len(out) < length; counter++ {
		h := hmac.New(sha256.New, prk)
		h.Write(t)
		h.Write(info)
		h.Write([]byte{counter})
		t = h.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

func hkdfExtract(salt, ikm []byte) []byte {
	h := hmac.New(sha256.New, salt)
	h.Write(ikm)
	return h.Sum(nil)
}

func expandLabel(secret, label, context []byte, length int) []byte {
	info := make([]byte, 0, len(label)+len(context))
	info = append(info, label...)
	info = append(info, context...)
	return hkdfExpand(secret, info, length)
}

func generateECDH() (*ecdh.PrivateKey, []byte, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.PublicKey().Bytes(), nil
}

func mmtlsSecret(priv *ecdh.PrivateKey, peerPub []byte) ([]byte, error) {
	peer, err := ecdh.P256().NewPublicKey(peerPub)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(shared)
	return sum[:], nil
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// nonceInto derives the per-record nonce (IV XOR big-endian seq) into a stack
// array so record encryption does not allocate per record.
func nonceInto(dst *[aesIVLen]byte, iv []byte, seq uint64) []byte {
	copy(dst[:], iv)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	start := aesIVLen - 8
	for i := 0; i < 8; i++ {
		dst[start+i] ^= s[i]
	}
	return dst[:]
}

func recordAAD(dst *[13]byte, seq uint64, contentType byte, cipherLen int) []byte {
	binary.BigEndian.PutUint64(dst[0:8], seq)
	dst[8] = contentType
	dst[9] = 0xf1
	dst[10] = 0x03
	binary.BigEndian.PutUint16(dst[11:13], uint16(cipherLen))
	return dst[:]
}

func encryptRecordPayload(key, iv []byte, seq uint64, contentType byte, plaintext []byte) ([]byte, error) {
	g, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}
	return encryptRecordPayloadAEAD(g, iv, seq, contentType, plaintext)
}

func encryptRecordPayloadAEAD(g cipher.AEAD, iv []byte, seq uint64, contentType byte, plaintext []byte) ([]byte, error) {
	var nb [aesIVLen]byte
	var aad [13]byte
	out := make([]byte, 0, len(plaintext)+gcmTagLen)
	return g.Seal(out, nonceInto(&nb, iv, seq), plaintext, recordAAD(&aad, seq, contentType, len(plaintext)+gcmTagLen)), nil
}

func decryptRecordPayload(key, iv []byte, seq uint64, contentType byte, ct []byte) ([]byte, error) {
	g, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}
	return decryptRecordPayloadAEAD(g, iv, seq, contentType, ct)
}

func decryptRecordPayloadAEAD(g cipher.AEAD, iv []byte, seq uint64, contentType byte, ct []byte) ([]byte, error) {
	var nb [aesIVLen]byte
	var aad [13]byte
	return g.Open(nil, nonceInto(&nb, iv, seq), ct, recordAAD(&aad, seq, contentType, len(ct)))
}

type trafficKeys struct {
	ClientKey []byte
	ServerKey []byte
	ClientIV  []byte
	ServerIV  []byte
	Key       []byte
	IV        []byte
}

func deriveMaster(secret, hsHash []byte) []byte {
	return expandLabel(secret, labelExpandedSecret, hsHash, 32)
}

func deriveHandshakeKeys(secret, hsHash []byte) trafficKeys {
	kb := expandLabel(secret, labelHandshakeKeys, hsHash, 56)
	return splitBiKeys(kb)
}

func deriveAppKeys(master, hsHash []byte) trafficKeys {
	kb := expandLabel(master, labelAppDataKeys, hsHash, 56)
	return splitBiKeys(kb)
}

func splitBiKeys(kb []byte) trafficKeys {
	return trafficKeys{
		ClientKey: append([]byte(nil), kb[0:16]...),
		ServerKey: append([]byte(nil), kb[16:32]...),
		ClientIV:  append([]byte(nil), kb[32:44]...),
		ServerIV:  append([]byte(nil), kb[44:56]...),
	}
}

func finishedVerifyData(secret []byte, isClient bool, hsHash []byte) []byte {
	label := labelServerFinished
	if isClient {
		label = labelClientFinished
	}
	key := expandLabel(secret, label, nil, 32)
	h := hmac.New(sha256.New, key)
	h.Write(hsHash)
	return h.Sum(nil)
}

func derivePSK(secret, hCertV []byte, pskType int) []byte {
	label := labelPSKRefresh
	if pskType == 1 {
		label = labelPSKAccess
	}
	return expandLabel(secret, label, hCertV, 32)
}

func derivePSKOneWayKeys(psk, label, hsHash []byte) trafficKeys {
	kb := expandLabel(psk, label, hsHash, 28)
	return trafficKeys{Key: append([]byte(nil), kb[:16]...), IV: append([]byte(nil), kb[16:28]...)}
}

func aesGCMEncryptLayout(key, aad, plaintext []byte) ([]byte, error) {
	g, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}
	return aesGCMEncryptLayoutAEAD(g, aad, plaintext)
}

// aesGCMEncryptLayoutAEAD seals into a single allocation laid out as
// body || iv || tag (the ilink layout).
func aesGCMEncryptLayoutAEAD(g cipher.AEAD, aad, plaintext []byte) ([]byte, error) {
	n := len(plaintext)
	out := make([]byte, n+aesIVLen+gcmTagLen)
	var iv [aesIVLen]byte
	if _, err := rand.Read(iv[:]); err != nil {
		return nil, err
	}
	// Seal writes body||tag at out[0:n+16]; shift the tag right by the IV
	// length to make room for body||iv||tag, then store the IV.
	g.Seal(out[:0], iv[:], plaintext, aad)
	copy(out[n+aesIVLen:n+aesIVLen+gcmTagLen], out[n:n+gcmTagLen])
	copy(out[n:n+aesIVLen], iv[:])
	return out, nil
}

func aesGCMDecryptLayout(key, aad, blob []byte) ([]byte, error) {
	if len(blob) < aesIVLen+gcmTagLen {
		return nil, fmt.Errorf("GCM blob too short")
	}
	g, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}
	return aesGCMDecryptLayoutAEAD(g, aad, blob)
}

// aesGCMDecryptLayoutAEAD reverses body||iv||tag with cached AEAD state.
func aesGCMDecryptLayoutAEAD(g cipher.AEAD, aad, blob []byte) ([]byte, error) {
	if len(blob) < aesIVLen+gcmTagLen {
		return nil, fmt.Errorf("GCM blob too short")
	}
	n := len(blob) - aesIVLen - gcmTagLen
	wire := make([]byte, n+gcmTagLen)
	copy(wire, blob[:n])
	copy(wire[n:], blob[n+aesIVLen:n+aesIVLen+gcmTagLen])
	return g.Open(nil, blob[n:n+aesIVLen], wire, aad)
}
