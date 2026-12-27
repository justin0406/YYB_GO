package protocol

import (
	"crypto/rand"
	"testing"
)

var (
	benchSinkBytes []byte
	benchSinkErr   error
)

func BenchmarkSessionWpkgHead(b *testing.B) {
	f9 := []byte{1, 2, 3, 4}
	dev := []byte("ilinkapp_060000b7b93f6c")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkBytes = sessionWpkgHead(int64(123456789012345)+int64(i), f9, dev)
	}
}

func BenchmarkAesGCMDecryptLayout(b *testing.B) {
	key := make([]byte, 16)
	pt := make([]byte, 512)
	_, _ = rand.Read(key)
	_, _ = rand.Read(pt)
	blob, err := aesGCMEncryptLayout(key, nil, pt)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkBytes, benchSinkErr = aesGCMDecryptLayout(key, nil, blob)
	}
}

func makeDecryptFailBody() []byte {
	body := make([]byte, 512)
	_, _ = rand.Read(body)
	return body
}

func BenchmarkSessionDecryptFail(b *testing.B) {
	body := makeDecryptFailBody()
	key := make([]byte, 16)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkBytes, benchSinkErr = sessionDecrypt(body, key)
	}
}
