package qr

import (
	"bytes"
	"testing"
)

func TestReadAllLimited(t *testing.T) {
	exact := bytes.Repeat([]byte("q"), 8)
	got, err := readAllLimited(bytes.NewReader(exact), 8)
	if err != nil || !bytes.Equal(got, exact) {
		t.Fatalf("readAllLimited(exact) = (%q, %v), want %q, nil", got, err, exact)
	}
	if _, err := readAllLimited(bytes.NewReader(append(exact, 'x')), 8); err == nil {
		t.Fatalf("readAllLimited(over limit) = nil error, want error")
	}
}
