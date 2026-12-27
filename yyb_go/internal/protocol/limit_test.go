package protocol

import (
	"bytes"
	"testing"
)

func TestReadAllLimited(t *testing.T) {
	exact := bytes.Repeat([]byte("a"), 10)
	got, err := readAllLimited(bytes.NewReader(exact), 10)
	if err != nil {
		t.Fatalf("readAllLimited(exact) error = %v", err)
	}
	if !bytes.Equal(got, exact) {
		t.Fatalf("readAllLimited(exact) = %q, want %q", got, exact)
	}
	over := append(append([]byte{}, exact...), 'b')
	if _, err := readAllLimited(bytes.NewReader(over), 10); err == nil {
		t.Fatalf("readAllLimited(over limit) = nil error, want error")
	}
	if got, err := readAllLimited(bytes.NewReader(nil), 10); err != nil || len(got) != 0 {
		t.Fatalf("readAllLimited(empty) = (%q, %v), want empty, nil", got, err)
	}
}
