package main

import "testing"

func TestValidateListenAuth(t *testing.T) {
	// Loopback without a password is allowed (local-only, unauthenticated use).
	for _, host := range []string{"127.0.0.1", "localhost", "::1", "[::1]", "127.0.0.2"} {
		if err := validateListenAuth(host, ""); err != nil {
			t.Fatalf("validateListenAuth(%q, \"\") = %v, want nil", host, err)
		}
	}
	// Any non-loopback bind (including empty = all interfaces) requires a password.
	for _, host := range []string{"0.0.0.0", "", "::", "192.168.1.10", "example.com"} {
		if err := validateListenAuth(host, ""); err == nil {
			t.Fatalf("validateListenAuth(%q, \"\") = nil, want refusal", host)
		}
		if err := validateListenAuth(host, "s3cret"); err != nil {
			t.Fatalf("validateListenAuth(%q, password) = %v, want nil", host, err)
		}
	}
}

func TestConfigHelpers(t *testing.T) {
	if got := firstNonEmpty("", " ", "x", "y"); got != " " {
		t.Fatalf("firstNonEmpty = %q, want first non-empty string", got)
	}
	if got := firstNonEmpty("", ""); got != "" {
		t.Fatalf("firstNonEmpty(all empty) = %q", got)
	}
	if got := firstNonEmpty("a", "b"); got != "a" {
		t.Fatalf("firstNonEmpty = %q", got)
	}
	for _, v := range []string{"1", "true", "TRUE", " yes ", "on"} {
		if !envIsTruthy(v) {
			t.Fatalf("envIsTruthy(%q) = false", v)
		}
	}
	for _, v := range []string{"", "0", "false", "off", "no"} {
		if envIsTruthy(v) {
			t.Fatalf("envIsTruthy(%q) = true", v)
		}
	}
	if !isLoopbackHost("127.0.0.1") || !isLoopbackHost("localhost") || isLoopbackHost("8.8.8.8") {
		t.Fatal("isLoopbackHost mismatch")
	}
}
