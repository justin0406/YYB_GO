package protocol

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseTCPProxy(t *testing.T) {
	if p, err := parseTCPProxy(""); p != nil || err != nil {
		t.Fatalf("parseTCPProxy(empty) = (%v, %v)", p, err)
	}
	p, err := parseTCPProxy("socks5://127.0.0.1:1080")
	if err != nil || p.Scheme != "socks5" || p.Host != "127.0.0.1" || p.Port != "1080" {
		t.Fatalf("parseTCPProxy(socks5) = (%+v, %v)", p, err)
	}
	p, err = parseTCPProxy("http-connect://proxy.local:8080")
	if err != nil || p.Scheme != "http-connect" || p.Host != "proxy.local" {
		t.Fatalf("parseTCPProxy(http-connect) = (%+v, %v)", p, err)
	}
	for _, bad := range []string{"socks4://h:1", "http://h:1", "socks5://onlyhost", "::://bad", "socks5://:1080"} {
		if _, err := parseTCPProxy(bad); err == nil {
			t.Fatalf("parseTCPProxy(%q) = nil error, want error", bad)
		}
	}
	if mustAtoi("42") != 42 || mustAtoi("x") != 0 {
		t.Fatal("mustAtoi mismatch")
	}
}

func TestSocks5ConnectProtocols(t *testing.T) {
	// runSocks5 drives socks5Connect against a scripted server over net.Pipe.
	runSocks5 := func(t *testing.T, host string, port int, server func(net.Conn)) error {
		t.Helper()
		client, srv := net.Pipe()
		defer client.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer srv.Close()
			server(srv)
		}()
		err := socks5Connect(client, host, port)
		<-done
		return err
	}
	expectRequest := func(t *testing.T, c net.Conn, host string, port int) {
		t.Helper()
		greet := make([]byte, 3)
		if _, err := io.ReadFull(c, greet); err != nil || !bytes.Equal(greet, []byte{5, 1, 0}) {
			t.Fatalf("greeting = %x, %v", greet, err)
		}
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return
		}
		head := make([]byte, 5)
		if _, err := io.ReadFull(c, head); err != nil {
			return
		}
		addr := make([]byte, int(head[4]))
		if _, err := io.ReadFull(c, addr); err != nil {
			return
		}
		if head[3] != 3 || string(addr) != host {
			t.Errorf("request addr = type %d %q, want %q", head[3], addr, host)
		}
		pb := make([]byte, 2)
		if _, err := io.ReadFull(c, pb); err != nil {
			return
		}
		if int(pb[0])<<8|int(pb[1]) != port {
			t.Errorf("request port = %d, want %d", int(pb[0])<<8|int(pb[1]), port)
		}
	}

	// Bind address types 1, 3, 4 all succeed.
	for _, tc := range []struct {
		name  string
		reply []byte
	}{
		{"ipv4", append([]byte{5, 0, 0, 1}, make([]byte, 6)...)},
		{"domain", append([]byte{5, 0, 0, 3, 3}, []byte{'a', 'b', 'c', 0, 80}...)},
		{"ipv6", append([]byte{5, 0, 0, 4}, make([]byte, 18)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := runSocks5(t, "example.com", 443, func(c net.Conn) {
				expectRequest(t, c, "example.com", 443)
				_, _ = c.Write(tc.reply)
			})
			if err != nil {
				t.Fatalf("socks5Connect(%s) error = %v", tc.name, err)
			}
		})
	}
	t.Run("unsupported bind type", func(t *testing.T) {
		err := runSocks5(t, "h", 1, func(c net.Conn) {
			expectRequest(t, c, "h", 1)
			_, _ = c.Write([]byte{5, 0, 0, 2})
		})
		if err == nil || !strings.Contains(err.Error(), "unsupported bind") {
			t.Fatalf("socks5Connect(unsupported) error = %v", err)
		}
	})
	t.Run("connect rejected", func(t *testing.T) {
		err := runSocks5(t, "h", 1, func(c net.Conn) {
			expectRequest(t, c, "h", 1)
			_, _ = c.Write([]byte{5, 5, 0, 1})
		})
		if err == nil || !strings.Contains(err.Error(), "connect failed") {
			t.Fatalf("socks5Connect(rejected) error = %v", err)
		}
	})
	t.Run("negotiation rejected", func(t *testing.T) {
		err := runSocks5(t, "h", 1, func(c net.Conn) {
			buf := make([]byte, 3)
			_, _ = io.ReadFull(c, buf)
			_, _ = c.Write([]byte{5, 1})
		})
		if err == nil || !strings.Contains(err.Error(), "negotiation") {
			t.Fatalf("socks5Connect(negotiation) error = %v", err)
		}
	})
	t.Run("greeting read failure", func(t *testing.T) {
		err := runSocks5(t, "h", 1, func(c net.Conn) {})
		if err == nil {
			t.Fatal("socks5Connect(closed) = nil error")
		}
	})
	t.Run("host too long", func(t *testing.T) {
		err := runSocks5(t, strings.Repeat("a", 256), 1, func(c net.Conn) {
			buf := make([]byte, 3)
			_, _ = io.ReadFull(c, buf)
			_, _ = c.Write([]byte{5, 0})
		})
		if err == nil || !strings.Contains(err.Error(), "too long") {
			t.Fatalf("socks5Connect(long host) error = %v", err)
		}
	})
}

func TestHTTPConnectProtocol(t *testing.T) {
	run := func(server func(net.Conn)) error {
		client, srv := net.Pipe()
		defer client.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer srv.Close()
			server(srv)
		}()
		err := httpConnect(client, "target.local", 8080)
		<-done
		return err
	}
	if err := run(func(c net.Conn) {
		br := bufio.NewReader(c)
		line, _ := br.ReadString('\n')
		if !strings.HasPrefix(line, "CONNECT target.local:8080 HTTP/1.1") {
			t.Errorf("CONNECT line = %q", line)
		}
		for {
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\nX-Test: 1\r\n\r\n"))
	}); err != nil {
		t.Fatalf("httpConnect(success) error = %v", err)
	}
	if err := run(func(c net.Conn) {
		br := bufio.NewReader(c)
		for {
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
	}); err == nil || !strings.Contains(err.Error(), "CONNECT failed") {
		t.Fatalf("httpConnect(403) error = %v", err)
	}
	if err := run(func(c net.Conn) {}); err == nil {
		t.Fatal("httpConnect(closed) = nil error")
	}
	if err := run(func(c net.Conn) {
		br := bufio.NewReader(c)
		for {
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n"))
	}); err == nil {
		t.Fatal("httpConnect(truncated headers) = nil error")
	}
}

func startTCPListener(t *testing.T, handler func(net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				handler(c)
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func TestDialDirectAndTCPProxy(t *testing.T) {
	ctx := context.Background()
	host, port := startTCPListener(t, func(c net.Conn) {
		buf := make([]byte, 4)
		n, _ := c.Read(buf)
		_, _ = c.Write(buf[:n])
	})
	conn, err := dialDirect(ctx, host, port, time.Second)
	if err != nil {
		t.Fatalf("dialDirect: %v", err)
	}
	_, _ = conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	_ = conn.Close()

	// dialTCP with no proxy is direct.
	conn, err = dialTCP(ctx, host, port, time.Second, "", false)
	if err != nil {
		t.Fatalf("dialTCP(direct): %v", err)
	}
	_ = conn.Close()
	if _, err := dialTCP(ctx, host, port, time.Second, "badscheme://x:1", false); err == nil {
		t.Fatal("dialTCP(invalid proxy) = nil error")
	}

	// SOCKS5 proxy that accepts any target and then echoes.
	socksHost, socksPort := startTCPListener(t, func(c net.Conn) {
		greet := make([]byte, 3)
		if _, err := io.ReadFull(c, greet); err != nil {
			return
		}
		_, _ = c.Write([]byte{5, 0})
		head := make([]byte, 5)
		if _, err := io.ReadFull(c, head); err != nil {
			return
		}
		addr := make([]byte, int(head[4])+2)
		if _, err := io.ReadFull(c, addr); err != nil {
			return
		}
		_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
		buf := make([]byte, 4)
		if n, err := c.Read(buf); err == nil {
			_, _ = c.Write(buf[:n])
		}
	})
	proxy := "socks5://" + socksHost + ":" + itoa(socksPort)
	conn, err = dialTCP(ctx, host, port, time.Second, proxy, false)
	if err != nil {
		t.Fatalf("dialTCP(socks5): %v", err)
	}
	_, _ = conn.Write([]byte("pong"))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("socks5 echo = %q, %v", buf, err)
	}
	_ = conn.Close()

	// HTTP CONNECT proxy.
	httpHost, httpPort := startTCPListener(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		for {
			l, err := br.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
		buf := make([]byte, 4)
		if n, err := c.Read(buf); err == nil {
			_, _ = c.Write(buf[:n])
		}
	})
	conn, err = dialTCP(ctx, host, port, time.Second, "http-connect://"+httpHost+":"+itoa(httpPort), false)
	if err != nil {
		t.Fatalf("dialTCP(http-connect): %v", err)
	}
	_ = conn.Close()

	// Failing proxy: with fallbackDirect=true it falls back to the target.
	badHost, badPort := startTCPListener(t, func(c net.Conn) {
		buf := make([]byte, 3)
		_, _ = io.ReadFull(c, buf)
		_, _ = c.Write([]byte{5, 1})
	})
	badProxy := "socks5://" + badHost + ":" + itoa(badPort)
	if _, err := dialTCP(ctx, host, port, time.Second, badProxy, false); err == nil {
		t.Fatal("dialTCP(failing proxy, no fallback) = nil error")
	}
	conn, err = dialTCP(ctx, host, port, time.Second, badProxy, true)
	if err != nil {
		t.Fatalf("dialTCP(failing proxy, fallback): %v", err)
	}
	_ = conn.Close()

	// dialViaProxy errors when proxy is unreachable.
	if _, err := dialViaProxy(ctx, &tcpProxy{Scheme: "socks5", Host: host, Port: "1"}, "t", 80, 100*time.Millisecond); err == nil {
		t.Fatal("dialViaProxy(unreachable) = nil error")
	}
	// default timeout branch (timeout 0) still dials direct.
	conn, err = dialDirect(ctx, host, port, 0)
	if err != nil {
		t.Fatalf("dialDirect(no timeout): %v", err)
	}
	_ = conn.Close()
	_ = errors.New("")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
