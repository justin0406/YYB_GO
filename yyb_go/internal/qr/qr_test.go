package qr

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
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

func TestPollQRCodeSingleFlightReturnsCachedStatus(t *testing.T) {
	var hits int64
	entered := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		_, _ = io.WriteString(w, "window.wx_errcode=405;window.wx_code='code-abc';")
	}))
	defer srv.Close()

	client := NewClient(time.Second)
	client.pollBase = srv.URL
	sess := &Session{
		ID:         "sid",
		WXUUID:     "uuid-1",
		CreatedAt:  time.Now(),
		HTTPClient: &http.Client{Timeout: time.Second},
		Status:     "pending",
	}
	type outcome struct {
		res PollResult
		err error
	}
	first := make(chan outcome, 1)
	go func() {
		res, err := client.PollQRCode(context.Background(), sess)
		first <- outcome{res, err}
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("first poll did not reach upstream")
	}

	// A second poll while the first long poll is in flight must return the
	// cached status immediately without touching upstream.
	start := time.Now()
	res, err := client.PollQRCode(context.Background(), sess)
	if err != nil {
		t.Fatalf("concurrent PollQRCode() error = %v", err)
	}
	if res.Status != "pending" {
		t.Fatalf("concurrent PollQRCode() status = %q, want pending", res.Status)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("concurrent poll blocked for %v", elapsed)
	}
	if got := atomic.LoadInt64(&hits); got != 1 {
		t.Fatalf("upstream hits while first poll in flight = %d, want 1", got)
	}

	close(release)
	select {
	case out := <-first:
		if out.err != nil {
			t.Fatalf("first PollQRCode() error = %v", out.err)
		}
		if out.res.Status != "authorized" || out.res.Code != "code-abc" {
			t.Fatalf("first PollQRCode() = %#v, want authorized with code", out.res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first poll did not finish")
	}

	// Authorized state is served from the session cache without upstream calls.
	res, err = client.PollQRCode(context.Background(), sess)
	if err != nil || res.Status != "authorized" || res.Code != "code-abc" {
		t.Fatalf("cached PollQRCode() = (%#v, %v)", res, err)
	}
	if got := atomic.LoadInt64(&hits); got != 1 {
		t.Fatalf("upstream hits after authorization = %d, want 1", got)
	}
}
