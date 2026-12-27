package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"yyb_go/internal/store"
)

func TestNotifierDedupesPerAuthorization(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := newNotifier(notifyChannelWeCom, srv.URL, "")
	acc := &store.WechatAccount{
		ID:          7,
		OpenID:      "openid-7",
		Credentials: map[string]any{"accesstoken": "a", "refresh_refreshed_at": float64(1000)},
	}
	n.notifyAccountExpired(acc, "42007")
	n.notifyAccountExpired(acc, "42007") // same authorization: deduped
	n.wait()
	if got := atomic.LoadInt64(&hits); got != 1 {
		t.Fatalf("deliveries = %d, want 1 (dedupe per authorization)", got)
	}

	// A re-scan produces a new authorization timestamp and may notify again.
	acc.Credentials["refresh_refreshed_at"] = float64(2000)
	n.notifyAccountExpired(acc, "42007")
	n.wait()
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("deliveries after re-scan = %d, want 2", got)
	}
}

func TestNotifierDisabledWithoutChannel(t *testing.T) {
	n := newNotifier("", "token", "")
	if n.enabled() {
		t.Fatalf("notifier without a channel must be disabled")
	}
	if n.claim(1, 1) {
		t.Fatalf("disabled notifier must never claim a notification")
	}
	n2 := newNotifier(notifyChannelPushPlus, "", "")
	if n2.enabled() {
		t.Fatalf("notifier without a token must be disabled")
	}
}

func TestNotifierDeliveryFailureIsNotFatal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	n := newNotifier(notifyChannelPushPlus, srv.URL, "")
	acc := &store.WechatAccount{ID: 1, OpenID: "o"}
	n.notifyAccountExpired(acc, "x")
	n.wait() // must return without panicking or blocking
}

func TestNotifierRedactsTokenOnTransportError(t *testing.T) {
	n := newNotifier(notifyChannelWeCom, "http://127.0.0.1:1/secret-key-should-not-appear", "")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := n.deliver(ctx, "t", "b")
	if err == nil {
		t.Fatalf("deliver() to a closed port must fail")
	}
	if got := err.Error(); contains(got, "secret-key") {
		t.Fatalf("error leaks the token: %s", got)
	}
}

func TestNotifyAccountExpiredBodyIsJSONSafe(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	n := newNotifier(notifyChannelWeCom, srv.URL, "")
	acc := &store.WechatAccount{ID: 3, OpenID: "openid-3", Nickname: strPtr("泽腾")}
	n.notifyAccountExpired(acc, "42007")
	n.wait()
	if got["msgtype"] != "text" {
		t.Fatalf("wecom payload msgtype = %v, want text", got["msgtype"])
	}
}

func strPtr(s string) *string { return &s }

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestPruneSentDropsAgedKeys(t *testing.T) {
	n := newNotifier("serverchan", "tok", "")
	n.sent["1:100"] = time.Now().Add(-2 * sessionLifetime)
	n.sent["2:200"] = time.Now()

	n.pruneSent(sessionLifetime)

	if _, ok := n.sent["1:100"]; ok {
		t.Fatal("aged dedupe key must be pruned")
	}
	if _, ok := n.sent["2:200"]; !ok {
		t.Fatal("fresh dedupe key must be kept")
	}
}

func TestNotifierRetriesTransientFailure(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt64(&hits, 1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	n := newNotifier(notifyChannelWeCom, srv.URL, "")
	n.retryBackoff = time.Millisecond
	acc := &store.WechatAccount{ID: 11, OpenID: "openid-11"}
	n.notifyAccountExpired(acc, "42007")
	n.wait()
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("delivery attempts = %d, want 2 (one retry after transient failure)", got)
	}
}

func TestNotifierReleasesClaimAfterExhaustedRetries(t *testing.T) {
	var hits int64
	var succeed int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if atomic.LoadInt32(&succeed) == 0 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	n := newNotifier(notifyChannelWeCom, srv.URL, "")
	n.retryBackoff = time.Millisecond
	n.maxAttempts = 2
	acc := &store.WechatAccount{ID: 12, OpenID: "openid-12"}
	n.notifyAccountExpired(acc, "42007")
	n.wait()
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("delivery attempts = %d, want 2", got)
	}
	key := notifyKey(acc.ID, 0)
	n.mu.Lock()
	_, claimed := n.sent[key]
	n.mu.Unlock()
	if claimed {
		t.Fatalf("claim was not released after exhausted retries")
	}
	// A later report for the same authorization is retried and can succeed.
	atomic.StoreInt32(&succeed, 1)
	n.notifyAccountExpired(acc, "42007")
	n.wait()
	if got := atomic.LoadInt64(&hits); got != 3 {
		t.Fatalf("delivery attempts after release = %d, want 3", got)
	}
	// Once delivered the claim stays and dedupes.
	n.notifyAccountExpired(acc, "42007")
	n.wait()
	if got := atomic.LoadInt64(&hits); got != 3 {
		t.Fatalf("delivery attempts after success = %d, want 3 (deduped)", got)
	}
}

func TestNotifierShutdownDropsNewAndCancelsInFlight(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	base, cancel := context.WithCancel(context.Background())
	n := newNotifier(notifyChannelWeCom, srv.URL, "")
	n.ctx = base
	n.notifyAccountExpired(&store.WechatAccount{ID: 1, OpenID: "o1"}, "x")
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("delivery did not start")
	}
	cancel()
	done := make(chan struct{})
	go func() {
		n.shutdown()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown() did not cancel/await the in-flight delivery")
	}
	before := atomic.LoadInt64(&hits)
	n.notifyAccountExpired(&store.WechatAccount{ID: 2, OpenID: "o2"}, "x")
	if n.send("k", "t", "b") {
		t.Fatal("send() after shutdown must be rejected")
	}
	n.wait()
	if got := atomic.LoadInt64(&hits); got != before {
		t.Fatalf("notifications started after shutdown: hits %d -> %d", before, got)
	}
}

func TestNotifierShutdownConcurrentWithSendDoesNotRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	n := newNotifier(notifyChannelWeCom, srv.URL, "")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := int64(0); i < 50; i++ {
			n.notifyAccountExpired(&store.WechatAccount{ID: i, OpenID: "o"}, "x")
		}
	}()
	// Give the producer a head start, then close while it may still be sending.
	time.Sleep(time.Millisecond)
	n.shutdown()
	<-done
	n.wait()
}
