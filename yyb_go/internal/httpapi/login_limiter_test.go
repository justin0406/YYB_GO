package httpapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoginLimiterTokenBucketPerIP(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	lim := newLoginLimiter()
	lim.now = func() time.Time { return now }

	for i := 0; i < loginBucketCapacity; i++ {
		if ok, _ := lim.allow("203.0.113.1"); !ok {
			t.Fatalf("attempt %d within capacity was refused", i+1)
		}
	}
	ok, wait := lim.allow("203.0.113.1")
	if ok {
		t.Fatalf("attempt beyond capacity was allowed")
	}
	if wait <= 0 || wait > loginBucketWindow {
		t.Fatalf("wait = %v, want (0, %v]", wait, loginBucketWindow)
	}
	// Another IP has its own bucket.
	if ok, _ := lim.allow("203.0.113.2"); !ok {
		t.Fatalf("different IP must not share the first IP's bucket")
	}
	// Advancing by one refill interval yields exactly one token.
	now = now.Add(loginBucketWindow / loginBucketCapacity)
	if ok, _ := lim.allow("203.0.113.1"); !ok {
		t.Fatalf("bucket did not refill after %v", loginBucketWindow/loginBucketCapacity)
	}
	if ok, _ := lim.allow("203.0.113.1"); ok {
		t.Fatalf("refill produced more than one token")
	}
}

func TestLoginHandlerRateLimitReturnsRetryAfter(t *testing.T) {
	app := newTestApp(t, Config{AuthUser: "admin", AuthPassword: "s3cret"})
	handler := app.Handler()
	for i := 0; i < loginBucketCapacity; i++ {
		if ok, _ := app.loginLimiter.allow("203.0.113.7"); !ok {
			t.Fatalf("seed allow %d refused", i)
		}
	}
	form := url.Values{"username": {"admin"}, "password": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.RemoteAddr = "203.0.113.7:4444"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("POST /login over limit status = %d, want 429", rec.Code)
	}
	ra := rec.Header().Get("Retry-After")
	secs, err := strconv.Atoi(ra)
	if err != nil || secs < 1 || secs > int(loginBucketWindow.Seconds()) {
		t.Fatalf("Retry-After = %q, want 1..%d seconds", ra, int(loginBucketWindow.Seconds()))
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == sessionCookieName && ck.Value != "" {
			t.Fatalf("rate-limited login must not create a session")
		}
	}
}

func TestLoginHandlerGlobalConcurrencyLimit(t *testing.T) {
	app := newTestApp(t, Config{AuthUser: "admin", AuthPassword: "s3cret"})
	handler := app.Handler()
	for i := 0; i < loginMaxConcurrent; i++ {
		if !app.loginLimiter.tryAcquireSlot() {
			t.Fatalf("could not fill slot %d", i)
		}
	}
	form := url.Values{"username": {"admin"}, "password": {"s3cret"}}
	post := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.RemoteAddr = "203.0.113.8:5555"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	rec := post()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("POST /login with all slots busy status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("concurrency refusal missing Retry-After")
	}
	app.loginLimiter.releaseSlot()
	if rec := post(); rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login after slot freed status = %d, want 303", rec.Code)
	}
}

func TestLoginLimiterBoundsIPTable(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	lim := newLoginLimiter()
	lim.now = func() time.Time { return now }
	for i := 0; i < loginLimiterMaxEntries+16; i++ {
		lim.allow("10.0." + strconv.Itoa(i/256) + "." + strconv.Itoa(i%256))
	}
	if len(lim.buckets) > loginLimiterMaxEntries {
		t.Fatalf("buckets = %d, want <= %d", len(lim.buckets), loginLimiterMaxEntries)
	}
	// Fully refilled buckets are pruned on the next insertion.
	now = now.Add(loginBucketWindow * 2)
	for i := 0; i < 4; i++ {
		lim.allow("198.51.100." + strconv.Itoa(i))
	}
	if len(lim.buckets) > 8 {
		t.Fatalf("stale buckets were not pruned: %d remain", len(lim.buckets))
	}
}
