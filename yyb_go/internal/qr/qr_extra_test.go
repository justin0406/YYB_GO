package qr

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"yyb_go/internal/protocol"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestParsePoll(t *testing.T) {
	code, wxcode := parsePoll("window.wx_errcode=405;window.wx_code='abc';")
	if code == nil || *code != 405 || wxcode != "abc" {
		t.Fatalf("parsePoll = (%v, %q)", code, wxcode)
	}
	code, wxcode = parsePoll("window.wx_errcode=408;")
	if code == nil || *code != 408 || wxcode != "" {
		t.Fatalf("parsePoll(pending) = (%v, %q)", code, wxcode)
	}
	code, wxcode = parsePoll("nothing here")
	if code != nil || wxcode != "" {
		t.Fatalf("parsePoll(empty) = (%v, %q)", code, wxcode)
	}
	code, wxcode = parsePoll("window.wx_errcode=abc")
	if code != nil || wxcode != "" {
		t.Fatalf("parsePoll(non-numeric) = (%v, %q)", code, wxcode)
	}
}

func TestCredentialsFromJar(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	cb := "https://yybadaccess.3g.qq.com/pc_yyb/pcyyb_oauth?code=1"
	u, _ := url.Parse(cb)
	jar.SetCookies(u, []*http.Cookie{
		{Name: "openid", Value: "oid-1", Path: "/"},
		{Name: "accesstoken", Value: "at-1", Path: "/"},
		{Name: "refreshtoken", Value: "rt-1", Path: "/"},
		{Name: "logintype", Value: "PC", Path: "/"},
		{Name: "nickname", Value: "nick", Path: "/"},
		{Name: "expires_in", Value: "3600", Path: "/"},
	})
	creds, err := credentialsFromJar(jar, cb)
	if err != nil {
		t.Fatalf("credentialsFromJar: %v", err)
	}
	if creds.OpenID != "oid-1" || creds.AccessToken != "at-1" || creds.RefreshToken != "rt-1" ||
		creds.LoginType != "PC" || creds.Nickname != "nick" || creds.ExpiresIn != 3600 {
		t.Fatalf("credentialsFromJar = %+v", creds)
	}
	if creds.ExpiresAt < time.Now().Unix() {
		t.Fatalf("ExpiresAt = %d, want future", creds.ExpiresAt)
	}

	// Defaults: logintype WX, expires_in 7200.
	jar2, _ := cookiejar.New(nil)
	jar2.SetCookies(u, []*http.Cookie{
		{Name: "openid", Value: "oid-2", Path: "/"},
		{Name: "accesstoken", Value: "at-2", Path: "/"},
		{Name: "expires_in", Value: "not-a-number", Path: "/"},
	})
	creds, err = credentialsFromJar(jar2, cb)
	if err != nil || creds.LoginType != "WX" || creds.ExpiresIn != 7200 {
		t.Fatalf("credentialsFromJar(defaults) = (%+v, %v)", creds, err)
	}

	// Missing required cookies fails.
	empty, _ := cookiejar.New(nil)
	if _, err := credentialsFromJar(empty, cb); err == nil {
		t.Fatal("credentialsFromJar(empty) = nil error")
	}
	// Invalid callback URL still falls back to host cookies check (no panic).
	if _, err := credentialsFromJar(empty, "://bad"); err == nil {
		t.Fatal("credentialsFromJar(bad url) = nil error")
	}
}

func TestDataURIJPEG(t *testing.T) {
	raw := []byte{1, 2, 3}
	uri := DataURIJPEG(raw)
	const prefix = "data:image/jpeg;base64,"
	if !strings.HasPrefix(uri, prefix) {
		t.Fatalf("DataURIJPEG = %q", uri)
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, prefix))
	if err != nil || string(dec) != string(raw) {
		t.Fatalf("DataURIJPEG payload = %x, %v", dec, err)
	}
}

func TestFetchQRCodeImage(t *testing.T) {
	var status atomic.Int32
	status.Store(200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Errorf("missing User-Agent")
		}
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte("jpeg-bytes"))
	}))
	defer srv.Close()
	client := NewClient(time.Second)
	sess := &Session{QRCodeURL: srv.URL, HTTPClient: srv.Client()}
	got, err := client.FetchQRCodeImage(context.Background(), sess)
	if err != nil || string(got) != "jpeg-bytes" {
		t.Fatalf("FetchQRCodeImage = (%q, %v)", got, err)
	}
	status.Store(500)
	if _, err := client.FetchQRCodeImage(context.Background(), sess); err == nil {
		t.Fatal("FetchQRCodeImage(500) = nil error")
	}
	// Oversized body is rejected.
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, maxQRImageBytes+10))
	}))
	defer big.Close()
	sess = &Session{QRCodeURL: big.URL, HTTPClient: big.Client()}
	if _, err := client.FetchQRCodeImage(context.Background(), sess); err == nil {
		t.Fatal("FetchQRCodeImage(oversized) = nil error")
	}
	// Request construction error.
	sess = &Session{QRCodeURL: "://bad", HTTPClient: srv.Client()}
	if _, err := client.FetchQRCodeImage(context.Background(), sess); err == nil {
		t.Fatal("FetchQRCodeImage(bad url) = nil error")
	}
	// Transport error.
	sess = &Session{QRCodeURL: "http://example.invalid", HTTPClient: &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("offline")
	})}}
	if _, err := client.FetchQRCodeImage(context.Background(), sess); err == nil {
		t.Fatal("FetchQRCodeImage(transport) = nil error")
	}
}

func TestCreateSessionAndGetQRCodeImage(t *testing.T) {
	var sawUA atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/connect/qrconnect":
			sawUA.Store(r.Header.Get("User-Agent"))
			_, _ = io.WriteString(w, `<html><img src="/connect/qrcode/uuid-123"/></html>`)
		case "/connect/qrcode/uuid-123":
			_, _ = w.Write([]byte("qr-image"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient(time.Second)
	client.oauthURL = srv.URL + "/connect/qrconnect"
	client.qrCodeBase = srv.URL + "/connect/qrcode/"

	sess, err := client.CreateSession(context.Background())
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if sess.WXUUID != "uuid-123" || sess.QRCodeURL != srv.URL+"/connect/qrcode/uuid-123" ||
		len(sess.ID) != 32 || sess.Status != "pending" || sess.Jar == nil || sess.HTTPClient == nil {
		t.Fatalf("CreateSession session = %+v", sess)
	}
	if sess.Age() < 0 {
		t.Fatalf("Session.Age = %v", sess.Age())
	}
	if got, _ := sawUA.Load().(string); got != "Mozilla/5.0" {
		t.Fatalf("CreateSession User-Agent = %q", got)
	}
	img, err := client.GetQRCodeImage(context.Background())
	if err != nil || string(img.ImageBytes) != "qr-image" || img.Session == nil {
		t.Fatalf("GetQRCodeImage = (%+v, %v)", img, err)
	}

	// Page without the QR uuid fails.
	client.oauthURL = srv.URL + "/nope"
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "<html>no code</html>")
	}))
	defer bad.Close()
	client.oauthURL = bad.URL
	if _, err := client.CreateSession(context.Background()); err == nil {
		t.Fatal("CreateSession(missing uuid) = nil error")
	}
	// Transport failure.
	client.oauthURL = "http://example.invalid/connect"
	if _, err := client.CreateSession(context.Background()); err == nil {
		t.Fatal("CreateSession(transport error) = nil error")
	}
	// Canceled context fails the request.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client.oauthURL = srv.URL + "/connect/qrconnect"
	if _, err := client.CreateSession(ctx); err == nil {
		t.Fatal("CreateSession(canceled ctx) = nil error")
	}
	if _, err := client.GetQRCodeImage(ctx); err == nil {
		t.Fatal("GetQRCodeImage(canceled ctx) = nil error")
	}
}

func TestPollQRCodeStatuses(t *testing.T) {
	body := ""
	var status atomic.Int32
	status.Store(200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	client := NewClient(time.Second)
	client.pollBase = srv.URL

	cases := []struct {
		name      string
		body      string
		want      string
		wantErr   bool
		wantTrunc bool
	}{
		{"pending", "window.wx_errcode=408;", "pending", false, false},
		{"scanned", "window.wx_errcode=404;", "scanned", false, false},
		{"cancelled", "window.wx_errcode=403;", "cancelled", false, false},
		{"expired", "window.wx_errcode=402;", "expired", false, false},
		{"authorized", "window.wx_errcode=405;window.wx_code='xyz';", "authorized", false, false},
		{"unknown", "something odd", "unknown", false, false},
		{"unknown 405 no code", "window.wx_errcode=405;", "unknown", false, false},
		{"unknown truncated", strings.Repeat("x", 300), "unknown", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body = tc.body
			status.Store(200)
			sess := &Session{
				ID: "sid", WXUUID: "uuid", CreatedAt: time.Now(),
				HTTPClient: &http.Client{Timeout: time.Second}, Status: "pending",
			}
			res, err := client.PollQRCode(context.Background(), sess)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("PollQRCode error = %v", err)
			}
			if res.Status != tc.want {
				t.Fatalf("status = %q, want %q", res.Status, tc.want)
			}
			if sess.Status != tc.want {
				t.Fatalf("session status = %q, want %q", sess.Status, tc.want)
			}
			if tc.wantTrunc && len(sess.Error) != 200 {
				t.Fatalf("sess.Error len = %d, want 200", len(sess.Error))
			}
			if tc.want == "authorized" && sess.AuthorizeCode != "xyz" {
				t.Fatalf("AuthorizeCode = %q", sess.AuthorizeCode)
			}
		})
	}

	// Transport error from upstream.
	status.Store(500)
	// Status code 500 still returns body; use a failing transport instead.
	client.pollBase = "http://example.invalid"
	sess := &Session{ID: "sid", WXUUID: "uuid", HTTPClient: &http.Client{Timeout: time.Second}}
	if _, err := client.PollQRCode(context.Background(), sess); err == nil {
		t.Fatal("PollQRCode(transport error) = nil error")
	}
	// Canceled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.PollQRCode(ctx, sess); err == nil {
		t.Fatal("PollQRCode(canceled) = nil error")
	}
	// Request construction error.
	client.pollBase = "://bad"
	if _, err := client.PollQRCode(context.Background(), sess); err == nil {
		t.Fatal("PollQRCode(bad url) = nil error")
	}
	// Cached confirmed and authorized states do not touch upstream.
	client.pollBase = "http://example.invalid"
	if res, err := client.PollQRCode(context.Background(), &Session{LoginBuffer: "lb"}); err != nil || res.Status != "confirmed" {
		t.Fatalf("PollQRCode(cached confirmed) = (%+v, %v)", res, err)
	}
	if res, err := client.PollQRCode(context.Background(), &Session{AuthorizeCode: "abc"}); err != nil || res.Status != "authorized" || res.Code != "abc" {
		t.Fatalf("PollQRCode(cached authorized) = (%+v, %v)", res, err)
	}
}

func TestGetLoginBufferAndRefresh(t *testing.T) {
	ctx := context.Background()

	// Cached result returns without network.
	cached := &Session{
		LoginBuffer:   "lb-cached",
		Credentials:   &protocol.LoginBufferCredentials{OpenID: "oid"},
		HTTPClient:    &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("must not dial") })},
		Jar:           nil,
		AuthorizeCode: "code",
	}
	client := NewClient(time.Second)
	res, err := client.GetLoginBuffer(ctx, cached)
	if err != nil || res.LoginBuffer != "lb-cached" || res.Credentials.OpenID != "oid" {
		t.Fatalf("GetLoginBuffer(cached) = (%+v, %v)", res, err)
	}

	// Not authorized yet.
	if _, err := client.GetLoginBuffer(ctx, &Session{}); err == nil {
		t.Fatal("GetLoginBuffer(not authorized) = nil error")
	}

	// Full flow: callback sets cookies, fetchBuffer returns the login_buffer.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "openid", Value: "oid-full", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "accesstoken", Value: "at-full", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "refreshtoken", Value: "rt-full", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "nickname", Value: "nick-full", Path: "/"})
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client.callbackURL = srv.URL + "/callback"
	var gotCreds protocol.LoginBufferCredentials
	client.fetchBuffer = func(_ context.Context, creds protocol.LoginBufferCredentials) (string, error) {
		gotCreds = creds
		return "lb-full", nil
	}
	sess := &Session{
		ID:            "sid",
		AuthorizeCode: "auth-code",
		HTTPClient:    &http.Client{Timeout: time.Second, Jar: jar},
		Jar:           jar,
	}
	res, err = client.GetLoginBuffer(ctx, sess)
	if err != nil {
		t.Fatalf("GetLoginBuffer(full): %v", err)
	}
	if res.LoginBuffer != "lb-full" || res.Credentials.OpenID != "oid-full" || res.Credentials.AccessToken != "at-full" ||
		sess.Status != "confirmed" || sess.LoginBuffer != "lb-full" || sess.Credentials == nil {
		t.Fatalf("GetLoginBuffer(full) = %+v, sess=%+v", res, sess)
	}
	if gotCreds.OpenID != "oid-full" || gotCreds.RefreshToken != "rt-full" {
		t.Fatalf("fetchBuffer creds = %+v", gotCreds)
	}
	// Second call is served from the session cache.
	res2, err := client.GetLoginBuffer(ctx, sess)
	if err != nil || res2.LoginBuffer != "lb-full" || hits.Load() != 1 {
		t.Fatalf("GetLoginBuffer(cached after confirm) = (%+v, %v), hits=%d", res2, err, hits.Load())
	}

	// fetchBuffer failure propagates.
	client.fetchBuffer = func(context.Context, protocol.LoginBufferCredentials) (string, error) {
		return "", errors.New("fetch failed")
	}
	sess2 := &Session{
		AuthorizeCode: "code",
		HTTPClient:    &http.Client{Timeout: time.Second, Jar: jar},
		Jar:           jar,
	}
	if _, err := client.GetLoginBuffer(ctx, sess2); err == nil {
		t.Fatal("GetLoginBuffer(fetch error) = nil error")
	}

	// Missing cookies from the callback fails.
	noCookie := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "no cookies")
	}))
	defer noCookie.Close()
	client.callbackURL = noCookie.URL
	jar3, _ := cookiejar.New(nil)
	sess3 := &Session{AuthorizeCode: "c", HTTPClient: &http.Client{Timeout: time.Second, Jar: jar3}, Jar: jar3}
	if _, err := client.GetLoginBuffer(ctx, sess3); err == nil {
		t.Fatal("GetLoginBuffer(missing cookies) = nil error")
	}

	// Callback transport failure.
	client.callbackURL = srv.URL + "/callback"
	broken := &Session{
		AuthorizeCode: "c",
		HTTPClient: &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("transport down")
		})},
		Jar: jar,
	}
	if _, err := client.GetLoginBuffer(ctx, broken); err == nil {
		t.Fatal("GetLoginBuffer(transport error) = nil error")
	}
	// Request construction failure.
	client.callbackURL = "://bad"
	sess4 := &Session{AuthorizeCode: "c", HTTPClient: sessionClientWithJar(jar), Jar: jar}
	if _, err := client.GetLoginBuffer(ctx, sess4); err == nil {
		t.Fatal("GetLoginBuffer(bad callback url) = nil error")
	}

	// RefreshLoginBuffer delegates; canceled ctx and missing refresh token fail
	// locally without touching the network.
	client2 := NewClient(time.Second)
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client2.RefreshLoginBuffer(cctx, protocol.LoginBufferCredentials{RefreshToken: "rt"}); err == nil {
		t.Fatal("RefreshLoginBuffer(canceled) = nil error")
	}
	if _, err := client2.RefreshLoginBuffer(cctx, protocol.LoginBufferCredentials{}); !errors.Is(err, protocol.ErrAuthRejected) {
		t.Fatalf("RefreshLoginBuffer(no refresh token) err = %v", err)
	}
	if client2.LoginBuffers() == nil {
		t.Fatal("LoginBuffers() = nil")
	}
}

func sessionClientWithJar(jar http.CookieJar) *http.Client {
	return &http.Client{Timeout: time.Second, Jar: jar}
}

func TestPollResultJSONShape(t *testing.T) {
	code := 405
	res := PollResult{Status: "authorized", ErrCode: &code, Code: "secret", Message: "msg"}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "msg") {
		t.Fatalf("PollResult JSON leaks internal fields: %s", raw)
	}
	if !strings.Contains(string(raw), `"status":"authorized"`) || !strings.Contains(string(raw), `"errcode":405`) {
		t.Fatalf("PollResult JSON = %s", raw)
	}
}
