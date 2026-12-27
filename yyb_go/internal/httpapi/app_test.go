package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"yyb_go/internal/protocol"
	"yyb_go/internal/qr"
	"yyb_go/internal/store"
	embedded "yyb_go/resource"
)

func TestStoreQRImageRollsBackOnWriteError(t *testing.T) {
	app := newTestApp(t, Config{})
	app.resources.QR = filepath.Join(t.TempDir(), "missing")
	if err := app.storeQRImage(&qr.Session{ID: "deadbeef"}, []byte("jpg")); err == nil {
		t.Fatalf("storeQRImage() into missing directory = nil, want error")
	}
	if sess := app.getQRSession("deadbeef"); sess != nil {
		t.Fatalf("failed image write must roll back the QR session registration")
	}
}

func TestCleanupQRKeepsLiveAndFreshFiles(t *testing.T) {
	app := newTestApp(t, Config{QRSessionTTL: time.Minute})
	const liveID, freshID, staleID = "live000000000000", "fresh00000000000", "stale00000000000"
	app.mu.Lock()
	app.qrSessions[liveID] = &qr.Session{ID: liveID, CreatedAt: time.Now()}
	app.mu.Unlock()
	for _, id := range []string{liveID, freshID, staleID} {
		if err := os.WriteFile(app.resources.qrPath(id), []byte("jpg"), 0o644); err != nil {
			t.Fatalf("write %s: %v", id, err)
		}
	}
	old := time.Now().Add(-2 * time.Minute)
	for _, id := range []string{liveID, staleID} {
		if err := os.Chtimes(app.resources.qrPath(id), old, old); err != nil {
			t.Fatalf("chtimes %s: %v", id, err)
		}
	}

	app.cleanupQR()

	exists := func(id string) bool {
		_, err := os.Stat(app.resources.qrPath(id))
		return err == nil
	}
	if !exists(liveID) {
		t.Fatalf("cleanupQR removed a live session's image")
	}
	if !exists(freshID) {
		t.Fatalf("cleanupQR removed a fresh image not yet past the TTL")
	}
	if exists(staleID) {
		t.Fatalf("cleanupQR kept a stale orphan image")
	}
}

func TestHandlerServesGinRoutesAndSwaggerDocs(t *testing.T) {
	t.Setenv("GIN_MODE", "test")

	app, err := NewApp(Config{
		ResourceRoot:   t.TempDir(),
		RequestTimeout: time.Second,
		AvatarTimeout:  time.Second,
		SessionTTL:     time.Minute,
		QRSessionTTL:   time.Minute,
	})
	if err != nil {
		t.Fatalf("NewApp() error = %v", err)
	}
	defer app.Close()

	handler := app.Handler()

	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/health", nil))
	if health.Code != http.StatusOK {
		t.Fatalf("GET /health status = %d", health.Code)
	}
	var healthBody struct {
		Code int            `json:"code"`
		Msg  string         `json:"msg"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(health.Body.Bytes(), &healthBody); err != nil {
		t.Fatalf("decode health JSON: %v", err)
	}
	if healthBody.Code != 0 || healthBody.Msg != "success" || healthBody.Data["ok"] != true {
		t.Fatalf("GET /health body = %#v", healthBody)
	}

	openapi := httptest.NewRecorder()
	handler.ServeHTTP(openapi, httptest.NewRequest(http.MethodGet, "/openapi.json", nil))
	if openapi.Code != http.StatusOK {
		t.Fatalf("GET /openapi.json status = %d", openapi.Code)
	}
	var spec map[string]any
	if err := json.Unmarshal(openapi.Body.Bytes(), &spec); err != nil {
		t.Fatalf("decode OpenAPI JSON: %v", err)
	}
	if spec["openapi"] != "3.0.3" {
		t.Fatalf("openapi version = %v", spec["openapi"])
	}
	if _, ok := spec["code"]; ok {
		t.Fatalf("OpenAPI JSON should not be wrapped in API envelope")
	}
	paths, ok := spec["paths"].(map[string]any)
	if !ok {
		t.Fatalf("OpenAPI paths missing or invalid")
	}
	for _, path := range []string{"/wxapp/getCode", "/wxapp/getPhoneNumber", "/wxapp/operateWxData", "/accounts/avatar"} {
		if _, ok := paths[path]; !ok {
			t.Fatalf("OpenAPI path %s missing", path)
		}
	}
	for _, path := range []string{"/wxapp/getCode", "/wxapp/getPhoneNumber", "/wxapp/operateWxData"} {
		pathItem := paths[path].(map[string]any)
		post := pathItem["post"].(map[string]any)
		tags := post["tags"].([]any)
		if len(tags) != 1 || tags[0] != "wxapp" {
			t.Fatalf("OpenAPI path %s tags = %#v, want [wxapp]", path, tags)
		}
	}
	for _, path := range []string{"/accounts/{ref}", "/accounts/{ref}/getCode", "/accounts/{ref}/getPhoneNumber", "/accounts/{ref}/operateWxData", "/accounts/getCode", "/accounts/getPhoneNumber", "/accounts/operateWxData"} {
		if _, ok := paths[path]; ok {
			t.Fatalf("OpenAPI still exposes old account feature route %s", path)
		}
	}
	if _, ok := paths["/features"]; ok {
		t.Fatalf("OpenAPI still exposes /features")
	}

	docs := httptest.NewRecorder()
	handler.ServeHTTP(docs, httptest.NewRequest(http.MethodGet, "/docs", nil))
	if docs.Code != http.StatusMovedPermanently {
		t.Fatalf("GET /docs status = %d", docs.Code)
	}
	if got := docs.Header().Get("Location"); got != "/docs/index.html" {
		t.Fatalf("GET /docs Location = %q", got)
	}

	features := httptest.NewRecorder()
	handler.ServeHTTP(features, httptest.NewRequest(http.MethodGet, "/features", nil))
	if features.Code != http.StatusNotFound {
		t.Fatalf("GET /features status = %d", features.Code)
	}
	var notFoundBody struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data any    `json:"data"`
	}
	if err := json.Unmarshal(features.Body.Bytes(), &notFoundBody); err != nil {
		t.Fatalf("decode /features error JSON: %v", err)
	}
	if notFoundBody.Code == 0 || notFoundBody.Msg == "" || notFoundBody.Data != nil {
		t.Fatalf("GET /features body = %#v", notFoundBody)
	}

	oldPath := httptest.NewRecorder()
	handler.ServeHTTP(oldPath, httptest.NewRequest(http.MethodPost, "/accounts/getCode", nil))
	if oldPath.Code != http.StatusNotFound {
		t.Fatalf("POST old account feature route status = %d", oldPath.Code)
	}
}

func newTestApp(t *testing.T, cfg Config) *App {
	t.Helper()
	t.Setenv("GIN_MODE", "test")
	if cfg.ResourceRoot == "" {
		cfg.ResourceRoot = t.TempDir()
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = time.Second
	}
	if cfg.AvatarTimeout == 0 {
		cfg.AvatarTimeout = time.Second
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = time.Minute
	}
	if cfg.QRSessionTTL == 0 {
		cfg.QRSessionTTL = time.Minute
	}
	app, err := NewApp(cfg)
	if err != nil {
		t.Fatalf("NewApp() error = %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

func TestHandlerRequiresLogin(t *testing.T) {
	app := newTestApp(t, Config{AuthUser: "admin", AuthPassword: "s3cret"})
	handler := app.Handler()

	open := func(method, target string, header map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		for k, v := range header {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	login := func(user, pass string) *httptest.ResponseRecorder {
		form := url.Values{"username": {user}, "password": {pass}, "next": {"/accounts"}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Open routes stay open with auth enabled.
	if rec := open(http.MethodGet, "/health", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /health with auth enabled status = %d, want 200", rec.Code)
	}
	if rec := open(http.MethodGet, "/login", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /login status = %d, want 200", rec.Code)
	}

	// API clients get a 401 JSON envelope; browsers get redirected to /login.
	if rec := open(http.MethodGet, "/accounts", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /accounts without session status = %d, want 401", rec.Code)
	}
	browser := open(http.MethodGet, "/accounts", map[string]string{"Accept": "text/html,application/xhtml+xml"})
	if browser.Code != http.StatusFound {
		t.Fatalf("browser GET /accounts status = %d, want 302", browser.Code)
	}
	if loc := browser.Header().Get("Location"); !strings.HasPrefix(loc, "/login?next=") {
		t.Fatalf("browser redirect Location = %q, want /login?next=...", loc)
	}

	// Wrong credentials do not reach the protected target.
	if rec := login("admin", "wrong"); rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login wrong password status = %d, want 303", rec.Code)
	} else if strings.Contains(rec.Header().Get("Location"), "/accounts") {
		t.Fatalf("wrong password redirected to %q, want back to /login", rec.Header().Get("Location"))
	}

	// Correct credentials redirect to next and set the session cookie.
	rec := login("admin", "s3cret")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login status = %d, want 303", rec.Code)
	}
	var session *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == sessionCookieName {
			session = ck
		}
	}
	if session == nil || session.Value == "" {
		t.Fatalf("POST /login did not set %s cookie", sessionCookieName)
	}

	// Session cookie authorizes protected routes.
	if rec := open(http.MethodGet, "/accounts", map[string]string{"Cookie": session.Name + "=" + session.Value}); rec.Code != http.StatusOK {
		t.Fatalf("GET /accounts with session cookie status = %d, want 200", rec.Code)
	}
	// Bearer password authorizes API clients without a session.
	if rec := open(http.MethodGet, "/accounts", map[string]string{"Authorization": "Bearer s3cret"}); rec.Code != http.StatusOK {
		t.Fatalf("GET /accounts with Bearer password status = %d, want 200", rec.Code)
	}
	if rec := open(http.MethodGet, "/accounts", map[string]string{"X-YYB-Token": "s3cret"}); rec.Code != http.StatusOK {
		t.Fatalf("GET /accounts with X-YYB-Token status = %d, want 200", rec.Code)
	}
	if rec := open(http.MethodGet, "/accounts", map[string]string{"Authorization": "Bearer wrong"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /accounts with wrong Bearer status = %d, want 401", rec.Code)
	}

	// Logout drops the session.
	logoutReq := httptest.NewRequest(http.MethodPost, "/logout", nil)
	logoutReq.AddCookie(session)
	logoutRec := httptest.NewRecorder()
	handler.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /logout status = %d, want 303", logoutRec.Code)
	}
	if rec := open(http.MethodGet, "/accounts", map[string]string{"Cookie": session.Name + "=" + session.Value}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /accounts after logout status = %d, want 401", rec.Code)
	}
}

func TestWXAppAppIDPolicy(t *testing.T) {
	t.Setenv("YYB_CODE_DENY_APPIDS", "wxdeadbeefcafe")
	app := newTestApp(t, Config{})

	post := func(a *App, appid string) *httptest.ResponseRecorder {
		body := `{"ref":"1","app_id":"` + appid + `"}`
		req := httptest.NewRequest(http.MethodPost, "/wxapp/getCode", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		a.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Built-in website-app AppIDs are refused before anything is sent
	// upstream, with a reason the caller can act on.
	rec := post(app, "wx5cd60c5d4817a188")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("blocked builtin appid status = %d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "网站应用") {
		t.Fatalf("blocked builtin appid body = %s, want reason", rec.Body.String())
	}
	// The env-configured deny list is honored too.
	if rec := post(app, "wxdeadbeefcafe"); rec.Code != http.StatusForbidden {
		t.Fatalf("blocked env appid status = %d, want 403", rec.Code)
	}
	// Unknown mini-program AppIDs pass the policy layer (they then fail on
	// account resolution).
	if rec := post(app, "wx1234567890abcdef"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown appid status = %d, want 404 (policy must not block it)", rec.Code)
	}

	// An explicit allow lifts even the built-in refusal.
	t.Setenv("YYB_CODE_ALLOW_APPIDS", "wx5cd60c5d4817a188")
	allowed := newTestApp(t, Config{})
	if rec := post(allowed, "wx5cd60c5d4817a188"); rec.Code != http.StatusNotFound {
		t.Fatalf("allowed appid status = %d, want 404 (policy must not block it)", rec.Code)
	}
}

func TestInvokeWXAppExpiredShortCircuit(t *testing.T) {
	app := newTestApp(t, Config{})
	ctx := context.Background()
	acc, err := app.db.UpsertAccount(ctx, "openid-expired", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	if err := app.db.SetAccountStatus(ctx, acc.ID, "expired"); err != nil {
		t.Fatalf("SetAccountStatus() error = %v", err)
	}
	// Reload like the HTTP handler does: the status lives in the DB row.
	acc, err = app.db.GetAccount(ctx, acc.ID)
	if err != nil {
		t.Fatalf("GetAccount() error = %v", err)
	}
	calls := 0
	_, err = app.invokeWXApp(ctx, acc, "wxapp", nil, func(context.Context, *store.WechatAccount, string, map[string]any) (map[string]any, error) {
		calls++
		return nil, nil
	})
	var expiredErr accountExpiredError
	if !errors.As(err, &expiredErr) {
		t.Fatalf("invokeWXApp() error = %v, want accountExpiredError", err)
	}
	if calls != 0 {
		t.Fatalf("expired account must not be touched upstream, calls = %d", calls)
	}
}

func TestInvokeWXAppErrorClassification(t *testing.T) {
	app := newTestApp(t, Config{})
	app.paceFn = func(context.Context, int64) error { return nil }
	ctx := context.Background()
	acc, err := app.db.UpsertAccount(ctx, "openid-classify", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}

	// Stale session: exactly one retry, then success; no credential refresh.
	calls := 0
	want := map[string]any{"ok": true}
	result, err := app.invokeWXApp(ctx, acc, "wxapp", nil, func(context.Context, *store.WechatAccount, string, map[string]any) (map[string]any, error) {
		calls++
		if calls == 1 {
			return nil, fmt.Errorf("send failed: %w", protocol.ErrStaleSession)
		}
		return want, nil
	})
	if err != nil {
		t.Fatalf("invokeWXApp() error = %v, want nil", err)
	}
	if calls != 2 {
		t.Fatalf("stale session retry calls = %d, want 2", calls)
	}
	if result["ok"] != true {
		t.Fatalf("invokeWXApp() result = %#v", result)
	}

	// Transport error: surfaced as-is, no retry, no status downgrade.
	calls = 0
	_, err = app.invokeWXApp(ctx, acc, "wxapp", nil, func(context.Context, *store.WechatAccount, string, map[string]any) (map[string]any, error) {
		calls++
		return nil, fmt.Errorf("dial tcp: i/o timeout")
	})
	if err == nil || errors.Is(err, accountExpiredError{}) {
		t.Fatalf("invokeWXApp() transport error = %v, want original error", err)
	}
	if calls != 1 {
		t.Fatalf("transport error calls = %d, want 1 (no retry)", calls)
	}
	reloaded, reloadErr := app.db.GetAccount(ctx, acc.ID)
	if reloadErr != nil {
		t.Fatalf("GetAccount() error = %v", reloadErr)
	}
	if reloaded.Status != nil && *reloaded.Status == "expired" {
		t.Fatalf("transport error must not mark account expired, status = %q", *reloaded.Status)
	}
}

func TestJSONBodyOverLimitIsRejected(t *testing.T) {
	app := newTestApp(t, Config{})
	handler := app.Handler()

	// 1MB 上限：超出 maxJSONBodyBytes 的 body 在解码阶段被拒，
	// 不会先被整个读进内存
	big := strings.Repeat("a", int(maxJSONBodyBytes)+1024)
	req := httptest.NewRequest(http.MethodPost, "/accounts/resync",
		strings.NewReader(`{"ref":"`+big+`"}`))
	req.Header.Set("content-type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized JSON body status = %d, want 400", rec.Code)
	}
}

func TestInvokeWXAppPacesEveryUpstreamStep(t *testing.T) {
	ctx := context.Background()

	// stale -> retry succeeds: entry and retry each take a paced slot.
	app := newTestApp(t, Config{})
	app.paceFn = func(context.Context, int64) error { return nil }
	acc, err := app.db.UpsertAccount(ctx, "openid-pace-1", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	var events []string
	app.paceFn = func(context.Context, int64) error {
		events = append(events, "pace")
		return nil
	}
	calls := 0
	_, err = app.invokeWXApp(ctx, acc, "wxapp", nil, func(context.Context, *store.WechatAccount, string, map[string]any) (map[string]any, error) {
		calls++
		events = append(events, "call")
		if calls == 1 {
			return nil, fmt.Errorf("stale: %w", protocol.ErrStaleSession)
		}
		return map[string]any{"ok": true}, nil
	})
	if err != nil {
		t.Fatalf("invokeWXApp() error = %v", err)
	}
	if got := strings.Join(events, ","); got != "pace,call,pace,call" {
		t.Fatalf("events = %s, want pace,call,pace,call", got)
	}

	// stale -> auth rejected -> forced refresh: the refresh takes its own slot.
	app2 := newTestApp(t, Config{})
	// Credentials without a refresh token make the refresh fail locally
	// (ErrAuthRejected -> expired) without touching the network.
	acc2, err := app2.db.UpsertAccount(ctx, "openid-pace-2", "buffer", nil, nil, nil, nil,
		map[string]any{"openid": "openid-pace-2", "accesstoken": "tok"}, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	events = nil
	app2.paceFn = func(context.Context, int64) error {
		events = append(events, "pace")
		return nil
	}
	calls = 0
	_, err = app2.invokeWXApp(ctx, acc2, "wxapp", nil, func(context.Context, *store.WechatAccount, string, map[string]any) (map[string]any, error) {
		calls++
		events = append(events, "call")
		if calls == 1 {
			return nil, fmt.Errorf("stale: %w", protocol.ErrStaleSession)
		}
		return nil, fmt.Errorf("rejected: %w", protocol.ErrAuthRejected)
	})
	var expiredErr accountExpiredError
	if !errors.As(err, &expiredErr) {
		t.Fatalf("invokeWXApp() error = %v, want accountExpiredError", err)
	}
	if got := strings.Join(events, ","); got != "pace,call,pace,call,pace" {
		t.Fatalf("events = %s, want pace,call,pace,call,pace", got)
	}

	// A pacing refusal before the stale retry returns 429-class error without
	// issuing the retry.
	app3 := newTestApp(t, Config{})
	acc3, err := app3.db.UpsertAccount(ctx, "openid-pace-3", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	paceCalls := 0
	app3.paceFn = func(context.Context, int64) error {
		paceCalls++
		if paceCalls > 1 {
			return fmt.Errorf("%w: queue full", protocol.ErrPacingRefused)
		}
		return nil
	}
	calls = 0
	_, err = app3.invokeWXApp(ctx, acc3, "wxapp", nil, func(context.Context, *store.WechatAccount, string, map[string]any) (map[string]any, error) {
		calls++
		return nil, fmt.Errorf("stale: %w", protocol.ErrStaleSession)
	})
	if !errors.Is(err, protocol.ErrPacingRefused) {
		t.Fatalf("invokeWXApp() error = %v, want ErrPacingRefused", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1 (retry refused before reaching upstream)", calls)
	}
}

func TestNewAppDoesNotBlockOnInitialKeepalive(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()
	seed, err := NewApp(Config{ResourceRoot: root, RequestTimeout: time.Second, SessionTTL: time.Minute, QRSessionTTL: time.Minute})
	if err != nil {
		t.Fatalf("NewApp() error = %v", err)
	}
	creds := map[string]any{
		"openid":       "openid-due",
		"accesstoken":  "token",
		"refreshtoken": "refresh",
		"expires_at":   time.Now().Add(30 * time.Second).Unix(),
	}
	if _, err := seed.db.UpsertAccount(ctx, "openid-due", "buffer", nil, nil, nil, nil, creds, nil); err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	_ = seed.Close()

	start := time.Now()
	app, err := NewApp(Config{ResourceRoot: root, RequestTimeout: time.Second, SessionTTL: time.Minute, QRSessionTTL: time.Minute})
	if err != nil {
		t.Fatalf("second NewApp() error = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		_ = app.Close()
		t.Fatalf("NewApp() blocked on the initial keepalive for %v", elapsed)
	}

	closed := make(chan struct{})
	go func() {
		_ = app.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close() did not cancel the in-flight keepalive within 3s")
	}
}

func TestScanPagesEscapeAccountFields(t *testing.T) {
	raw, err := embedded.Templates.ReadFile("templates/scan.html")
	if err != nil {
		t.Fatalf("read embedded scan.html: %v", err)
	}
	scan := string(raw)
	for _, want := range []string{"function escapeHTML", "escapeHTML(name)", "escapeHTML(acc.openid)", "escapeHTML(acc.status)"} {
		if !strings.Contains(scan, want) {
			t.Fatalf("scan.html missing %q", want)
		}
	}
	for _, rawInterpolation := range []string{"<b>${name}</b>", "openid：${acc.openid}", "状态：${acc.status}"} {
		if strings.Contains(scan, rawInterpolation) {
			t.Fatalf("scan.html still interpolates account fields unescaped: %q", rawInterpolation)
		}
	}
	if strings.Contains(scan, "setInterval(poll") || !strings.Contains(scan, "setTimeout") {
		t.Fatalf("scan.html must poll serially with setTimeout instead of overlapping setInterval")
	}
	if strings.Contains(scan, ".innerHTML = `<div>账号：<b>${name}") {
		t.Fatalf("scan.html still builds the account box unescaped")
	}
}

func TestEmbeddedTemplatesIgnoreStaleDiskCopy(t *testing.T) {
	app := newTestApp(t, Config{})
	// Simulate an upgraded container whose old data volume still carries a
	// stale templates directory.
	staleDir := filepath.Join(app.resources.Root, "templates")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatalf("mkdir stale templates: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, "scan.html"), []byte("STALE-DISK-TEMPLATE"), 0o600); err != nil {
		t.Fatalf("write stale template: %v", err)
	}
	handler := app.Handler()
	for _, tc := range []struct{ path, want string }{
		{"/", "YYB"},
		{"/scan", "扫码添加账号"},
		{"/login", "登录"},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", tc.path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("GET %s Content-Type = %q, want text/html", tc.path, ct)
		}
		body := rec.Body.String()
		if !strings.Contains(body, tc.want) {
			t.Fatalf("GET %s body does not look like the embedded template", tc.path)
		}
		if strings.Contains(body, "STALE-DISK-TEMPLATE") {
			t.Fatalf("GET %s served a stale template from the data directory", tc.path)
		}
	}
}

func TestLoginRejectsOversizedBody(t *testing.T) {
	app := newTestApp(t, Config{AuthUser: "admin", AuthPassword: "s3cret"})
	handler := app.Handler()
	form := url.Values{
		"username": {"admin"},
		"password": {"s3cret"},
		"pad":      {strings.Repeat("a", maxLoginBodyBytes)},
	}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("oversized login status = %d, want 303", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/login?error=1" {
		t.Fatalf("oversized login Location = %q, want /login?error=1", loc)
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == sessionCookieName && ck.Value != "" {
			t.Fatalf("oversized login must not create a session cookie")
		}
	}
}

func TestLoginDelayHonorsRequestContext(t *testing.T) {
	app := newTestApp(t, Config{AuthUser: "admin", AuthPassword: "s3cret"})
	handler := app.Handler()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=admin&password=wrong"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	start := time.Now()
	handler.ServeHTTP(rec, req)
	if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
		t.Fatalf("canceled login delay took %v, want immediate return", elapsed)
	}
}

func TestSessionCookieSecureFollowsConfig(t *testing.T) {
	login := func(t *testing.T, cfg Config) *http.Cookie {
		t.Helper()
		app := newTestApp(t, cfg)
		handler := app.Handler()
		form := url.Values{"username": {"admin"}, "password": {"pw"}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("POST /login status = %d, want 303", rec.Code)
		}
		for _, ck := range rec.Result().Cookies() {
			if ck.Name == sessionCookieName {
				return ck
			}
		}
		t.Fatalf("login did not set %s cookie", sessionCookieName)
		return nil
	}

	if ck := login(t, Config{AuthUser: "admin", AuthPassword: "pw"}); ck.Secure {
		t.Fatal("cookie must not be Secure over plain HTTP without config")
	}
	if ck := login(t, Config{AuthUser: "admin", AuthPassword: "pw", CookieSecure: true}); !ck.Secure {
		t.Fatal("cookie must be Secure when CookieSecure is configured")
	}
}

func TestRefreshLivenessReusesFreshCredentials(t *testing.T) {
	app := newTestApp(t, Config{})
	ctx := context.Background()
	now := time.Now()
	creds := map[string]any{
		"openid":               "openid-debounce",
		"accesstoken":          "tok",
		"refreshtoken":         "rt",
		"expires_at":           now.Add(time.Hour).Unix(),
		"refresh_refreshed_at": now.Add(-10 * time.Second).Unix(),
	}
	acc, err := app.db.UpsertAccount(ctx, "openid-debounce", "buffer", nil, nil, nil, nil, creds, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	paceCalls := 0
	app.paceFn = func(context.Context, int64) error {
		paceCalls++
		return fmt.Errorf("%w: should not pace a debounced refresh", protocol.ErrPacingRefused)
	}
	if status := app.refreshLiveness(ctx, acc); status != "alive" {
		t.Fatalf("debounced refreshLiveness() = %q, want alive", status)
	}
	if paceCalls != 0 {
		t.Fatalf("debounced refresh touched pacing %d times, want 0", paceCalls)
	}

	// A stale RefreshedAt is not debounced: it proceeds to pacing (refused
	// locally here, so no network call is made).
	creds["refresh_refreshed_at"] = now.Add(-5 * time.Minute).Unix()
	acc, err = app.db.UpsertAccount(ctx, "openid-debounce", "buffer", nil, nil, nil, nil, creds, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() update error = %v", err)
	}
	if status := app.refreshLiveness(ctx, acc); status != "unknown" {
		t.Fatalf("non-debounced refreshLiveness() = %q, want unknown on pacing refusal", status)
	}
	if paceCalls != 1 {
		t.Fatalf("non-debounced refresh paced %d times, want 1", paceCalls)
	}
}

func TestRefreshLivenessLockWaitHonorsContext(t *testing.T) {
	app := newTestApp(t, Config{})
	ctx := context.Background()
	acc, err := app.db.UpsertAccount(ctx, "openid-lockctx", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	sem := app.refreshLockFor(acc.ID)
	sem <- struct{}{} // simulate another refresh holding the account lock
	defer func() { <-sem }()

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if status := app.refreshLiveness(canceled, acc); status != "unknown" {
		t.Fatalf("refreshLiveness() while lock held = %q, want unknown", status)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("refreshLiveness() waited %v for a held lock despite canceled ctx", elapsed)
	}
}

func TestRefreshAllSkipsExpiredUnlessForced(t *testing.T) {
	app := newTestApp(t, Config{})
	ctx := context.Background()
	now := time.Now()
	creds := map[string]any{
		"openid":               "openid-expired-batch",
		"accesstoken":          "tok",
		"refreshtoken":         "rt",
		"expires_at":           now.Add(time.Hour).Unix(),
		"refresh_refreshed_at": now.Add(-5 * time.Minute).Unix(),
	}
	acc, err := app.db.UpsertAccount(ctx, "openid-expired-batch", "buffer", nil, nil, nil, nil, creds, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	if err := app.db.SetAccountStatus(ctx, acc.ID, "expired"); err != nil {
		t.Fatalf("SetAccountStatus() error = %v", err)
	}
	paceCalls := 0
	app.paceFn = func(context.Context, int64) error {
		paceCalls++
		return fmt.Errorf("%w: refused in test", protocol.ErrPacingRefused)
	}
	post := func(body string) []map[string]any {
		req := httptest.NewRequest(http.MethodPost, "/accounts/refresh", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		app.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /accounts/refresh status = %d body=%s", rec.Code, rec.Body.String())
		}
		var env struct {
			Data []map[string]any `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode refresh response: %v", err)
		}
		return env.Data
	}

	out := post("")
	if len(out) != 1 || out[0]["status"] != "expired" {
		t.Fatalf("batch refresh skipped/returned = %#v, want status expired", out)
	}
	if paceCalls != 0 {
		t.Fatalf("default batch refresh touched expired account upstream (pace calls = %d)", paceCalls)
	}

	out = post(`{"force":true}`)
	if len(out) != 1 || out[0]["status"] != "unknown" {
		t.Fatalf("forced batch refresh = %#v, want upstream attempt status unknown", out)
	}
	if paceCalls != 1 {
		t.Fatalf("forced batch refresh pace calls = %d, want 1", paceCalls)
	}
}

func TestResyncAllReturnsPartialResults(t *testing.T) {
	app := newTestApp(t, Config{})
	ctx := context.Background()
	first, err := app.db.UpsertAccount(ctx, "openid-r1", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	second, err := app.db.UpsertAccount(ctx, "openid-r2", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	app.resyncFn = func(ctx context.Context, acc *store.WechatAccount) (*store.WechatAccount, error) {
		if acc.ID == second.ID {
			return nil, errors.New("simulated resync failure")
		}
		return acc, nil
	}
	req := httptest.NewRequest(http.MethodPost, "/accounts/resync", nil)
	rec := httptest.NewRecorder()
	app.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /accounts/resync status = %d body=%s", rec.Code, rec.Body.String())
	}
	var env struct {
		Data struct {
			Updated []store.AccountPublic `json:"updated"`
			Errors  []resyncFailure       `json:"errors"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode resync response: %v", err)
	}
	if len(env.Data.Updated) != 1 || env.Data.Updated[0].ID != first.ID {
		t.Fatalf("updated = %#v, want only account %d", env.Data.Updated, first.ID)
	}
	if len(env.Data.Errors) != 1 || env.Data.Errors[0].ID != second.ID || env.Data.Errors[0].Error == "" {
		t.Fatalf("errors = %#v, want failure for account %d", env.Data.Errors, second.ID)
	}
}

func TestWriteWXAppErrorMapping(t *testing.T) {
	app := newTestApp(t, Config{})
	ctx := context.Background()
	acc, err := app.db.UpsertAccount(ctx, "openid-map", "buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("UpsertAccount() error = %v", err)
	}
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantRetry  string
	}{
		{"expired", accountExpiredError{openid: "x"}, http.StatusConflict, ""},
		{"circuit", fmt.Errorf("%w: cooling", protocol.ErrCircuitOpen), http.StatusTooManyRequests, "900"},
		{"pacing", &protocol.PacingRefusedError{AccountID: acc.ID, RetryAfter: 21 * time.Second}, http.StatusTooManyRequests, "21"},
		{"budget", fmt.Errorf("%w: budget", protocol.ErrLoginBudgetExhausted), http.StatusTooManyRequests, "600"},
		{"canceled", fmt.Errorf("wrapped: %w", context.Canceled), 499, ""},
		{"deadline", fmt.Errorf("wrapped: %w", context.DeadlineExceeded), http.StatusGatewayTimeout, ""},
		{"other", errors.New("upstream broke"), http.StatusBadGateway, ""},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		app.writeWXAppError(rec, acc, "wxapp", tc.err)
		if rec.Code != tc.wantStatus {
			t.Fatalf("%s: status = %d, want %d", tc.name, rec.Code, tc.wantStatus)
		}
		if got := rec.Header().Get("Retry-After"); got != tc.wantRetry {
			t.Fatalf("%s: Retry-After = %q, want %q", tc.name, got, tc.wantRetry)
		}
		var env struct {
			Code int    `json:"code"`
			Msg  string `json:"msg"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("%s: decode error envelope: %v", tc.name, err)
		}
		if env.Code != tc.wantStatus || env.Msg == "" {
			t.Fatalf("%s: envelope = %#v", tc.name, env)
		}
	}

	// Exhausted login budget reports the real remaining window, not a constant.
	for i := 0; i < protocol.DefaultLoginBudget; i++ {
		app.pool.AllowLogin(acc.ID)
	}
	rec := httptest.NewRecorder()
	app.writeWXAppError(rec, acc, "wxapp", fmt.Errorf("%w: budget", protocol.ErrLoginBudgetExhausted))
	secs, convErr := strconv.Atoi(rec.Header().Get("Retry-After"))
	if convErr != nil || secs < 590 || secs > 600 {
		t.Fatalf("exhausted budget Retry-After = %q, want remaining window near 600s", rec.Header().Get("Retry-After"))
	}
}

func TestCheckedCodeResultRejectsEmptyCode(t *testing.T) {
	if res, err := checkedCodeResult(map[string]any{"code": ""}, 7, "wxapp"); err == nil || res != nil {
		t.Fatalf("empty code = (%v, %v), want error", res, err)
	}
	if res, err := checkedCodeResult(map[string]any{}, 7, "wxapp"); err == nil || res != nil {
		t.Fatalf("missing code = (%v, %v), want error", res, err)
	}
	ok, err := checkedCodeResult(map[string]any{"code": "abc"}, 7, "wxapp")
	if err != nil || ok["code"] != "abc" {
		t.Fatalf("non-empty code = (%v, %v), want success", ok, err)
	}
}
