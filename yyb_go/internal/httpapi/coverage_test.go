package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"yyb_go/internal/protocol"
	"yyb_go/internal/qr"
	"yyb_go/internal/store"
)

func doRequest(app *App, method, path, body string) *httptest.ResponseRecorder {
	var rdr *strings.Reader
	if body == "" {
		rdr = strings.NewReader("")
	} else {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	app.Handler().ServeHTTP(rec, req)
	return rec
}

func TestPageAndDocsRoutes(t *testing.T) {
	app := newTestApp(t, Config{})
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/", 200},
		{http.MethodGet, "/?x=1", 200},
		{http.MethodPost, "/", 405},
		{http.MethodGet, "/scan", 200},
		{http.MethodPost, "/scan", 405},
		{http.MethodGet, "/login", 200},
		{http.MethodPut, "/login", 405},
		{http.MethodGet, "/logout", 405},
		{http.MethodPost, "/logout", 303},
		{http.MethodGet, "/docs", 301},
		{http.MethodGet, "/docs/", 301},
		{http.MethodPost, "/docs/index.html", 405},
		{http.MethodGet, "/openapi.json", 200},
		{http.MethodPost, "/openapi.json", 405},
		{http.MethodGet, "/nope", 404},
	} {
		rec := doRequest(app, tc.method, tc.path, "")
		if rec.Code != tc.want {
			t.Fatalf("%s %s status = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}
	// Index route rejects non-root path when invoked directly.
	rec := httptest.NewRecorder()
	app.handleIndex(rec, httptest.NewRequest(http.MethodGet, "/other", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("handleIndex(/other) = %d, want 404", rec.Code)
	}
	// Missing template returns 500 JSON envelope.
	rec = httptest.NewRecorder()
	serveTemplate(rec, "missing.html")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("serveTemplate(missing) = %d, want 500", rec.Code)
	}
}

func TestQRHandlerBranches(t *testing.T) {
	app := newTestApp(t, Config{QRSessionTTL: time.Minute})
	handler := app.Handler()

	// POST /qr with an already-cancelled context fails before any network call.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/qr", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("POST /qr(canceled) status = %d, want 502", rec.Code)
	}

	// handleQRRoot validations.
	rec = httptest.NewRecorder()
	app.handleQRRoot(rec, httptest.NewRequest(http.MethodPost, "/qr/extra", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("handleQRRoot(/qr/extra) = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	app.handleQRRoot(rec, httptest.NewRequest(http.MethodGet, "/qr", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("handleQRRoot(GET) = %d, want 405", rec.Code)
	}

	// handleQR dispatch.
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/qr/onlyone", 404},
		{http.MethodGet, "/qr/sid/unknown", 404},
		{http.MethodPost, "/qr/sid/image", 405},
		{http.MethodGet, "/qr/sid/image", 404},
		{http.MethodPost, "/qr/sid/poll", 405},
		{http.MethodGet, "/qr/sid/poll", 404},
		{http.MethodGet, "/qr/sid/confirm", 405},
		{http.MethodPost, "/qr/sid/confirm", 404},
	} {
		rec := doRequest(app, tc.method, tc.path, "")
		if rec.Code != tc.want {
			t.Fatalf("%s %s status = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}

	// Existing image file is served.
	if err := os.WriteFile(app.resources.qrPath("img1"), []byte("jpegdata"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec = doRequest(app, http.MethodGet, "/qr/img1/image", "")
	if rec.Code != http.StatusOK || rec.Body.String() != "jpegdata" || rec.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("GET /qr/img1/image = %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"))
	}

	// Poll with a confirmed cached session returns JSON without touching upstream.
	app.mu.Lock()
	app.qrSessions["s1"] = &qr.Session{
		ID: "s1", Status: "confirmed", LoginBuffer: "lb",
		Credentials: &protocol.LoginBufferCredentials{OpenID: "oid"},
	}
	app.mu.Unlock()
	rec = doRequest(app, http.MethodGet, "/qr/s1/poll", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"confirmed"`) {
		t.Fatalf("GET /qr/s1/poll = %d %s", rec.Code, rec.Body.String())
	}

	// Confirm on a session not yet authorized yields 409.
	app.mu.Lock()
	app.qrSessions["s2"] = &qr.Session{ID: "s2"}
	app.mu.Unlock()
	rec = doRequest(app, http.MethodPost, "/qr/s2/confirm", "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST /qr/s2/confirm = %d, want 409", rec.Code)
	}

	// Direct session helpers: prune/qr cleanup/drop/terminal.
	old := &qr.Session{ID: "old1", CreatedAt: time.Now().Add(-2 * time.Minute)}
	app.mu.Lock()
	app.qrSessions["old1"] = old
	app.mu.Unlock()
	_ = os.WriteFile(app.resources.qrPath("old1"), []byte("x"), 0o644)
	app.pruneQR()
	if app.getQRSession("old1") != nil {
		t.Fatal("pruneQR kept expired session")
	}
	if _, err := os.Stat(app.resources.qrPath("old1")); !os.IsNotExist(err) {
		t.Fatal("pruneQR kept expired image file")
	}
	if err := app.storeQRImage(&qr.Session{ID: "new1"}, []byte("img")); err != nil {
		t.Fatalf("storeQRImage: %v", err)
	}
	if app.getQRSession("new1") == nil {
		t.Fatal("storeQRImage did not register session")
	}
	app.dropQRSession("new1")
	if app.getQRSession("new1") != nil {
		t.Fatal("dropQRSession did not remove session")
	}
	if _, err := os.Stat(app.resources.qrPath("new1")); !os.IsNotExist(err) {
		t.Fatal("dropQRSession did not remove image file")
	}
	for _, status := range []string{"expired", "cancelled", "unknown"} {
		if !terminalQR(status) {
			t.Fatalf("terminalQR(%q) = false", status)
		}
	}
	for _, status := range []string{"pending", "scanned", "authorized", "confirmed"} {
		if terminalQR(status) {
			t.Fatalf("terminalQR(%q) = true", status)
		}
	}
}

func TestAccountsHandlersAndCleanup(t *testing.T) {
	app := newTestApp(t, Config{})
	ctx := context.Background()
	acc, err := app.db.UpsertAccount(ctx, "oid-1", "lb", nil, stringPtrMaybe("Nick"), nil, nil, nil, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	acc2, err := app.db.UpsertAccount(ctx, "oid-2", "lb", nil, nil, stringPtrMaybe("https://example.invalid/avatar.jpg"), nil, nil, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	acc3, err := app.db.UpsertAccount(ctx, "oid-3", "lb", nil, nil, nil, nil, nil, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	localAvatar := filepath.Join(t.TempDir(), "a.jpg")
	if err := os.WriteFile(localAvatar, []byte("avatar-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	acc4, err := app.db.UpsertAccount(ctx, "oid-4", "lb", nil, nil, stringPtrMaybe(localAvatar), nil, nil, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}

	// List accounts.
	rec := doRequest(app, http.MethodGet, "/accounts", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "oid-1") {
		t.Fatalf("GET /accounts = %d %s", rec.Code, rec.Body.String())
	}
	// Method not allowed.
	if rec := doRequest(app, http.MethodPut, "/accounts", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /accounts = %d, want 405", rec.Code)
	}
	// Delete validations.
	if rec := doRequest(app, http.MethodDelete, "/accounts", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("DELETE /accounts(no ref) = %d, want 400", rec.Code)
	}
	if rec := doRequest(app, http.MethodDelete, "/accounts?ref=missing", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE /accounts(missing) = %d, want 404", rec.Code)
	}
	// Delete cleans per-account maps.
	app.refreshMu.Lock()
	app.refreshLocks[acc.ID] = make(chan struct{}, 1)
	app.refreshMu.Unlock()
	app.kaMu.Lock()
	app.kaRetry[acc.ID] = time.Now().Add(time.Minute)
	app.kaMu.Unlock()
	rec = doRequest(app, http.MethodDelete, "/accounts?ref="+strconv.FormatInt(acc.ID, 10), "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "oid-1") {
		t.Fatalf("DELETE /accounts = %d %s", rec.Code, rec.Body.String())
	}
	app.refreshMu.Lock()
	_, hasRefresh := app.refreshLocks[acc.ID]
	app.refreshMu.Unlock()
	app.kaMu.Lock()
	_, hasRetry := app.kaRetry[acc.ID]
	app.kaMu.Unlock()
	if hasRefresh || hasRetry {
		t.Fatalf("delete did not clean account state: refresh=%v retry=%v", hasRefresh, hasRetry)
	}

	// Avatar handlers.
	if rec := doRequest(app, http.MethodPost, "/accounts/avatar", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /accounts/avatar = %d, want 405", rec.Code)
	}
	if rec := doRequest(app, http.MethodGet, "/accounts/avatar", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("GET /accounts/avatar(no ref) = %d, want 400", rec.Code)
	}
	if rec := doRequest(app, http.MethodGet, "/accounts/avatar?ref=missing", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /accounts/avatar(missing) = %d, want 404", rec.Code)
	}
	if rec := doRequest(app, http.MethodGet, "/accounts/avatar?ref="+strconv.FormatInt(acc2.ID, 10), ""); rec.Code != http.StatusFound {
		t.Fatalf("GET /accounts/avatar(remote) = %d, want 302", rec.Code)
	}
	if rec := doRequest(app, http.MethodGet, "/accounts/avatar?ref="+strconv.FormatInt(acc4.ID, 10), ""); rec.Code != http.StatusOK || rec.Body.String() != "avatar-bytes" {
		t.Fatalf("GET /accounts/avatar(local) = %d %q", rec.Code, rec.Body.String())
	}
	if rec := doRequest(app, http.MethodGet, "/accounts/avatar?ref="+strconv.FormatInt(acc3.ID, 10), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /accounts/avatar(none) = %d, want 404", rec.Code)
	}
	// Account with a missing local path falls through to 404.
	acc5, err := app.db.UpsertAccount(ctx, "oid-5", "lb", nil, nil, stringPtrMaybe("/no/such/file.jpg"), nil, nil, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	if rec := doRequest(app, http.MethodGet, "/accounts/avatar?ref="+strconv.FormatInt(acc5.ID, 10), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /accounts/avatar(missing local) = %d, want 404", rec.Code)
	}

	// Refresh single account: nil credentials → unknown.
	accNil, err := app.db.UpsertAccount(ctx, "oid-nil", "lb", nil, nil, nil, nil, nil, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	rec = doRequest(app, http.MethodPost, "/accounts/refresh", `{"ref":"`+strconv.FormatInt(accNil.ID, 10)+`"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"unknown"`) {
		t.Fatalf("POST /accounts/refresh(nil creds) = %d %s", rec.Code, rec.Body.String())
	}
	// Refresh single account: no refresh token → auth rejected → expired.
	accNoRT, err := app.db.UpsertAccount(ctx, "oid-nort", "lb", nil, nil, nil, nil,
		map[string]any{"accesstoken": "at", "expires_at": time.Now().Add(time.Hour).Unix()}, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	rec = doRequest(app, http.MethodPost, "/accounts/refresh", `{"ref":"`+strconv.FormatInt(accNoRT.ID, 10)+`"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"expired"`) {
		t.Fatalf("POST /accounts/refresh(no refresh token) = %d %s", rec.Code, rec.Body.String())
	}
	// Refresh single account: pacing refused locally → unknown.
	accPace, err := app.db.UpsertAccount(ctx, "oid-pace", "lb", nil, nil, nil, nil,
		map[string]any{"accesstoken": "at", "expires_at": time.Now().Add(time.Hour).Unix()}, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	app.paceFn = func(context.Context, int64) error { return errors.New("pace denied") }
	rec = doRequest(app, http.MethodPost, "/accounts/refresh", `{"ref":"`+strconv.FormatInt(accPace.ID, 10)+`"}`)
	app.paceFn = nil
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"unknown"`) {
		t.Fatalf("POST /accounts/refresh(pacing refused) = %d %s", rec.Code, rec.Body.String())
	}

	// Resync single account updates profile without network (no avatar URL).
	accResync, err := app.db.UpsertAccount(ctx, "oid-resync", "lb", nil, stringPtrMaybe("old"), nil,
		map[string]any{"nick_name": "NewNick", "avatar": ""}, nil, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	rec = doRequest(app, http.MethodPost, "/accounts/resync", `{"ref":"`+strconv.FormatInt(accResync.ID, 10)+`"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "NewNick") {
		t.Fatalf("POST /accounts/resync(ref) = %d %s", rec.Code, rec.Body.String())
	}
}

func TestKeepaliveBranches(t *testing.T) {
	app := newTestApp(t, Config{RequestTimeout: 100 * time.Millisecond})
	ctx := context.Background()
	app.paceFn = func(context.Context, int64) error { return nil }

	// Retry backoff suppresses work.
	app.kaMu.Lock()
	app.kaRetry[555] = time.Now().Add(time.Minute)
	app.kaMu.Unlock()
	app.keepaliveAccount(ctx, 555)
	app.kaMu.Lock()
	until := app.kaRetry[555]
	app.kaMu.Unlock()
	if until.Before(time.Now()) {
		t.Fatal("keepaliveAccount ignored active retry backoff")
	}

	// Missing account records a retry backoff.
	app.keepaliveAccount(ctx, 987654)
	app.kaMu.Lock()
	_, hasBackoff := app.kaRetry[987654]
	app.kaMu.Unlock()
	if !hasBackoff {
		t.Fatal("keepaliveAccount(missing) did not set retry backoff")
	}

	// Expired account is skipped and its retry entry cleared.
	expired, err := app.db.UpsertAccount(ctx, "oid-expired", "lb", nil, nil, nil, nil,
		map[string]any{"accesstoken": "at", "expires_at": time.Now().Add(time.Hour).Unix()}, stringPtrMaybe("expired"))
	if err != nil {
		t.Fatal(err)
	}
	app.kaMu.Lock()
	app.kaRetry[expired.ID] = time.Now().Add(-time.Minute) // past backoff: proceed to expired check
	app.kaMu.Unlock()
	app.keepaliveAccount(ctx, expired.ID)
	app.kaMu.Lock()
	_, stillRetry := app.kaRetry[expired.ID]
	app.kaMu.Unlock()
	if stillRetry {
		t.Fatal("keepaliveAccount(expired) did not clear retry entry")
	}

	// Credentials not due are skipped.
	notDue, err := app.db.UpsertAccount(ctx, "oid-notdue", "lb", nil, nil, nil, nil,
		map[string]any{"accesstoken": "at", "expires_at": time.Now().Add(2 * time.Hour).Unix()}, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	app.keepaliveAccount(ctx, notDue.ID)
	app.kaMu.Lock()
	_, hasBackoff = app.kaRetry[notDue.ID]
	app.kaMu.Unlock()
	if hasBackoff {
		t.Fatal("keepaliveAccount(not due) set retry backoff")
	}

	// Due credentials, pacing refused: status unknown and retry scheduled.
	paceBlocked, err := app.db.UpsertAccount(ctx, "oid-pace-block", "lb", nil, nil, nil, nil,
		map[string]any{"accesstoken": "at", "expires_at": time.Now().Add(time.Minute).Unix()}, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	app.paceFn = func(context.Context, int64) error { return errors.New("pace denied") }
	app.keepaliveAccount(ctx, paceBlocked.ID)
	app.kaMu.Lock()
	_, hasBackoff = app.kaRetry[paceBlocked.ID]
	app.kaMu.Unlock()
	if !hasBackoff {
		t.Fatal("keepaliveAccount(unknown) did not schedule retry")
	}
	got, _ := app.db.GetAccount(ctx, paceBlocked.ID)
	if got.Status == nil || *got.Status != "alive" {
		t.Fatalf("keepalive unknown changed status to %v", got.Status)
	}

	// Due credentials, auth rejection: status expired and protocol state cleared.
	app.paceFn = func(context.Context, int64) error { return nil }
	dead, err := app.db.UpsertAccount(ctx, "oid-dead", "lb", nil, nil, nil, nil,
		map[string]any{"accesstoken": "at", "expires_at": time.Now().Add(time.Minute).Unix()}, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	app.keepaliveAccount(ctx, dead.ID)
	got, _ = app.db.GetAccount(ctx, dead.ID)
	if got.Status == nil || *got.Status != "expired" {
		t.Fatalf("keepalive(auth rejected) status = %v, want expired", got.Status)
	}
	app.kaMu.Lock()
	_, hasBackoff = app.kaRetry[dead.ID]
	app.kaMu.Unlock()
	if hasBackoff {
		t.Fatal("keepalive(expired) left retry entry")
	}

	// Tick paths: normal tick skips not-due accounts; cancelled ctx returns early.
	app.keepaliveTick(ctx)
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	app.keepaliveTick(cctx)
}

func TestWXAppHandlerBranches(t *testing.T) {
	app := newTestApp(t, Config{})
	ctx := context.Background()

	// Route validation / body errors.
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/wxapp/getCode", `{`, 400},
		{"/wxapp/getCode", `{"ref":"1"}`, 400},
		{"/wxapp/getCode", `{"app_id":"wxapp"}`, 400},
		{"/wxapp/operateWxData", `{"ref":"1","app_id":"wxapp"}`, 400},
		{"/wxapp/getPhoneNumber", `{"ref":"missing","app_id":"wxapp"}`, 404},
		{"/wxapp/operateWxData", `{"ref":"missing","app_id":"wxapp","payload":{"a":1}}`, 404},
	} {
		rec := doRequest(app, http.MethodPost, tc.path, tc.body)
		if rec.Code != tc.want {
			t.Fatalf("POST %s %s = %d, want %d", tc.path, tc.body, rec.Code, tc.want)
		}
	}
	rec := httptest.NewRecorder()
	if acceptWXAppRoute(rec, httptest.NewRequest(http.MethodPost, "/wrong", nil), "/wxapp/getCode") {
		t.Fatal("acceptWXAppRoute accepted wrong path")
	} else if rec.Code != http.StatusNotFound {
		t.Fatalf("acceptWXAppRoute(wrong path) status = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	if acceptWXAppRoute(rec, httptest.NewRequest(http.MethodGet, "/wxapp/getCode", nil), "/wxapp/getCode") {
		t.Fatal("acceptWXAppRoute accepted GET")
	} else if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("acceptWXAppRoute(GET) status = %d", rec.Code)
	}

	// Expired account → 409.
	expired, err := app.db.UpsertAccount(ctx, "oid-exp", "lb", nil, nil, nil, nil, nil, stringPtrMaybe("expired"))
	if err != nil {
		t.Fatal(err)
	}
	rec = doRequest(app, http.MethodPost, "/wxapp/getCode", `{"ref":"`+strconv.FormatInt(expired.ID, 10)+`","app_id":"wxapp"}`)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "re-scan") {
		t.Fatalf("getCode(expired) = %d %s", rec.Code, rec.Body.String())
	}

	// Alive account with empty login_buffer fails locally → 502.
	alive, err := app.db.UpsertAccount(ctx, "oid-alive", "", nil, nil, nil, nil, nil, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	rec = doRequest(app, http.MethodPost, "/wxapp/getCode", `{"ref":"`+strconv.FormatInt(alive.ID, 10)+`","app_id":"wxapp"}`)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "login_buffer is empty") {
		t.Fatalf("getCode(empty buffer) = %d %s", rec.Code, rec.Body.String())
	}

	// invokeWXApp: pace refusal stops before the callback.
	paceErr := errors.New("pace denied")
	app.paceFn = func(context.Context, int64) error { return paceErr }
	called := 0
	_, err = app.invokeWXApp(ctx, &store.WechatAccount{ID: 7001, OpenID: "x"}, "wxapp", nil,
		func(context.Context, *store.WechatAccount, string, map[string]any) (map[string]any, error) {
			called++
			return nil, nil
		})
	if !errors.Is(err, paceErr) || called != 0 {
		t.Fatalf("invokeWXApp(pace) = (%v, calls=%d)", err, called)
	}
	app.paceFn = func(context.Context, int64) error { return nil }

	// invokeWXApp: auth rejection with exhausted budget returns original error.
	budgetAcc := &store.WechatAccount{ID: 7002, OpenID: "x"}
	for i := 0; i < protocol.DefaultLoginBudget; i++ {
		app.pool.AllowLogin(budgetAcc.ID)
	}
	called = 0
	_, err = app.invokeWXApp(ctx, budgetAcc, "wxapp", nil,
		func(context.Context, *store.WechatAccount, string, map[string]any) (map[string]any, error) {
			called++
			return nil, protocol.ErrAuthRejected
		})
	if !errors.Is(err, protocol.ErrAuthRejected) || called != 1 {
		t.Fatalf("invokeWXApp(budget exhausted) = (%v, calls=%d)", err, called)
	}

	// invokeWXApp: auth rejection triggers refresh; missing refresh token marks
	// the account expired and returns accountExpiredError.
	deadRow, err := app.db.UpsertAccount(ctx, "oid-dead-invoke", "lb", nil, nil, nil, nil,
		map[string]any{"accesstoken": "at", "expires_at": time.Now().Add(time.Hour).Unix()}, stringPtrMaybe("alive"))
	if err != nil {
		t.Fatal(err)
	}
	var expiredErr accountExpiredError
	_, err = app.invokeWXApp(ctx, deadRow, "wxapp", nil,
		func(context.Context, *store.WechatAccount, string, map[string]any) (map[string]any, error) {
			return nil, protocol.ErrAuthRejected
		})
	if !errors.As(err, &expiredErr) {
		t.Fatalf("invokeWXApp(refresh expired) err = %v, want accountExpiredError", err)
	}
	if got, _ := app.db.GetAccount(ctx, deadRow.ID); got.Status == nil || *got.Status != "expired" {
		t.Fatalf("invokeWXApp refresh did not mark account expired: %v", got.Status)
	}
}

func TestAvatarAndScanHelpers(t *testing.T) {
	app := newTestApp(t, Config{AvatarTimeout: time.Second})
	ctx := context.Background()

	jpeg := append([]byte{0xff, 0xd8, 0xff}, bytes.Repeat([]byte{0x11}, 80)...)
	png := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, make([]byte, 80)...)
	gif87 := append([]byte("GIF87a"), make([]byte, 80)...)
	gif89 := append([]byte("GIF89a"), make([]byte, 80)...)
	for name, data := range map[string][]byte{"jpeg": jpeg, "png": png, "gif87": gif87, "gif89": gif89} {
		if !looksLikeImage(data) {
			t.Fatalf("looksLikeImage(%s) = false", name)
		}
	}
	if looksLikeImage(make([]byte, 10)) || looksLikeImage(append([]byte("text"), make([]byte, 80)...)) {
		t.Fatal("looksLikeImage accepted non-image data")
	}

	avatarServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write(jpeg)
		case "/notimage":
			_, _ = w.Write(make([]byte, 80))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer avatarServer.Close()

	dest := filepath.Join(t.TempDir(), "nested", "a.jpg")
	if !downloadAvatar(ctx, avatarServer.URL+"/ok", dest, time.Second) {
		t.Fatal("downloadAvatar(ok) = false")
	}
	if data, err := os.ReadFile(dest); err != nil || !bytes.Equal(data, jpeg) {
		t.Fatalf("downloadAvatar wrote (%d, %v)", len(data), err)
	}
	if downloadAvatar(ctx, avatarServer.URL+"/notimage", dest, time.Second) {
		t.Fatal("downloadAvatar(non-image) = true")
	}
	if downloadAvatar(ctx, avatarServer.URL+"/500", dest, time.Second) {
		t.Fatal("downloadAvatar(HTTP 500) = true")
	}
	if downloadAvatar(ctx, "://bad", dest, time.Second) {
		t.Fatal("downloadAvatar(bad url) = true")
	}
	if downloadAvatar(ctx, "http://127.0.0.1:1", dest, 100*time.Millisecond) {
		t.Fatal("downloadAvatar(unreachable) = true")
	}

	// resolveAvatar: no URL → empty; downloadable URL → local path; failed
	// download → original URL fallback.
	if got := app.resolveAvatar(ctx, "oid", nil); got != "" {
		t.Fatalf("resolveAvatar(nil) = %q", got)
	}
	if got := app.resolveAvatar(ctx, "oid-avatar", map[string]any{"head_img_url": avatarServer.URL + "/ok"}); got != app.resources.avatarPath("oid-avatar") {
		t.Fatalf("resolveAvatar(ok) = %q", got)
	}
	if got := app.resolveAvatar(ctx, "oid-avatar2", map[string]any{"avatar": avatarServer.URL + "/notimage"}); got != avatarServer.URL+"/notimage" {
		t.Fatalf("resolveAvatar(fallback) = %q", got)
	}

	// storeFromScan stores profile fields with nickname fallback.
	acc, err := app.storeFromScan(ctx, "lb-scan", protocol.LoginBufferCredentials{OpenID: "scan-oid", Nickname: "fallback-nick"}, map[string]any{"nick_name": "RealNick"})
	if err != nil || acc.Nickname == nil || *acc.Nickname != "RealNick" || acc.Status == nil || *acc.Status != "alive" || acc.LoginBuffer != "lb-scan" {
		t.Fatalf("storeFromScan = (%+v, %v)", acc, err)
	}
	acc, err = app.storeFromScan(ctx, "lb-scan2", protocol.LoginBufferCredentials{OpenID: "scan-oid2", Nickname: "fallback-nick"}, nil)
	if err != nil || acc.Nickname == nil || *acc.Nickname != "fallback-nick" {
		t.Fatalf("storeFromScan(fallback) = (%+v, %v)", acc, err)
	}

	// Small helpers.
	if pickNickname(map[string]any{"nick_name": "n"}, "fb") != "n" || pickNickname(nil, "fb") != "fb" {
		t.Fatal("pickNickname mismatch")
	}
	for _, key := range []string{"head_img_url", "head_url", "headimgurl", "avatar"} {
		if got := pickAvatarURL(map[string]any{key: "u"}); got != "u" {
			t.Fatalf("pickAvatarURL(%s) = %q", key, got)
		}
	}
	if pickAvatarURL(nil) != "" {
		t.Fatal("pickAvatarURL(nil) != empty")
	}
	if (accountExpiredError{openid: "oid"}).Error() != "account expired: oid" {
		t.Fatal("accountExpiredError.Error mismatch")
	}
}

func TestAuthAndJSONHelpers(t *testing.T) {
	app := newTestApp(t, Config{AuthUser: "admin", AuthPassword: "s3cret"})

	// sanitizeNext rejects scheme-relative and absolute targets.
	cases := map[string]string{
		"":              "/",
		"   ":           "/",
		"/ok?x=1":       "/ok?x=1",
		"//evil.com":    "/",
		"/\\evil.com":   "/",
		"https://evil/": "/",
		" /trimmed ":    "/trimmed",
	}
	for in, want := range cases {
		if got := sanitizeNext(in); got != want {
			t.Fatalf("sanitizeNext(%q) = %q, want %q", in, got, want)
		}
	}
	if got := redactRefQuery("/accounts?ref=secret&x=1"); got != "/accounts?ref=***&x=1" {
		t.Fatalf("redactRefQuery = %q", got)
	}
	if got := redactRefQuery("/health"); got != "/health" {
		t.Fatalf("redactRefQuery(no ref) = %q", got)
	}
	line := redactingLogFormatter(gin.LogFormatterParams{
		StatusCode: 200, Latency: time.Millisecond, ClientIP: "127.0.0.1",
		Method: "GET", Path: "/accounts?ref=secret-openid",
	})
	if strings.Contains(line, "secret-openid") || !strings.Contains(line, "ref=***") {
		t.Fatalf("redactingLogFormatter leaked ref: %q", line)
	}

	// wantsHTMLLogin / authRequiredPath.
	if wantsHTMLLogin(httptest.NewRequest(http.MethodGet, "/", nil)) {
		t.Fatal("wantsHTMLLogin(plain) = true")
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept", "text/html")
	if !wantsHTMLLogin(req) {
		t.Fatal("wantsHTMLLogin(Accept text/html) = false")
	}
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	if !wantsHTMLLogin(req) {
		t.Fatal("wantsHTMLLogin(Sec-Fetch-Mode) = false")
	}
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Sec-Fetch-Dest", "document")
	if !wantsHTMLLogin(req) {
		t.Fatal("wantsHTMLLogin(Sec-Fetch-Dest) = false")
	}
	for _, p := range []string{"/qr", "/qr/x", "/accounts", "/wxapp/getCode"} {
		if !authRequiredPath(p) {
			t.Fatalf("authRequiredPath(%q) = false", p)
		}
	}
	for _, p := range []string{"/", "/health", "/docs/index.html"} {
		if authRequiredPath(p) {
			t.Fatalf("authRequiredPath(%q) = true", p)
		}
	}

	// Bearer / X-YYB-Token parsing.
	mk := func(header, value string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/accounts", nil)
		if header != "" {
			r.Header.Set(header, value)
		}
		return r
	}
	if !app.bearerAuthorized(mk("Authorization", "Bearer s3cret")) {
		t.Fatal("bearerAuthorized(Bearer) = false")
	}
	if !app.bearerAuthorized(mk("X-YYB-Token", " s3cret ")) {
		t.Fatal("bearerAuthorized(X-YYB-Token) = false")
	}
	if app.bearerAuthorized(mk("Authorization", "Bearer wrong")) || app.bearerAuthorized(mk("", "")) {
		t.Fatal("bearerAuthorized accepted invalid token")
	}
	if app.requestAuthorized(mk("", "")) { // /accounts requires auth
		t.Fatal("requestAuthorized(/accounts without auth) = true")
	}
	if !app.requestAuthorized(httptest.NewRequest(http.MethodGet, "/health", nil)) {
		t.Fatal("requestAuthorized(/health) = false")
	}
	token, err := app.createSession()
	if err != nil || len(token) != 64 {
		t.Fatalf("createSession = (%q, %v)", token, err)
	}
	r := mk("", "")
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	if !app.validSession(r) {
		t.Fatal("validSession(created) = false")
	}
	app.dropSession(r)
	if app.validSession(r) {
		t.Fatal("validSession after drop = true")
	}
	// Expired session is pruned by validSession and pruneSessionsLocked.
	app.sessMu.Lock()
	app.sessions["expired-token"] = time.Now().Add(-time.Minute)
	app.sessMu.Unlock()
	r2 := mk("", "")
	r2.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "expired-token"})
	if app.validSession(r2) {
		t.Fatal("validSession(expired) = true")
	}
	app.sessMu.Lock()
	_, stillThere := app.sessions["expired-token"]
	app.sessMu.Unlock()
	if stillThere {
		t.Fatal("validSession did not delete expired session")
	}
	if app.Context() == nil {
		t.Fatal("Context() = nil")
	}

	// JSON helpers.
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusOK, map[string]any{"html": "<b>x</b>"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"code":0`) || !strings.Contains(rec.Body.String(), "<b>x</b>") {
		t.Fatalf("writeJSON = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	writeError(rec, http.StatusBadRequest, "bad")
	var env apiEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != 400 || env.Msg != "bad" || env.Data != nil {
		t.Fatalf("writeError envelope = %+v (%v)", env, err)
	}
	var dst struct{ A int }
	if err := decodeOptionalJSON(httptest.NewRequest(http.MethodPost, "/", strings.NewReader("")), &dst); err != nil {
		t.Fatalf("decodeOptionalJSON(empty) = %v", err)
	}
	if err := decodeOptionalJSON(httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{")), &dst); err == nil {
		t.Fatal("decodeOptionalJSON(invalid) = nil error")
	}
	if err := decodeOptionalJSON(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat(" ", maxJSONBodyBytes+10))), &dst); err == nil {
		t.Fatal("decodeOptionalJSON(oversized) = nil error")
	}

	// Misc string helpers.
	if deref(nil) != "" || deref(stringPtrMaybe("x")) != "x" || stringPtrMaybe("") != nil {
		t.Fatal("deref/stringPtrMaybe mismatch")
	}
	if stringFromAny("s") != "s" || stringFromAny(1) != "" {
		t.Fatal("stringFromAny mismatch")
	}
	if safeName("a-b_c/../d e") != "a-b_cde" {
		t.Fatalf("safeName = %q", safeName("a-b_c/../d e"))
	}

	// AppID list parsing and nil receiver.
	ids := splitAppIDList(" wxA, wxB;wxC\twxD\nwxE ")
	if len(ids) != 5 || ids[0] != "wxa" || ids[4] != "wxe" {
		t.Fatalf("splitAppIDList = %v", ids)
	}
	var nilPolicy *appIDPolicy
	if nilPolicy.check("x") != "" {
		t.Fatal("nil appIDPolicy.check != empty")
	}
	if got := refreshOut(&store.WechatAccount{ID: 3, OpenID: "o"}, "alive"); got["status"] != "alive" || got["openid"] != "o" {
		t.Fatalf("refreshOut = %v", got)
	}
}

func TestNewAppResourceErrorsAndDBPath(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewApp(Config{ResourceRoot: file}); err == nil {
		t.Fatal("NewApp(resource root is a file) = nil error")
	}
	if got, err := prepareDBPath("/db", ""); err != nil || got != filepath.Join("/db", DefaultDBFilename) {
		t.Fatalf("prepareDBPath = (%q, %v)", got, err)
	}
	if got, err := prepareDBPath("/db", "x.db"); err != nil || got != filepath.Join("/db", "x.db") {
		t.Fatalf("prepareDBPath(named) = (%q, %v)", got, err)
	}
}
