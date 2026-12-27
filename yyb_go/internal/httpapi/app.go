package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	httpSwagger "github.com/swaggo/http-swagger/v2"

	"yyb_go/internal/protocol"
	"yyb_go/internal/qr"
	"yyb_go/internal/store"
	embedded "yyb_go/resource"
)

type Config struct {
	ResourceRoot   string
	DBFilename     string
	TCPProxy       string
	AuthUser       string
	AuthPassword   string
	SessionTTL     time.Duration
	RequestTimeout time.Duration
	AvatarTimeout  time.Duration
	QRSessionTTL   time.Duration
	// KeepaliveInterval controls how often credentials are checked for
	// renewal; KeepaliveAhead how long before expiry a renewal happens.
	// Zero values fall back to the defaults in keepalive.go.
	KeepaliveInterval time.Duration
	KeepaliveAhead    time.Duration
	// NotifyChannel (serverchan / pushplus / wecom) with NotifyToken pushes
	// one message per authorization when an account needs a re-scan. Empty
	// channel disables notifications.
	NotifyChannel string
	NotifyToken   string
	NotifyTopic   string
	// CookieSecure marks the session cookie Secure. Direct HTTPS is detected
	// automatically; set this when serving behind an HTTPS reverse proxy.
	CookieSecure bool
}

type App struct {
	cfg       Config
	resources resources
	db        *store.DB
	pool      *protocol.Pool
	qr        *qr.Client
	appIDs    *appIDPolicy
	notify    *notifier
	// loginLimiter protects POST /login: per-IP token bucket plus a global
	// concurrency cap (see login_limiter.go).
	loginLimiter *loginLimiter

	mu         sync.Mutex
	qrSessions map[string]*qr.Session

	// sessions holds browser login sessions: cookie value → expiry.
	sessMu   sync.Mutex
	sessions map[string]time.Time

	// refreshLocks serializes credential refreshes per account; kaRetry
	// holds keepalive retry deadlines after non-verdict failures.
	refreshMu    sync.Mutex
	refreshLocks map[int64]chan struct{}
	kaMu         sync.Mutex
	kaRetry      map[int64]time.Time

	stopPurge chan struct{}
	purgeDone chan struct{}

	// ctx is cancelled by Close so background work (initial purge, keepalive,
	// in-flight credential refreshes) stops promptly instead of holding Close.
	ctx    context.Context
	cancel context.CancelFunc
	// paceFn overrides Pool.Pace in tests; nil uses the real pacing gate.
	paceFn func(context.Context, int64) error
	// resyncFn overrides resyncProfile in tests; nil uses the real lookup.
	resyncFn func(context.Context, *store.WechatAccount) (*store.WechatAccount, error)
}

const (
	sessionCookieName = "yyb_session"
	sessionLifetime   = 7 * 24 * time.Hour
	// JSON body 上限：现有接口只传 ref/id 级别的小对象，1MB 远超正常用量；
	// 恶意/超大 body 在解码前就被拒，不会把内存吃满。
	maxJSONBodyBytes = 1 << 20
	// 批量刷新/重同步的整体预算：账号很多时串行扫描可达分钟级；超时后剩余
	// 账号快速失败并返回部分结果，响应始终能在 WriteTimeout 内完成。
	bulkRefreshBudget = 90 * time.Second
)

// protectedPrefixes lists the path prefixes that require authentication when
// a login password is configured. Health checks, docs and the HTML shell
// stay open.
var protectedPrefixes = []string{"/qr", "/accounts", "/wxapp"}

var swaggerDocsHandler = httpSwagger.Handler(
	httpSwagger.URL("/openapi.json"),
	httpSwagger.DocExpansion("list"),
	httpSwagger.DeepLinking(true),
	httpSwagger.DefaultModelsExpandDepth(httpSwagger.ShowModel),
)

func NewApp(cfg Config) (*App, error) {
	if cfg.ResourceRoot == "" {
		cfg.ResourceRoot = filepath.Join(".", "resource")
	}
	if cfg.DBFilename == "" {
		cfg.DBFilename = DefaultDBFilename
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = 8 * time.Second
	}
	if cfg.AvatarTimeout == 0 {
		cfg.AvatarTimeout = 10 * time.Second
	}
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 30 * time.Minute
	}
	if cfg.QRSessionTTL == 0 {
		cfg.QRSessionTTL = 5 * time.Minute
	}
	if cfg.KeepaliveInterval == 0 {
		cfg.KeepaliveInterval = defaultKeepaliveInterval
	}
	if cfg.KeepaliveAhead == 0 {
		cfg.KeepaliveAhead = defaultKeepaliveAhead
	}
	res, err := ensureResources(cfg.ResourceRoot)
	if err != nil {
		return nil, err
	}
	dbPath, err := prepareDBPath(res.DB, cfg.DBFilename)
	if err != nil {
		return nil, err
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	poolCfg := protocol.DefaultConfig()
	poolCfg.SessionTTL = cfg.SessionTTL
	poolCfg.ShortlinkTimeout = cfg.RequestTimeout
	poolCfg.TCPProxy = cfg.TCPProxy
	pool := protocol.NewPool(poolCfg, db)
	bgCtx, bgCancel := context.WithCancel(context.Background())
	app := &App{
		cfg:          cfg,
		resources:    res,
		db:           db,
		pool:         pool,
		qr:           qr.NewClient(cfg.RequestTimeout),
		appIDs:       newAppIDPolicy(),
		notify:       newNotifier(cfg.NotifyChannel, cfg.NotifyToken, cfg.NotifyTopic),
		loginLimiter: newLoginLimiter(),
		qrSessions:   map[string]*qr.Session{},
		sessions:     map[string]time.Time{},
		refreshLocks: map[int64]chan struct{}{},
		kaRetry:      map[int64]time.Time{},
		stopPurge:    make(chan struct{}),
		purgeDone:    make(chan struct{}),
		ctx:          bgCtx,
		cancel:       bgCancel,
	}
	app.notify.ctx = bgCtx
	app.startPurger()
	return app, nil
}

// Context returns the app-lifetime context, cancelled by Close. It is used as
// the HTTP server base context so in-flight requests are cancelled on shutdown.
func (a *App) Context() context.Context { return a.ctx }

func (a *App) Close() error {
	a.cancel()
	select {
	case <-a.stopPurge:
	default:
		close(a.stopPurge)
	}
	<-a.purgeDone
	a.notify.shutdown()
	if a.db != nil {
		return a.db.Close()
	}
	return nil
}

// startBackground runs the two background loops — hourly housekeeping
// (expired session rows, stale QR sessions) and the keepalive credential
// renewal — until Close.
func (a *App) startPurger() {
	purgeOnce := func() {
		ctx, cancel := context.WithTimeout(a.ctx, 30*time.Second)
		defer cancel()
		if n, err := a.db.PurgeExpiredSessions(ctx); err != nil {
			log.Printf("purge expired sessions: %v", err)
		} else if n > 0 {
			log.Printf("purged %d expired session(s)", n)
		}
		a.pruneQR()
		if a.notify != nil {
			a.notify.pruneSent(sessionLifetime)
		}
	}
	keepaliveOnce := func() {
		ctx, cancel := context.WithTimeout(a.ctx, 10*time.Minute)
		defer cancel()
		a.keepaliveTick(ctx)
	}
	go func() {
		defer close(a.purgeDone)
		// The first round runs in the background as well: NewApp must return
		// before any keepalive network call so the listener starts immediately.
		purgeOnce()
		keepaliveOnce()
		purge := time.NewTicker(time.Hour)
		keepalive := time.NewTicker(a.cfg.KeepaliveInterval)
		defer purge.Stop()
		defer keepalive.Stop()
		for {
			select {
			case <-a.stopPurge:
				return
			case <-purge.C:
				purgeOnce()
			case <-keepalive.C:
				keepaliveOnce()
			}
		}
	}()
}

// logRefPattern matches the ?ref=<openid> query used by /accounts endpoints.
var logRefPattern = regexp.MustCompile(`([?&]ref=)[^&]*`)

func redactRefQuery(path string) string {
	return logRefPattern.ReplaceAllString(path, "${1}***")
}

// redactingLogFormatter mirrors gin's default log format but masks the ref
// query value: the access log must not record account identifiers (openid).
func redactingLogFormatter(params gin.LogFormatterParams) string {
	return fmt.Sprintf("%s %3d %s| %13v | %15s |%s %-7s %s %s\n%s",
		params.StatusCodeColor(), params.StatusCode, params.ResetColor(),
		params.Latency, params.ClientIP, params.MethodColor(), params.Method,
		params.ResetColor(), redactRefQuery(params.Path), params.ErrorMessage)
}

func (a *App) Handler() http.Handler {
	if os.Getenv(gin.EnvGinMode) == "" {
		gin.SetMode(gin.ReleaseMode)
	}

	router := gin.New()
	router.Use(gin.LoggerWithConfig(gin.LoggerConfig{Formatter: redactingLogFormatter}), gin.Recovery())
	if a.cfg.AuthPassword != "" {
		router.Use(a.requireAuth())
	}

	router.Any("/", gin.WrapF(a.handleIndex))
	router.Any("/scan", gin.WrapF(a.handleScan))
	router.Any("/login", gin.WrapF(a.handleLogin))
	router.Any("/logout", gin.WrapF(a.handleLogout))
	router.Any("/docs", func(c *gin.Context) {
		c.Redirect(http.StatusMovedPermanently, "/docs/index.html")
	})
	router.Any("/docs/*path", gin.WrapF(a.handleDocs))
	router.Any("/openapi.json", gin.WrapF(a.handleOpenAPI))
	router.Any("/health", func(c *gin.Context) {
		writeJSON(c.Writer, http.StatusOK, gin.H{"ok": true})
	})
	router.Any("/qr", gin.WrapF(a.handleQRRoot))
	router.Any("/qr/*path", gin.WrapF(a.handleQR))
	router.Any("/accounts", gin.WrapF(a.handleAccountsRoot))
	router.Any("/accounts/avatar", gin.WrapF(a.handleAccountAvatar))
	router.Any("/accounts/refresh", gin.WrapF(a.handleAccountRefresh))
	router.Any("/accounts/resync", gin.WrapF(a.handleAccountResync))
	router.Any("/wxapp/getCode", gin.WrapF(a.handleGetCode))
	router.Any("/wxapp/getPhoneNumber", gin.WrapF(a.handleGetPhoneNumber))
	router.Any("/wxapp/operateWxData", gin.WrapF(a.handleOperateWXData))
	router.NoRoute(func(c *gin.Context) {
		writeError(c.Writer, http.StatusNotFound, "not found")
	})

	return router
}

// requireAuth enforces login on protected prefixes when a password is
// configured. Browsers get redirected to /login; API clients get a 401
// JSON envelope and may authenticate with Authorization: Bearer <password>.
func (a *App) requireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if a.requestAuthorized(c.Request) {
			c.Next()
			return
		}
		if wantsHTMLLogin(c.Request) {
			next := c.Request.URL.Path
			if next == "" {
				next = "/"
			}
			http.Redirect(c.Writer, c.Request, "/login?next="+url.QueryEscape(next), http.StatusFound)
			c.Abort()
			return
		}
		c.AbortWithStatusJSON(http.StatusUnauthorized, apiEnvelope{
			Code: http.StatusUnauthorized,
			Msg:  "unauthorized: login at /login or use Authorization: Bearer <password>",
		})
	}
}

// wantsHTMLLogin reports whether the request looks like a browser page
// navigation, in which case an unauthenticated hit should be redirected to
// the login page instead of answered with a JSON 401.
func wantsHTMLLogin(r *http.Request) bool {
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		return true
	}
	return r.Header.Get("Sec-Fetch-Mode") == "navigate" || r.Header.Get("Sec-Fetch-Dest") == "document"
}

func (a *App) requestAuthorized(r *http.Request) bool {
	if !authRequiredPath(r.URL.Path) {
		return true
	}
	if a.validSession(r) {
		return true
	}
	return a.bearerAuthorized(r)
}

func (a *App) bearerAuthorized(r *http.Request) bool {
	candidate := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		candidate = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	} else if h := r.Header.Get("X-YYB-Token"); h != "" {
		candidate = strings.TrimSpace(h)
	}
	if candidate == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(a.cfg.AuthPassword)) == 1
}

func authRequiredPath(path string) bool {
	for _, p := range protectedPrefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// --- login sessions ---

func (a *App) createSession() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	a.sessMu.Lock()
	a.pruneSessionsLocked()
	a.sessions[token] = time.Now().Add(sessionLifetime)
	a.sessMu.Unlock()
	return token, nil
}

func (a *App) validSession(r *http.Request) bool {
	ck, err := r.Cookie(sessionCookieName)
	if err != nil || ck.Value == "" {
		return false
	}
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	exp, ok := a.sessions[ck.Value]
	if !ok || !exp.After(time.Now()) {
		delete(a.sessions, ck.Value)
		return false
	}
	return true
}

func (a *App) dropSession(r *http.Request) {
	if ck, err := r.Cookie(sessionCookieName); err == nil {
		a.sessMu.Lock()
		delete(a.sessions, ck.Value)
		a.sessMu.Unlock()
	}
}

func (a *App) pruneSessionsLocked() {
	now := time.Now()
	for token, exp := range a.sessions {
		if !exp.After(now) {
			delete(a.sessions, token)
		}
	}
}

// --- login / logout handlers ---

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		serveTemplate(w, "login.html")
	case http.MethodPost:
		a.doLogin(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// maxLoginBodyBytes bounds the login form body: the form only carries
// username, password and next.
const maxLoginBodyBytes = 4 << 10

func (a *App) doLogin(w http.ResponseWriter, r *http.Request) {
	// /login is reachable without authentication: bound concurrent attempts
	// and each client IP's attempt rate before doing any parsing or crypto.
	if !a.loginLimiter.tryAcquireSlot() {
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, "too many concurrent login attempts; retry shortly")
		return
	}
	defer a.loginLimiter.releaseSlot()
	if ok, wait := a.loginLimiter.allow(clientIP(r)); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests, "too many login attempts; retry later")
		return
	}
	// Cap the body before ParseForm so an oversized urlencoded/multipart
	// request cannot buffer megabytes of memory per unauthenticated connection.
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/login?error=1", http.StatusSeeOther)
		return
	}
	user := strings.TrimSpace(r.PostFormValue("username"))
	pass := r.PostFormValue("password")
	next := sanitizeNext(r.PostFormValue("next"))

	wantUser := a.cfg.AuthUser
	if wantUser == "" {
		wantUser = "admin"
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(wantUser)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(a.cfg.AuthPassword)) == 1
	if !userOK || !passOK {
		// Slow down brute force a little; the delay is constant per attempt
		// and is abandoned as soon as the client disconnects.
		timer := time.NewTimer(300 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
		target := "/login?error=1"
		if next != "/" {
			target += "&next=" + url.QueryEscape(next)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	token, err := a.createSession()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "create session: "+err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(sessionLifetime.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		// 直接 HTTPS 自动启用；反向代理场景由 CookieSecure 配置显式开启
		Secure: a.cfg.CookieSecure || r.TLS != nil,
	})
	target := next
	if target == "" {
		target = "/"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	a.dropSession(r)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   a.cfg.CookieSecure || r.TLS != nil,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// sanitizeNext only allows same-site redirect targets: an absolute path that
// is not scheme-relative ("//host") and not a backslash trick.
func sanitizeNext(next string) string {
	next = strings.TrimSpace(next)
	if next == "" {
		return "/"
	}
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
		return "/"
	}
	return next
}

func (a *App) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	serveTemplate(w, "index.html")
}

func (a *App) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	serveTemplate(w, "scan.html")
}

func (a *App) handleDocs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if r.URL.Path == "/docs/" {
		http.Redirect(w, r, "/docs/index.html", http.StatusMovedPermanently)
		return
	}
	swaggerDocsHandler.ServeHTTP(w, r)
}

func (a *App) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeRawJSON(w, http.StatusOK, openAPISpec)
}

func (a *App) handleQRRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/qr" {
		writeError(w, http.StatusNotFound, "qr session not found")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	a.pruneQR()
	ctx, cancel := context.WithTimeout(r.Context(), a.cfg.RequestTimeout+35*time.Second)
	defer cancel()
	img, err := a.qr.GetQRCodeImage(ctx)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if err := a.storeQRImage(img.Session, img.ImageBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "write qr image: "+err.Error())
		return
	}
	out := map[string]any{
		"session_id": img.Session.ID,
		"status":     img.Session.Status,
		"image_url":  "/qr/" + img.Session.ID + "/image",
	}
	if r.URL.Query().Get("as_base64") == "true" {
		out["image_base64"] = qr.DataURIJPEG(img.ImageBytes)
	} else {
		out["image_base64"] = nil
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) handleQR(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/qr/"), "/")
	if len(parts) != 2 {
		writeError(w, http.StatusNotFound, "qr session not found")
		return
	}
	sessionID, action := parts[0], parts[1]
	switch action {
	case "image":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		path := a.resources.qrPath(sessionID)
		if _, err := os.Stat(path); err != nil {
			writeError(w, http.StatusNotFound, "qr session not found")
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		http.ServeFile(w, r, path)
	case "poll":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		sess := a.getQRSession(sessionID)
		if sess == nil {
			writeError(w, http.StatusNotFound, "qr session not found")
			return
		}
		result, err := a.qr.PollQRCode(r.Context(), sess)
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		if terminalQR(result.Status) {
			a.dropQRSession(sessionID)
		}
		writeJSON(w, http.StatusOK, result)
	case "confirm":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		sess := a.getQRSession(sessionID)
		if sess == nil {
			writeError(w, http.StatusNotFound, "qr session not found")
			return
		}
		result, err := a.qr.GetLoginBuffer(r.Context(), sess)
		if err != nil {
			writeError(w, http.StatusConflict, "buffer not ready: "+err.Error())
			return
		}
		var userInfo map[string]any
		if ui, err := a.qr.LoginBuffers().FetchUserInfo(r.Context(), result.Credentials); err == nil {
			userInfo = ui
		}
		acc, err := a.storeFromScan(r.Context(), result.LoginBuffer, result.Credentials, userInfo)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		a.dropQRSession(sessionID)
		writeJSON(w, http.StatusOK, acc.Public())
	default:
		writeError(w, http.StatusNotFound, "qr session not found")
	}
}

func (a *App) handleAccountsRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/accounts" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		accounts, err := a.db.ListAccounts(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		out := make([]store.AccountPublic, 0, len(accounts))
		for _, acc := range accounts {
			out = append(out, acc.Public())
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodDelete:
		acc, ok := a.resolveAccountFromQuery(w, r)
		if !ok {
			return
		}
		if err := a.db.DeleteAccount(r.Context(), acc.ID); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		// Sessions cascade with the row; drop the in-memory breaker state too.
		a.pool.CircuitForget(acc.ID)
		writeJSON(w, http.StatusOK, map[string]any{"deleted": acc.ID, "openid": acc.OpenID})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *App) handleAccountAvatar(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/accounts/avatar" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	acc, ok := a.resolveAccountFromQuery(w, r)
	if !ok {
		return
	}
	a.serveAvatar(w, r, acc)
}

func (a *App) handleAccountRefresh(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/accounts/refresh" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body accountRefIn
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if body.Ref == "" {
		a.refreshAll(w, r, body.Force)
		return
	}
	acc, ok := a.resolveAccountRef(w, r, body.Ref)
	if !ok {
		return
	}
	status := a.refreshLiveness(r.Context(), acc)
	writeJSON(w, http.StatusOK, refreshOut(acc, status))
}

func (a *App) handleAccountResync(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/accounts/resync" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body accountRefIn
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if body.Ref == "" {
		a.resyncAll(w, r)
		return
	}
	acc, ok := a.resolveAccountRef(w, r, body.Ref)
	if !ok {
		return
	}
	updated, err := a.resyncProfile(r.Context(), acc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated.Public())
}

func (a *App) handleGetCode(w http.ResponseWriter, r *http.Request) {
	if !acceptWXAppRoute(w, r, "/wxapp/getCode") {
		return
	}
	a.callWXApp(w, r, false, a.invokeGetCode)
}

func (a *App) handleGetPhoneNumber(w http.ResponseWriter, r *http.Request) {
	if !acceptWXAppRoute(w, r, "/wxapp/getPhoneNumber") {
		return
	}
	a.callWXApp(w, r, false, a.invokeGetPhoneNumber)
}

func (a *App) handleOperateWXData(w http.ResponseWriter, r *http.Request) {
	if !acceptWXAppRoute(w, r, "/wxapp/operateWxData") {
		return
	}
	a.callWXApp(w, r, true, a.invokeOperateWXData)
}

func acceptWXAppRoute(w http.ResponseWriter, r *http.Request, path string) bool {
	if r.URL.Path != path {
		writeError(w, http.StatusNotFound, "not found")
		return false
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	return true
}

type accountRefIn struct {
	Ref string `json:"ref"`
	// Force makes a batch refresh also retry accounts already marked expired.
	Force bool `json:"force,omitempty"`
}

type wxappRequest struct {
	Ref     string         `json:"ref"`
	AppID   string         `json:"app_id"`
	Payload map[string]any `json:"payload"`
}

type wxappCall func(ctx context.Context, acc *store.WechatAccount, appID string, payload map[string]any) (map[string]any, error)

func (a *App) callWXApp(w http.ResponseWriter, r *http.Request, requirePayload bool, call wxappCall) {
	var body wxappRequest
	if err := decodeOptionalJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if body.Ref == "" {
		writeError(w, http.StatusBadRequest, "ref is required")
		return
	}
	if body.AppID == "" {
		writeError(w, http.StatusBadRequest, "app_id is required")
		return
	}
	if requirePayload && body.Payload == nil {
		writeError(w, http.StatusBadRequest, "payload is required")
		return
	}
	if reason := a.appIDs.check(body.AppID); reason != "" {
		writeError(w, http.StatusForbidden, "app_id 被拒绝："+reason)
		return
	}
	acc, ok := a.resolveAccountRef(w, r, body.Ref)
	if !ok {
		return
	}
	result, err := a.invokeWXApp(r.Context(), acc, body.AppID, body.Payload, call)
	if err != nil {
		a.writeWXAppError(w, acc, body.AppID, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"openid": acc.OpenID, "result": result})
}

// writeWXAppError maps wxapp failures to HTTP status codes:
//   - expired account                          → 409 (re-scan required)
//   - circuit open / pacing refused / budget   → 429 + accurate Retry-After
//   - caller cancelled / deadline exceeded     → 499 / 504
//   - everything else (upstream, protocol...)  → 502
func (a *App) writeWXAppError(w http.ResponseWriter, acc *store.WechatAccount, appID string, err error) {
	var expired accountExpiredError
	switch {
	case errors.As(err, &expired):
		writeError(w, http.StatusConflict, "account login_buffer expired (refresh failed); re-scan required")
	case errors.Is(err, protocol.ErrCircuitOpen):
		// Local refusal: upstream kept refusing this combination, so the
		// request never left the service. Retry-After is the actual remaining
		// cooldown (longer of the account and target layers).
		var accountID int64
		if acc != nil {
			accountID = acc.ID
		}
		setRetryAfter(w, a.pool.CircuitRetryAfter(accountID, appID), 900)
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, protocol.ErrPacingRefused):
		var paceErr *protocol.PacingRefusedError
		if errors.As(err, &paceErr) {
			setRetryAfter(w, paceErr.RetryAfter, int(protocol.DefaultPaceMaxWait.Seconds()))
		} else {
			setRetryAfter(w, 0, int(protocol.DefaultPaceMaxWait.Seconds()))
		}
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, protocol.ErrLoginBudgetExhausted):
		var accountID int64
		if acc != nil {
			accountID = acc.ID
		}
		setRetryAfter(w, a.pool.LoginBudgetRetryAfter(accountID), int(protocol.DefaultLoginWindow.Seconds()))
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, context.Canceled):
		// Client went away (or server shutdown cancelled the request); 499 is
		// the conventional non-standard status for that.
		writeError(w, 499, "request canceled: "+err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "call timed out: "+err.Error())
	default:
		writeError(w, http.StatusBadGateway, "call failed: "+err.Error())
	}
}

// setRetryAfter writes Retry-After as whole seconds rounded up. A zero or
// negative duration falls back to fallback seconds.
func setRetryAfter(w http.ResponseWriter, d time.Duration, fallback int) {
	secs := fallback
	if d > 0 {
		secs = int(math.Ceil(d.Seconds()))
		if secs < 1 {
			secs = 1
		}
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
}

// decodeOptionalJSON reads an optional JSON body under a hard size cap so an
// oversized or hostile body is rejected during decode instead of buffered.
func decodeOptionalJSON(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, maxJSONBodyBytes)
	err := json.NewDecoder(r.Body).Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func (a *App) resolveAccountFromQuery(w http.ResponseWriter, r *http.Request) (*store.WechatAccount, bool) {
	ref := strings.TrimSpace(r.URL.Query().Get("ref"))
	if ref == "" {
		writeError(w, http.StatusBadRequest, "ref query param is required")
		return nil, false
	}
	return a.resolveAccountRef(w, r, ref)
}

func (a *App) resolveAccountRef(w http.ResponseWriter, r *http.Request, ref string) (*store.WechatAccount, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		writeError(w, http.StatusBadRequest, "ref is required")
		return nil, false
	}
	acc, err := a.db.ResolveAccount(r.Context(), ref)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "account not found: "+ref)
		} else {
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return nil, false
	}
	return acc, true
}

func (a *App) refreshAll(w http.ResponseWriter, r *http.Request, force bool) {
	// 批量接口受整体预算约束：账号多时串行扫描可能超过分钟级，超时后剩余
	// 账号快速失败并返回部分结果，而不是把响应挂到超过 WriteTimeout。
	ctx, cancel := context.WithTimeout(r.Context(), bulkRefreshBudget)
	defer cancel()
	accounts, err := a.db.ListAccounts(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(accounts))
	for _, acc := range accounts {
		// Same policy as keepalive: an account already judged expired waits for
		// a re-scan (or an explicit {"force":true} batch) instead of provoking
		// the upstream again. A single-account refresh with ref stays explicit.
		if !force && acc.Status != nil && *acc.Status == "expired" {
			out = append(out, refreshOut(acc, "expired"))
			continue
		}
		out = append(out, refreshOut(acc, a.refreshLiveness(ctx, acc)))
	}
	writeJSON(w, http.StatusOK, out)
}

type resyncFailure struct {
	ID     int64  `json:"id"`
	OpenID string `json:"openid,omitempty"`
	Error  string `json:"error"`
}

func (a *App) resyncAll(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), bulkRefreshBudget)
	defer cancel()
	accounts, err := a.db.ListAccounts(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	fn := a.resyncProfile
	if a.resyncFn != nil {
		fn = a.resyncFn
	}
	updated := make([]store.AccountPublic, 0, len(accounts))
	failed := make([]resyncFailure, 0)
	for _, acc := range accounts {
		fresh, err := fn(ctx, acc)
		if err != nil {
			// Collect per-account failures and keep going so one bad row does
			// not discard the results already produced for the other accounts.
			failed = append(failed, resyncFailure{ID: acc.ID, OpenID: acc.OpenID, Error: err.Error()})
			continue
		}
		updated = append(updated, fresh.Public())
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": updated, "errors": failed})
}

func (a *App) serveAvatar(w http.ResponseWriter, r *http.Request, acc *store.WechatAccount) {
	if acc.Avatar != nil && *acc.Avatar != "" {
		if _, err := os.Stat(*acc.Avatar); err == nil {
			w.Header().Set("Content-Type", "image/jpeg")
			http.ServeFile(w, r, *acc.Avatar)
			return
		}
		if strings.HasPrefix(*acc.Avatar, "http://") || strings.HasPrefix(*acc.Avatar, "https://") {
			http.Redirect(w, r, *acc.Avatar, http.StatusFound)
			return
		}
	}
	writeError(w, http.StatusNotFound, "no avatar")
}

func (a *App) storeFromScan(ctx context.Context, loginBuffer string, creds protocol.LoginBufferCredentials, userInfo map[string]any) (*store.WechatAccount, error) {
	openid := creds.OpenID
	nick := pickNickname(userInfo, creds.Nickname)
	avatar := a.resolveAvatar(ctx, openid, userInfo)
	status := "alive"
	return a.db.UpsertAccount(ctx, openid, loginBuffer, stringPtrMaybe(nick), stringPtrMaybe(nick), stringPtrMaybe(avatar), userInfo, creds.ToMap(), &status)
}

func (a *App) refreshLiveness(ctx context.Context, acc *store.WechatAccount) string {
	// Serialize per account and re-read first: a scheduled keepalive renewal
	// and an error-triggered refresh must not race on the same rotating
	// refresh token, and the caller's snapshot may already be stale. Waiting
	// for the lock honors ctx so a batch budget or shutdown is not overrun.
	lock := a.refreshLockFor(acc.ID)
	select {
	case lock <- struct{}{}:
		defer func() { <-lock }()
	case <-ctx.Done():
		log.Printf("refresh: account %d waiting for refresh lock: %v", acc.ID, ctx.Err())
		return "unknown"
	}
	if fresh, err := a.db.GetAccount(ctx, acc.ID); err == nil && fresh != nil {
		acc = fresh
	}
	if acc.Credentials == nil {
		_ = a.db.SetAccountStatus(ctx, acc.ID, "unknown")
		return "unknown"
	}
	creds := protocol.CredentialsFromMap(acc.Credentials)
	// Re-check freshness under the lock: another path may have just renewed
	// the credentials while we were waiting. Calling refresh again would burn
	// an OAuth call and, because the endpoint refuses renewals spaced too
	// closely, could be misread as a dead authorization.
	if refreshDebounced(creds, time.Now(), a.cfg.KeepaliveAhead, refreshDebounce) {
		return "alive"
	}
	// The refresh chain makes up to three upstream/OAuth calls; it must
	// respect the same per-account pace as normal wxapp traffic.
	if err := a.paceUpstream(ctx, acc.ID); err != nil {
		log.Printf("refresh: account %d pacing refused: %v", acc.ID, err)
		return "unknown"
	}
	result, err := a.qr.RefreshLoginBuffer(ctx, creds)
	if err != nil {
		log.Printf("refresh: account %d credential refresh failed (%T): %v", acc.ID, err, err)
		// Only a server-side rejection means the credentials are really dead;
		// transport failures leave the status unknown instead of expired.
		//
		// A "refresh too frequent" rejection is not distinguishable yet: the
		// upstream code for it has not been measured, so RefreshRejectedError
		// keeps classifying as ErrAuthRejected (except -109, which falls back
		// to check_login). The 60s debounce above prevents our own concurrent
		// paths from issuing the duplicate refresh that triggers it; revisit
		// the classification only after capturing the real code.
		status := "unknown"
		if errors.Is(err, protocol.ErrAuthRejected) {
			status = "expired"
			a.notify.notifyAccountExpired(acc, err.Error())
		}
		_ = a.db.SetAccountStatus(ctx, acc.ID, status)
		return status
	}
	_ = a.db.SetAccountCredential(ctx, acc.ID, result.LoginBuffer, result.Credentials.ToMap())
	_ = a.db.SetAccountStatus(ctx, acc.ID, "alive")
	if avatar := a.resolveAvatar(ctx, acc.OpenID, acc.UserInfo); avatar != "" {
		_ = a.db.SetAccountProfile(ctx, acc.ID, acc.Nickname, &avatar, acc.UserInfo)
	}
	return "alive"
}

func (a *App) resyncProfile(ctx context.Context, acc *store.WechatAccount) (*store.WechatAccount, error) {
	nick := pickNickname(acc.UserInfo, deref(acc.Nickname))
	avatar := a.resolveAvatar(ctx, acc.OpenID, acc.UserInfo)
	if avatar == "" {
		avatar = deref(acc.Avatar)
	}
	if err := a.db.SetAccountProfile(ctx, acc.ID, stringPtrMaybe(nick), stringPtrMaybe(avatar), acc.UserInfo); err != nil {
		return nil, err
	}
	return a.db.GetAccount(ctx, acc.ID)
}

type accountExpiredError struct{ openid string }

func (e accountExpiredError) Error() string { return "account expired: " + e.openid }

// invokeWXApp runs a wxapp call with single-retry healing. Errors are
// classified first: transport and other failures are returned untouched (no
// credential refresh, no status downgrade, no retry — the request may or may
// not have been processed, so blindly re-sending is unsafe). Only session-
// level failures trigger exactly one healing round:
//   - ErrStaleSession: cached session keys are unusable; drop the session and
//     retry (re-login with the current login_buffer).
//   - ErrAuthRejected: the server rejected the login_buffer; refresh the
//     token + login_buffer, then retry.
func (a *App) invokeWXApp(ctx context.Context, acc *store.WechatAccount, appID string, payload map[string]any, call wxappCall) (map[string]any, error) {
	// An account already judged expired is never touched upstream: every
	// login/refresh attempt against a revoked authorization just deepens the
	// risk-control shadow. Recovery paths are /accounts/refresh and re-scan.
	if acc.Status != nil && *acc.Status == "expired" {
		return nil, accountExpiredError{openid: acc.OpenID}
	}
	// Shape traffic per account before anything touches the upstream; a
	// refusal here is a local 429 and never changes account state.
	if err := a.paceUpstream(ctx, acc.ID); err != nil {
		return nil, err
	}
	result, err := call(ctx, acc, appID, payload)
	if err == nil {
		return result, nil
	}
	if !errors.Is(err, protocol.ErrStaleSession) && !errors.Is(err, protocol.ErrAuthRejected) {
		return nil, err
	}
	log.Printf("wxapp: %s failed for account %d (%v); invalidating session", appID, acc.ID, err)
	_ = a.db.InvalidateSession(ctx, acc.ID, a.cfg.TCPProxy)
	if errors.Is(err, protocol.ErrStaleSession) {
		// The retry is another upstream request: give it its own paced slot.
		if err := a.paceUpstream(ctx, acc.ID); err != nil {
			return nil, err
		}
		result, retryErr := call(ctx, acc, appID, payload)
		if retryErr == nil {
			log.Printf("wxapp: re-login retry for account %d recovered", acc.ID)
			return result, nil
		}
		if !errors.Is(retryErr, protocol.ErrAuthRejected) {
			return nil, retryErr
		}
		err = retryErr
	}
	// The forced credential refresh is an OAuth-layer call: once the account
	// has exhausted its login budget, fail with the original error instead of
	// provoking the upstream again. The window slides, a later call heals.
	if !a.pool.AllowLogin(acc.ID) {
		log.Printf("wxapp: login budget exhausted for account %d, failing with original error", acc.ID)
		return nil, err
	}
	log.Printf("wxapp: refreshing credentials for account %d", acc.ID)
	status := a.refreshLiveness(ctx, acc)
	log.Printf("wxapp: refresh for account %d -> %s", acc.ID, status)
	switch status {
	case "alive":
	case "expired":
		return nil, accountExpiredError{openid: acc.OpenID}
	default:
		return nil, err
	}
	fresh, ferr := a.db.GetAccount(ctx, acc.ID)
	if ferr == nil && fresh != nil {
		acc = fresh
	}
	// The post-refresh call is another upstream request; pace it as well.
	if err := a.paceUpstream(ctx, acc.ID); err != nil {
		return nil, err
	}
	return call(ctx, acc, appID, payload)
}

// paceUpstream shapes upstream traffic per account. Overridable in tests.
func (a *App) paceUpstream(ctx context.Context, accountID int64) error {
	if a.paceFn != nil {
		return a.paceFn(ctx, accountID)
	}
	return a.pool.Pace(ctx, accountID)
}

func (a *App) invokeGetCode(ctx context.Context, acc *store.WechatAccount, appID string, _ map[string]any) (map[string]any, error) {
	res, err := a.pool.GetCode(ctx, acc.LoginBuffer, appID, acc.ID, a.cfg.TCPProxy)
	if err != nil {
		return res, err
	}
	return checkedCodeResult(res, acc.ID, appID)
}

// checkedCodeResult rejects an empty wx.login code: the upstream call
// succeeded at the transport level but produced no usable code, and returning
// 200 with an empty code would bypass callers' retry logic. Pool.GetCode has
// already recorded the empty code against the circuit breaker.
func checkedCodeResult(res map[string]any, accountID int64, appID string) (map[string]any, error) {
	if code, _ := res["code"].(string); code == "" {
		log.Printf("getCode: empty code for account %d app %s", accountID, appID)
		return nil, fmt.Errorf("upstream returned empty code for account %d app %s", accountID, appID)
	}
	return res, nil
}

func (a *App) invokeGetPhoneNumber(ctx context.Context, acc *store.WechatAccount, appID string, _ map[string]any) (map[string]any, error) {
	return a.pool.GetPhoneNumber(ctx, acc.LoginBuffer, appID, acc.ID, a.cfg.TCPProxy)
}

func (a *App) invokeOperateWXData(ctx context.Context, acc *store.WechatAccount, appID string, payload map[string]any) (map[string]any, error) {
	return a.pool.OperateWXData(ctx, acc.LoginBuffer, appID, payload, acc.ID, a.cfg.TCPProxy)
}

func refreshOut(acc *store.WechatAccount, status string) map[string]any {
	return map[string]any{"id": acc.ID, "openid": acc.OpenID, "uin": acc.UIN, "nickname": acc.Nickname, "status": status}
}

func pickNickname(userInfo map[string]any, fallback string) string {
	if s := stringFromAny(userInfo["nick_name"]); s != "" {
		return s
	}
	return fallback
}

func pickAvatarURL(userInfo map[string]any) string {
	for _, k := range []string{"head_img_url", "head_url", "headimgurl", "avatar"} {
		if s := stringFromAny(userInfo[k]); s != "" {
			return s
		}
	}
	return ""
}

func (a *App) resolveAvatar(ctx context.Context, openid string, userInfo map[string]any) string {
	u := pickAvatarURL(userInfo)
	if u == "" {
		return ""
	}
	dest := a.resources.avatarPath(openid)
	if downloadAvatar(ctx, u, dest, a.cfg.AvatarTimeout) {
		return dest
	}
	return u
}

func downloadAvatar(ctx context.Context, url, dest string, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil || resp.StatusCode != 200 || !looksLikeImage(data) {
		return false
	}
	_ = os.MkdirAll(filepath.Dir(dest), 0o755)
	return os.WriteFile(dest, data, 0o644) == nil
}

func looksLikeImage(data []byte) bool {
	if len(data) < 64 {
		return false
	}
	magics := [][]byte{{0xff, 0xd8, 0xff}, {0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("GIF87a"), []byte("GIF89a")}
	for _, m := range magics {
		if strings.HasPrefix(string(data), string(m)) {
			return true
		}
	}
	return false
}

func (a *App) getQRSession(id string) *qr.Session {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.qrSessions[id]
}

func (a *App) dropQRSession(id string) {
	a.mu.Lock()
	delete(a.qrSessions, id)
	a.mu.Unlock()
	_ = os.Remove(a.resources.qrPath(id))
}

func (a *App) pruneQR() {
	a.mu.Lock()
	var drop []string
	for sid, sess := range a.qrSessions {
		if sess.Age() > a.cfg.QRSessionTTL {
			drop = append(drop, sid)
		}
	}
	for _, sid := range drop {
		delete(a.qrSessions, sid)
	}
	a.mu.Unlock()
	for _, sid := range drop {
		_ = os.Remove(a.resources.qrPath(sid))
	}
}

// storeQRImage registers a QR session and writes its image. A failed write
// rolls the registration back so the session is not advertised without an
// image; orphaned images are then aged out by cleanupQR.
func (a *App) storeQRImage(sess *qr.Session, data []byte) error {
	a.mu.Lock()
	a.qrSessions[sess.ID] = sess
	a.mu.Unlock()
	if err := os.WriteFile(a.resources.qrPath(sess.ID), data, 0o644); err != nil {
		a.mu.Lock()
		delete(a.qrSessions, sess.ID)
		a.mu.Unlock()
		return err
	}
	a.cleanupQR()
	return nil
}

// cleanupQR removes orphaned QR image files older than the QR session TTL.
// A file still referenced by qrSessions is never deleted (membership is
// re-checked under the lock), and fresh files are left alone so a concurrent
// POST /qr cannot lose its image to another request's cleanup.
func (a *App) cleanupQR() {
	files, _ := filepath.Glob(filepath.Join(a.resources.QR, "*.jpg"))
	now := time.Now()
	for _, f := range files {
		sid := strings.TrimSuffix(filepath.Base(f), ".jpg")
		a.mu.Lock()
		_, live := a.qrSessions[sid]
		a.mu.Unlock()
		if live {
			continue
		}
		info, err := os.Stat(f)
		if err != nil || now.Sub(info.ModTime()) < a.cfg.QRSessionTTL {
			continue
		}
		_ = os.Remove(f)
	}
}

func terminalQR(status string) bool {
	return status == "expired" || status == "cancelled" || status == "unknown"
}

type apiEnvelope struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data any    `json:"data"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	writeRawJSON(w, status, apiEnvelope{
		Code: 0,
		Msg:  "success",
		Data: v,
	})
}

func writeRawJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, detail string) {
	writeRawJSON(w, status, apiEnvelope{
		Code: status,
		Msg:  detail,
		Data: nil,
	})
}

// serveTemplate writes an HTML template embedded in the binary. Templates are
// never read from the runtime data directory: an upgraded image always serves
// the pages it was built with, regardless of what an old volume contains.
func serveTemplate(w http.ResponseWriter, name string) {
	data, err := embedded.Templates.ReadFile("templates/" + name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "embedded template missing: "+name)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func stringFromAny(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func stringPtrMaybe(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
