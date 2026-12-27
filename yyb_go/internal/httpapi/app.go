package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	httpSwagger "github.com/swaggo/http-swagger/v2"

	"yyb_go/internal/protocol"
	"yyb_go/internal/qr"
	"yyb_go/internal/store"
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
	// CodeAllowAppIDs / CodeDenyAppIDs configure the AppID policy: comma or
	// whitespace separated AppID lists (env: YYB_CODE_ALLOW_APPIDS /
	// YYB_CODE_DENY_APPIDS). Denied entries are refused before any upstream
	// call; allowed entries lift the built-in website-app denial.
	CodeAllowAppIDs string
	CodeDenyAppIDs  string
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
		appIDs:       newAppIDPolicy(cfg.CodeAllowAppIDs, cfg.CodeDenyAppIDs),
		notify:       newNotifier(cfg.NotifyChannel, cfg.NotifyToken),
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
