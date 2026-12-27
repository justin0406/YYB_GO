package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"yyb_go/internal/httpapi"
)

func main() {
	host := flag.String("host", "127.0.0.1", "listen host")
	port := flag.Int("port", 8000, "listen port")
	resourceRoot := flag.String("resource-root", filepath.Join(".", "resource"), "runtime resource directory")
	dbFilename := flag.String("db", httpapi.DefaultDBFilename, "SQLite database filename under resource/db")
	tcpProxy := flag.String("tcp-proxy", "", "optional TCP proxy: socks5://host:port or http-connect://host:port")
	authUser := flag.String("auth-user", "", "login username (env: YYB_AUTH_USER, default admin)")
	authPassword := flag.String("auth-password", "", "login password; when set, /qr /accounts /wxapp require login (env: YYB_AUTH_PASSWORD)")
	cookieSecure := flag.Bool("cookie-secure", false, "mark the session cookie Secure; set this behind an HTTPS reverse proxy (env: YYB_COOKIE_SECURE)")
	flag.Parse()

	user := firstNonEmpty(strings.TrimSpace(*authUser), strings.TrimSpace(os.Getenv("YYB_AUTH_USER")), "admin")
	password := firstNonEmpty(strings.TrimSpace(*authPassword), strings.TrimSpace(os.Getenv("YYB_AUTH_PASSWORD")))
	secureCookie := *cookieSecure || envIsTruthy(os.Getenv("YYB_COOKIE_SECURE"))
	if err := validateListenAuth(*host, password); err != nil {
		log.Fatal(err)
	}
	if password == "" {
		log.Printf("WARNING: no login password configured; /qr, /accounts and /wxapp are UNPROTECTED. Bound to loopback only; set -auth-password or YYB_AUTH_PASSWORD before exposing this service.")
	}

	notifyChannel := strings.TrimSpace(os.Getenv("YYB_NOTIFY_CHANNEL"))
	notifyToken := strings.TrimSpace(os.Getenv("YYB_NOTIFY_TOKEN"))
	if notifyChannel != "" && notifyToken == "" {
		log.Printf("WARNING: YYB_NOTIFY_CHANNEL is set but YYB_NOTIFY_TOKEN is empty; notifications disabled.")
		notifyChannel = ""
	}
	if notifyChannel != "" {
		log.Printf("offline notifications enabled via %s", notifyChannel)
	}

	cfg := httpapi.Config{
		ResourceRoot:    *resourceRoot,
		DBFilename:      *dbFilename,
		TCPProxy:        *tcpProxy,
		AuthUser:        user,
		AuthPassword:    password,
		CookieSecure:    secureCookie,
		SessionTTL:      30 * time.Minute,
		RequestTimeout:  8 * time.Second,
		AvatarTimeout:   10 * time.Second,
		QRSessionTTL:    5 * time.Minute,
		NotifyChannel:   notifyChannel,
		NotifyToken:     notifyToken,
		CodeAllowAppIDs: strings.TrimSpace(os.Getenv("YYB_CODE_ALLOW_APPIDS")),
		CodeDenyAppIDs:  strings.TrimSpace(os.Getenv("YYB_CODE_DENY_APPIDS")),
	}

	app, err := httpapi.NewApp(cfg)
	if err != nil {
		log.Fatalf("init app: %v", err)
	}
	defer app.Close()

	addr := fmt.Sprintf("%s:%d", *host, *port)
	srv := &http.Server{
		Addr:    addr,
		Handler: app.Handler(),
		// Incoming request contexts derive from the app lifetime context, so
		// when Shutdown times out and Close cancels it, lingering handlers
		// (refreshes, pacing waits) are cancelled before the DB is closed.
		BaseContext:       func(net.Listener) context.Context { return app.Context() },
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// 批量刷新/重同步接口受 app 层 90s 请求预算约束（超时返回部分结果），
		// 写超时留出余量；更长的正常路径不会被这里硬切。
		WriteTimeout:   120 * time.Second,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	go func() {
		log.Printf("YYB Go service listening on http://%s", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

// validateListenAuth refuses to expose the unauthenticated API on a
// non-loopback interface: without a password, anyone reaching the listener
// could drive the bound WeChat accounts.
func validateListenAuth(host, password string) error {
	if password != "" || isLoopbackHost(host) {
		return nil
	}
	return fmt.Errorf("refusing to listen on non-loopback host %q without a login password; set -auth-password or YYB_AUTH_PASSWORD", host)
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func envIsTruthy(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
