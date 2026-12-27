package httpapi

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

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
	a.setSessionCookie(w, r, token, int(sessionLifetime.Seconds()))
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
	a.setSessionCookie(w, r, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// setSessionCookie writes the browser session cookie with the shared
// attributes. A negative maxAge clears it. Secure follows direct HTTPS
// automatically; reverse-proxy deployments opt in via CookieSecure.
func (a *App) setSessionCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   a.cfg.CookieSecure || r.TLS != nil,
	})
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
