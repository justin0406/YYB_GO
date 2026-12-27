package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"strconv"
	"time"

	"yyb_go/internal/protocol"
	"yyb_go/internal/store"
)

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
