package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"yyb_go/internal/protocol"
	"yyb_go/internal/store"
)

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
		// Sessions cascade with the row; drop the in-memory protocol and
		// per-account bookkeeping state too.
		a.pool.Forget(acc.ID)
		a.forgetAccountState(acc.ID)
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

// forgetAccountState releases per-account refresh and retry bookkeeping once
// the account row is gone.
func (a *App) forgetAccountState(id int64) {
	a.refreshMu.Lock()
	delete(a.refreshLocks, id)
	a.refreshMu.Unlock()
	a.kaMu.Lock()
	delete(a.kaRetry, id)
	a.kaMu.Unlock()
}

type accountRefIn struct {
	Ref string `json:"ref"`
	// Force makes a batch refresh also retry accounts already marked expired.
	Force bool `json:"force,omitempty"`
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

func refreshOut(acc *store.WechatAccount, status string) map[string]any {
	return map[string]any{"id": acc.ID, "openid": acc.OpenID, "uin": acc.UIN, "nickname": acc.Nickname, "status": status}
}
