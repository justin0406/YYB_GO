package httpapi

import (
	"context"
	"log"
	"time"

	"yyb_go/internal/protocol"
)

// keepalive renews credentials ahead of expiry on a schedule instead of only
// when a request fails: scheduled, small renewals are the pattern that has
// been observed to keep authorizations alive, while error-triggered forced
// refreshes are the pattern that kills them.
//
// Failure handling is deliberately conservative: only a typed credential
// rejection (surfaced as status "expired") clears protocol state — transport
// failures just schedule a retry and leave the account untouched.

const (
	defaultKeepaliveInterval = 2 * time.Minute
	defaultKeepaliveAhead    = 4 * time.Minute
	keepaliveRetryBackoff    = 5 * time.Minute
	keepaliveMinTimeout      = 30 * time.Second
	// refreshDebounce is how long a successful credential renewal shields the
	// account from another upstream refresh. The refresh endpoint rejects
	// renewals spaced under ~10-13 minutes apart, so concurrent recovery paths
	// (keepalive, /accounts/refresh, error-triggered healing) must reuse the
	// fresh credentials instead of calling refresh again right away.
	refreshDebounce = 60 * time.Second
)

// credentialsDue reports whether the account's credentials should be renewed
// now: the token pair is close to expiry.
//
// Renewal is driven by the token pair alone. The login_buffer ticket dies far
// sooner (~10-12 min), but that is handled at login time by minting a fresh
// ticket from the current access token (Pool.freshLoginBuffer) — a read-only
// call. Refreshing credentials on a buffer schedule instead would rotate the
// OAuth pair many times a day for no benefit, and the refresh endpoint
// rejects renewals spaced under ~10-13 minutes apart anyway.
func credentialsDue(creds protocol.LoginBufferCredentials, now time.Time, ahead time.Duration) bool {
	if creds.AccessToken == "" || creds.ExpiresAt == 0 {
		return false
	}
	return now.Add(ahead).Unix() >= creds.ExpiresAt
}

// refreshDebounced reports whether the credentials were renewed recently
// enough that another upstream refresh would be redundant. It only applies
// when the token is not actually due (near expiry): a token that is due is
// always renewed regardless of how recently RefreshedAt was recorded.
func refreshDebounced(creds protocol.LoginBufferCredentials, now time.Time, ahead, debounce time.Duration) bool {
	if creds.AccessToken == "" || creds.ExpiresAt == 0 || creds.RefreshedAt <= 0 {
		return false
	}
	if credentialsDue(creds, now, ahead) {
		return false
	}
	return now.Sub(time.Unix(creds.RefreshedAt, 0)) < debounce
}

func (a *App) keepaliveTick(ctx context.Context) {
	accounts, err := a.db.ListAccounts(ctx)
	if err != nil {
		log.Printf("keepalive: list accounts: %v", err)
		return
	}
	now := time.Now()
	for _, acc := range accounts {
		if ctx.Err() != nil {
			return
		}
		if !credentialsDue(protocol.CredentialsFromMap(acc.Credentials), now, a.cfg.KeepaliveAhead) {
			continue
		}
		a.keepaliveAccount(ctx, acc.ID)
	}
}

func (a *App) keepaliveAccount(ctx context.Context, id int64) {
	a.kaMu.Lock()
	if until, ok := a.kaRetry[id]; ok && until.After(time.Now()) {
		a.kaMu.Unlock()
		return
	}
	a.kaMu.Unlock()

	// Re-read: the account may have been re-scanned or deleted since listing.
	fresh, err := a.db.GetAccount(ctx, id)
	if err != nil {
		a.kaMu.Lock()
		a.kaRetry[id] = time.Now().Add(keepaliveRetryBackoff)
		a.kaMu.Unlock()
		return
	}
	if fresh.Status != nil && *fresh.Status == "expired" {
		// Wait for a re-scan; refreshing now would only provoke the upstream.
		a.kaMu.Lock()
		delete(a.kaRetry, id)
		a.kaMu.Unlock()
		return
	}
	if !credentialsDue(protocol.CredentialsFromMap(fresh.Credentials), time.Now(), a.cfg.KeepaliveAhead) {
		return
	}

	timeout := 4 * a.cfg.RequestTimeout
	if timeout < keepaliveMinTimeout {
		timeout = keepaliveMinTimeout
	}
	refreshCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	log.Printf("keepalive: renewing account %d (token expires %s, buffer refreshed %s)",
		id, time.Unix(protocol.CredentialsFromMap(fresh.Credentials).ExpiresAt, 0).Format("15:04:05"),
		time.Unix(protocol.CredentialsFromMap(fresh.Credentials).RefreshedAt, 0).Format("15:04:05"))
	status := a.refreshLiveness(refreshCtx, fresh)
	log.Printf("keepalive: account %d renewal -> %s", id, status)

	a.kaMu.Lock()
	defer a.kaMu.Unlock()
	switch status {
	case "alive":
		delete(a.kaRetry, id)
	case "expired":
		// A definitive rejection: drop the protocol session and breaker state
		// so nothing keeps using the dead authorization.
		_ = a.db.InvalidateSession(ctx, id, a.cfg.TCPProxy)
		a.pool.CircuitForget(id)
		delete(a.kaRetry, id)
	default:
		// Transport or other non-verdict failure: retry after a backoff and
		// leave the account status alone.
		a.kaRetry[id] = time.Now().Add(keepaliveRetryBackoff)
	}
}

// refreshLockFor returns the per-account refresh semaphore (a 1-buffered
// channel so waiting can honor ctx). It serializes credential refreshes per
// account, so a scheduled keepalive renewal and an error-triggered refresh
// cannot race on the same rotating refresh token.
func (a *App) refreshLockFor(id int64) chan struct{} {
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()
	if l := a.refreshLocks[id]; l != nil {
		return l
	}
	l := make(chan struct{}, 1)
	a.refreshLocks[id] = l
	return l
}
