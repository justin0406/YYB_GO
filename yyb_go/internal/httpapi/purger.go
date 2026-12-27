package httpapi

import (
	"context"
	"log"
	"time"
)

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
