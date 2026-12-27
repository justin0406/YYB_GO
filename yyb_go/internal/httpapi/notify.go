package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"yyb_go/internal/protocol"
	"yyb_go/internal/store"
)

// Offline notification: when an account's authorization is definitively
// rejected (42007 and friends, i.e. the refresh chain says "re-scan"), push
// once per authorization instead of letting the operator discover it hours
// later. De-duplication keys on (account, authorization timestamp): a re-scan
// produces a new timestamp and may notify again.
//
// Delivery is asynchronous with its own timeout and never blocks or fails the
// caller; transient failures are retried a bounded number of times and the
// dedupe claim is released if every attempt fails, so the alert is not lost
// forever. Errors are only logged, with credential material redacted.

const (
	notifyChannelServerChan = "serverchan"
	notifyChannelPushPlus   = "pushplus"
	notifyChannelWeCom      = "wecom"
	notifyTimeout           = 20 * time.Second
	notifyMaxAttempts       = 3
	notifyRetryBackoff      = 500 * time.Millisecond
)

type notifier struct {
	channel string
	token   string
	// ctx is the base cancellation context for deliveries (app lifetime).
	// nil falls back to context.Background().
	ctx          context.Context
	maxAttempts  int
	retryBackoff time.Duration

	mu     sync.Mutex
	closed bool
	sent   map[string]time.Time // dedupe key → when it was claimed
	wg     sync.WaitGroup
}

func newNotifier(channel, token string) *notifier {
	channel = strings.ToLower(strings.TrimSpace(channel))
	if token == "" {
		channel = ""
	}
	return &notifier{
		channel:      channel,
		token:        token,
		sent:         map[string]time.Time{},
		maxAttempts:  notifyMaxAttempts,
		retryBackoff: notifyRetryBackoff,
	}
}

func notifyKey(accountID, authorizationAt int64) string {
	return fmt.Sprintf("%d:%d", accountID, authorizationAt)
}

func (n *notifier) enabled() bool { return n != nil && n.channel != "" }

// claim reports whether this (account, authorization) pair still needs a
// notification, recording it as claimed when so. A closed notifier never
// claims: shutdown is final.
func (n *notifier) claim(accountID int64, authorizationAt int64) bool {
	if !n.enabled() {
		return false
	}
	key := notifyKey(accountID, authorizationAt)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return false
	}
	if _, ok := n.sent[key]; ok {
		return false
	}
	n.sent[key] = time.Now()
	return true
}

// release drops a dedupe claim so a later attempt may notify again. Called
// when every delivery attempt failed.
func (n *notifier) release(key string) {
	n.mu.Lock()
	delete(n.sent, key)
	n.mu.Unlock()
}

// pruneSent drops dedupe keys older than maxAge. A re-scan produces a fresh
// (account, authorization) key, so aged entries are never consulted again;
// without pruning the map grows for as long as the process runs.
func (n *notifier) pruneSent(maxAge time.Duration) {
	if !n.enabled() {
		return
	}
	cutoff := time.Now().Add(-maxAge)
	n.mu.Lock()
	defer n.mu.Unlock()
	for key, at := range n.sent {
		if at.Before(cutoff) {
			delete(n.sent, key)
		}
	}
}

// notifyAccountExpired pushes one notification about a dead authorization.
func (n *notifier) notifyAccountExpired(acc *store.WechatAccount, detail string) {
	if !n.enabled() || acc == nil {
		return
	}
	authorizationAt := int64(0)
	if acc.Credentials != nil {
		authorizationAt = protocol.CredentialsFromMap(acc.Credentials).RefreshedAt
	}
	if !n.claim(acc.ID, authorizationAt) {
		return
	}
	key := notifyKey(acc.ID, authorizationAt)
	name := deref(acc.Nickname)
	if name == "" {
		name = acc.OpenID
	}
	title := "YYB 账号需要重新扫码"
	body := fmt.Sprintf("账号 %s（openid %s）的授权已被微信拒绝，需要重新扫码。\n%s",
		name, acc.OpenID, detail)
	if !n.send(key, title, body) {
		n.release(key)
	}
}

// send starts an asynchronous delivery with bounded retries. The closed check
// and wg.Add happen under the same mutex that shutdown takes before waiting,
// so Add can never race with Wait. It returns false when the notifier is closed.
func (n *notifier) send(key, title, body string) bool {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return false
	}
	n.wg.Add(1)
	n.mu.Unlock()
	go func() {
		defer n.wg.Done()
		base := n.ctx
		if base == nil {
			base = context.Background()
		}
		attempts := n.maxAttempts
		if attempts <= 0 {
			attempts = notifyMaxAttempts
		}
		backoff := n.retryBackoff
		if backoff <= 0 {
			backoff = notifyRetryBackoff
		}
		var lastErr error
		for attempt := 1; attempt <= attempts; attempt++ {
			ctx, cancel := context.WithTimeout(base, notifyTimeout)
			err := n.deliver(ctx, title, body)
			cancel()
			if err == nil {
				log.Printf("notify: %s delivered (attempt %d/%d)", n.channel, attempt, attempts)
				return
			}
			lastErr = err
			if attempt == attempts {
				break
			}
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-base.Done():
				timer.Stop()
				log.Printf("notify: %s delivery aborted on shutdown: %v", n.channel, lastErr)
				n.release(key)
				return
			}
			backoff *= 2
		}
		log.Printf("notify: %s delivery failed after %d attempts, releasing claim: %v", n.channel, attempts, lastErr)
		n.release(key)
	}()
	return true
}

// wait blocks until in-flight notifications finish.
func (n *notifier) wait() {
	if n == nil {
		return
	}
	n.wg.Wait()
}

// shutdown marks the notifier closed so no new delivery can start, then waits
// for in-flight deliveries (whose contexts are cancelled via Close/app ctx).
func (n *notifier) shutdown() {
	if n == nil {
		return
	}
	n.mu.Lock()
	n.closed = true
	n.mu.Unlock()
	n.wg.Wait()
}

func (n *notifier) deliver(ctx context.Context, title, body string) error {
	var req *http.Request
	var err error
	switch n.channel {
	case notifyChannelServerChan:
		// Supports both the classic sctapi.ftqq.com/<key>.send endpoint and
		// the newer sctp<key>.push.ft07.com/send form; the token may also be
		// the full URL for self-hosted forks.
		endpoint := n.token
		if !strings.HasPrefix(endpoint, "http") {
			if strings.HasPrefix(endpoint, "sctp") {
				endpoint = "https://" + endpoint + ".push.ft07.com/send"
			} else {
				endpoint = "https://sctapi.ftqq.com/" + endpoint + ".send"
			}
		}
		form := url.Values{"title": {title}, "desp": {body}}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	case notifyChannelPushPlus:
		payload, err := json.Marshal(map[string]string{
			"token": n.token, "title": title, "content": body, "template": "txt",
		})
		if err != nil {
			return err
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost,
			"https://www.pushplus.plus/send", bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
	case notifyChannelWeCom:
		payload, err := json.Marshal(map[string]any{
			"msgtype": "text", "text": map[string]string{"content": title + "\n" + body},
		})
		if err != nil {
			return err
		}
		endpoint := n.token
		if !strings.HasPrefix(endpoint, "http") {
			endpoint = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=" + endpoint
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
	default:
		return fmt.Errorf("unsupported notification channel %q", n.channel)
	}
	resp, err := (&http.Client{Timeout: notifyTimeout}).Do(req)
	if err != nil {
		// url.Error embeds the request URL, which may carry the token.
		if ue, ok := err.(*url.Error); ok && ue.Err != nil {
			return ue.Err
		}
		return fmt.Errorf("request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
