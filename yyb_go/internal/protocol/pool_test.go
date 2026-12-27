package protocol

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"yyb_go/internal/store"
)

type fakePoolStore struct {
	sessions    map[string]*store.SessionRow
	sessionErr  error
	account     *store.WechatAccount
	accountErr  error
	ensureVal   string
	ensureErr   error
	putErr      error
	putCount    int
	uinSet      int64
	invalidated []string
}

func (f *fakePoolStore) key(accountID int64, tcpProxy string) string {
	return strings.Join([]string{string(rune(accountID + '0')), tcpProxy}, "|")
}

func (f *fakePoolStore) GetSession(_ context.Context, accountID int64, tcpProxy string) (*store.SessionRow, error) {
	if f.sessionErr != nil {
		return nil, f.sessionErr
	}
	if row := f.sessions[f.key(accountID, tcpProxy)]; row != nil {
		return row, nil
	}
	return nil, sql.ErrNoRows
}

func (f *fakePoolStore) PutSession(_ context.Context, accountID int64, uin *int64, blob map[string]any, expiresAt int64, tcpProxy string) error {
	f.putCount++
	if f.putErr != nil {
		return f.putErr
	}
	f.sessions[f.key(accountID, tcpProxy)] = &store.SessionRow{SessionBlob: blob, ExpiresAt: expiresAt}
	return nil
}

func (f *fakePoolStore) InvalidateSession(_ context.Context, accountID int64, tcpProxy string) error {
	f.invalidated = append(f.invalidated, f.key(accountID, tcpProxy))
	delete(f.sessions, f.key(accountID, tcpProxy))
	return nil
}

func (f *fakePoolStore) GetAccount(context.Context, int64) (*store.WechatAccount, error) {
	if f.accountErr != nil {
		return nil, f.accountErr
	}
	if f.account == nil {
		return nil, sql.ErrNoRows
	}
	return f.account, nil
}

func (f *fakePoolStore) SetAccountUIN(_ context.Context, _, uin int64) error {
	f.uinSet = uin
	return nil
}

func (f *fakePoolStore) EnsureSetting(_ context.Context, key, value string) (string, error) {
	if f.ensureErr != nil {
		return "", f.ensureErr
	}
	if f.ensureVal != "" {
		return f.ensureVal, nil
	}
	return value, nil
}

func newFakePool() (*Pool, *fakePoolStore) {
	fs := &fakePoolStore{sessions: map[string]*store.SessionRow{}}
	p := newPoolWithStore(Config{}, fs)
	return p, fs
}

func sampleSession() WmpfSession {
	return WmpfSession{
		Session: AppSession{
			SendKey: []byte{1, 2}, RecvKey: []byte{3, 4}, F9: []byte{5}, UIN: 1234567890123,
			Ticket: []byte{6}, DeviceID: []byte("dev"), HostAppID: []byte("host"),
		},
		PSK: pskEntry{
			PSKType: 1, PreSharedKey: "aa", TicketEntry: "bb", Lifetime: 60,
			ExpiredAt: time.Now().Add(time.Hour).Unix(),
		},
		ShortlinkTargets: []Target{{IP: "1.2.3.4", Port: 80}},
		TCPProxy:         "socks5://p:1",
		SessDevice:       []byte("sess-dev"),
	}
}

func blobRoundTrip(t *testing.T, st WmpfSession) map[string]any {
	t.Helper()
	raw, err := json.Marshal(st.toBlob())
	if err != nil {
		t.Fatalf("marshal session blob: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal session blob: %v", err)
	}
	return out
}

func TestPoolBlobRoundTripAndHelpers(t *testing.T) {
	st := sampleSession()
	got, err := sessionFromBlob(blobRoundTrip(t, st))
	if err != nil {
		t.Fatalf("sessionFromBlob: %v", err)
	}
	if got.Session.UIN != st.Session.UIN || string(got.Session.SendKey) != string(st.Session.SendKey) ||
		got.PSK.PreSharedKey != "aa" || got.PSK.ExpiredAt != st.PSK.ExpiredAt ||
		len(got.ShortlinkTargets) != 1 || got.ShortlinkTargets[0].IP != "1.2.3.4" ||
		got.TCPProxy != st.TCPProxy || string(got.SessDevice) != "sess-dev" {
		t.Fatalf("sessionFromBlob roundtrip = %+v", got)
	}
	if dev := got.sessDevice(); string(dev) != "sess-dev" {
		t.Fatalf("sessDevice = %q", dev)
	}
	if fallback := (WmpfSession{}).sessDevice(); len(fallback) == 0 {
		t.Fatal("sessDevice fallback empty")
	}

	// Missing blocks and incomplete fields.
	for name, blob := range map[string]map[string]any{
		"missing session": {"psk_entry": map[string]any{}},
		"missing psk":     {"session": map[string]any{}},
		"incomplete":      {"session": map[string]any{}, "psk_entry": map[string]any{}},
	} {
		if _, err := sessionFromBlob(blob); err == nil {
			t.Fatalf("sessionFromBlob(%s) = nil error", name)
		}
	}
	// Missing targets fall back to the baked-in address.
	blob := blobRoundTrip(t, st)
	delete(blob, "shortlink_targets")
	got, err = sessionFromBlob(blob)
	if err != nil || len(got.ShortlinkTargets) != 1 || got.ShortlinkTargets[0].IP != "120.241.131.173" {
		t.Fatalf("sessionFromBlob(default targets) = (%+v, %v)", got, err)
	}

	if got := decBytes(map[string]any{"__bytes__": "0a0b"}); len(got) != 2 || got[0] != 0x0a {
		t.Fatalf("decBytes(map) = %v", got)
	}
	if got := decBytes("raw"); string(got) != "raw" {
		t.Fatalf("decBytes(string) = %v", got)
	}
	if got := decBytes(12); got != nil {
		t.Fatalf("decBytes(int) = %v", got)
	}
	if got := encBytes(nil); got["__bytes__"] != "" {
		t.Fatalf("encBytes(nil) = %v", got)
	}
	if got := targetsFromAny([]any{[]any{"1.1.1.1", float64(80)}, []any{"short"}, "junk"}); len(got) != 1 || got[0].Port != 80 {
		t.Fatalf("targetsFromAny = %+v", got)
	}
	if got := targetsFromAny("junk"); got != nil {
		t.Fatalf("targetsFromAny(junk) = %v", got)
	}
	if stringAny(5) != "" || stringAny("x") != "x" {
		t.Fatal("stringAny mismatch")
	}
	if effectiveProxy("a", "b") != "a" || effectiveProxy("", "b") != "b" {
		t.Fatal("effectiveProxy mismatch")
	}
	now := time.Now().Unix()
	if exp := sessionExpiresAt(WmpfSession{PSK: pskEntry{ExpiredAt: now + 60}}, 30*time.Minute); exp != now+60 {
		t.Fatalf("sessionExpiresAt(psk sooner) = %d", exp)
	}
	if exp := sessionExpiresAt(WmpfSession{PSK: pskEntry{ExpiredAt: now + 7200}}, time.Minute); exp != now+60 {
		t.Fatalf("sessionExpiresAt(ttl sooner) = %d", exp)
	}
	if exp := sessionExpiresAt(WmpfSession{}, time.Minute); exp != now+60 {
		t.Fatalf("sessionExpiresAt(no psk expiry) = %d", exp)
	}
}

func TestPoolStateWithFakeStore(t *testing.T) {
	ctx := context.Background()

	t.Run("cached session hit", func(t *testing.T) {
		p, fs := newFakePool()
		blob := blobRoundTrip(t, sampleSession())
		fs.sessions[fs.key(7, "")] = &store.SessionRow{SessionBlob: blob}
		st, err := p.state(ctx, "", 7, "")
		if err != nil || st.Session.UIN != sampleSession().Session.UIN {
			t.Fatalf("state(cached) = (%+v, %v)", st, err)
		}
	})

	t.Run("corrupt row is invalidated then relogin attempted", func(t *testing.T) {
		p, fs := newFakePool()
		fs.sessions[fs.key(7, "")] = &store.SessionRow{SessionBlob: map[string]any{"session": "bad"}}
		fs.account = &store.WechatAccount{ID: 7, OpenID: "oid"}
		_, err := p.state(ctx, "", 7, "")
		if err == nil || !strings.Contains(err.Error(), "login_buffer is empty") {
			t.Fatalf("state(corrupt) err = %v, want login_buffer empty", err)
		}
		if len(fs.invalidated) == 0 {
			t.Fatal("corrupt session row was not invalidated")
		}
	})

	t.Run("store error propagates", func(t *testing.T) {
		p, fs := newFakePool()
		boom := errors.New("db down")
		fs.sessionErr = boom
		if _, err := p.state(ctx, "", 7, ""); !errors.Is(err, boom) {
			t.Fatalf("state(store error) err = %v, want db down", err)
		}
		if _, ok, err := p.cachedSession(ctx, 7, ""); !errors.Is(err, boom) || ok {
			t.Fatalf("cachedSession(store error) = (%v, %v)", ok, err)
		}
	})

	t.Run("account error propagates", func(t *testing.T) {
		p, fs := newFakePool()
		boom := errors.New("no account")
		fs.accountErr = boom
		if _, err := p.state(ctx, "", 7, ""); !errors.Is(err, boom) {
			t.Fatalf("state(account error) err = %v", err)
		}
	})

	t.Run("login budget exhausted", func(t *testing.T) {
		p, fs := newFakePool()
		fs.account = &store.WechatAccount{ID: 8, OpenID: "oid"}
		for i := 0; i < DefaultLoginBudget; i++ {
			if !p.AllowLogin(8) {
				t.Fatalf("AllowLogin #%d refused", i+1)
			}
		}
		_, err := p.state(ctx, "", 8, "")
		if !errors.Is(err, ErrLoginBudgetExhausted) {
			t.Fatalf("state(budget exhausted) err = %v, want ErrLoginBudgetExhausted", err)
		}
		if p.LoginBudgetRetryAfter(8) <= 0 {
			t.Fatal("LoginBudgetRetryAfter exhausted = 0")
		}
	})

	t.Run("invalid login buffer", func(t *testing.T) {
		p, fs := newFakePool()
		fs.account = &store.WechatAccount{ID: 9, OpenID: "oid"}
		if _, err := p.state(ctx, "!!!not-base64", 9, ""); err == nil {
			t.Fatal("state(invalid login buffer) = nil error")
		}
	})

	t.Run("fresh login buffer fallback without credentials", func(t *testing.T) {
		p, fs := newFakePool()
		fs.account = &store.WechatAccount{ID: 9, OpenID: "oid", Credentials: map[string]any{"openid": "oid"}}
		if got := p.freshLoginBuffer(ctx, fs.account, "stored"); got != "stored" {
			t.Fatalf("freshLoginBuffer(no token) = %q", got)
		}
		if got := p.freshLoginBuffer(ctx, nil, "stored"); got != "stored" {
			t.Fatalf("freshLoginBuffer(nil) = %q", got)
		}
	})
}

func TestPoolDeviceIdentityFallbacks(t *testing.T) {
	ctx := context.Background()
	p, fs := newFakePool()
	fs.ensureErr = errors.New("setting unavailable")
	if dev := p.deviceFor(ctx, "oid", 1); len(dev.AppDeviceID) != 0 || len(dev.SessDevice) != 0 {
		t.Fatalf("deviceFor(error) = %+v, want empty", dev)
	}
	fs.ensureErr = nil
	fs.ensureVal = "not-hex"
	if dev := p.deviceFor(ctx, "", 1); len(dev.AppDeviceID) != 0 {
		t.Fatalf("deviceFor(invalid stored seed) = %+v", dev)
	}
	fs.ensureVal = ""
	dev := p.deviceFor(ctx, "oid", 1)
	if len(dev.AppDeviceID) == 0 || len(dev.SessDevice) == 0 {
		t.Fatalf("deviceFor(valid) = %+v", dev)
	}
	// Cached seed value short-circuits EnsureSetting.
	fs.ensureErr = errors.New("should not be called")
	if seed, err := p.deviceSeed(ctx); err != nil || len(seed) == 0 {
		t.Fatalf("deviceSeed(cached) = (%x, %v)", seed, err)
	}
}

func TestPoolGetCodeCircuitAndOtherOps(t *testing.T) {
	ctx := context.Background()
	p, fs := newFakePool()
	fs.account = &store.WechatAccount{ID: 1, OpenID: "oid"}
	for i := 0; i < circuitTargetStreakLimit; i++ {
		p.breaker.recordEmpty(1, "wxapp")
	}
	if _, err := p.GetCode(ctx, "", "wxapp", 1, ""); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("GetCode(open circuit) err = %v, want ErrCircuitOpen", err)
	}
	if len(fs.invalidated) != 0 || fs.putCount != 0 {
		t.Fatalf("GetCode(open circuit) touched store: %+v", fs)
	}
	// Breaker cooldown reported for Retry-After.
	if d := p.CircuitRetryAfter(1, "wxapp"); d <= 0 {
		t.Fatalf("CircuitRetryAfter(open) = %v, want > 0", d)
	}
	for _, app := range []string{"appA", "appB", "appC"} {
		p.breaker.recordEmpty(2, app)
	}
	if d := p.CircuitRetryAfter(2, "anything"); d <= 0 {
		t.Fatalf("CircuitRetryAfter(account layer) = %v, want > 0", d)
	}

	// Whitelisted app still goes through state() which fails locally.
	if _, err := p.GetCode(ctx, "", "freshapp", 1, ""); err == nil || errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("GetCode(no session/buffer) err = %v", err)
	}
	if _, err := p.GetPhoneNumber(ctx, "", "freshapp", 1, ""); err == nil {
		t.Fatal("GetPhoneNumber(no buffer) = nil error")
	}
	if _, err := p.OperateWXData(ctx, "", "freshapp", map[string]any{"api_name": "x"}, 1, ""); err == nil {
		t.Fatal("OperateWXData(no buffer) = nil error")
	}
	if err := p.Invalidate(ctx, 1, "proxy"); err != nil {
		t.Fatalf("Invalidate: %v", err)
	}
}

func TestPoolPaceAndForget(t *testing.T) {
	ctx := context.Background()
	p, _ := newFakePool()

	// First Pace call has no wait.
	if err := p.Pace(ctx, 5); err != nil {
		t.Fatalf("Pace(first): %v", err)
	}
	// A slot queued beyond DefaultPaceMaxWait yields a local refusal without
	// touching any account state.
	p.pace.mu.Lock()
	p.pace.next[7] = time.Now().Add(DefaultPaceMaxWait + 5*time.Second)
	p.pace.mu.Unlock()
	refused := p.Pace(ctx, 7)
	if !errors.Is(refused, ErrPacingRefused) {
		t.Fatalf("Pace(flood) err = %v, want ErrPacingRefused", refused)
	}
	var pe *PacingRefusedError
	if !errors.As(refused, &pe) || pe.RetryAfter <= 0 || pe.AccountID != 7 {
		t.Fatalf("PacingRefusedError = %+v", pe)
	}

	// Locks are keyed per (account, proxy); Forget removes only that account.
	l1 := p.lockFor("5\x00")
	l2 := p.lockFor("5\x00proxy")
	other := p.lockFor("6\x00")
	p.breaker.recordEmpty(5, "app")
	p.Forget(5)
	p.mu.Lock()
	_, has1 := p.locks["5\x00"]
	_, has2 := p.locks["5\x00proxy"]
	gotOther := p.locks["6\x00"]
	p.mu.Unlock()
	if has1 || has2 || gotOther != other {
		t.Fatalf("Forget(5) lock cleanup wrong: has1=%v has2=%v other=%v", has1, has2, gotOther != other)
	}
	if p.lockFor("5\x00") == l1 || p.lockFor("5\x00proxy") == l2 {
		t.Fatal("Forget did not drop account locks")
	}
	if !p.breaker.allow(5, "app") {
		t.Fatal("Forget did not clear circuit breaker state")
	}
	p.pace.mu.Lock()
	_, hasPace := p.pace.next[5]
	p.pace.mu.Unlock()
	if hasPace {
		t.Fatal("Forget did not clear pacing slot")
	}
	if err := p.Pace(ctx, 5); err != nil {
		t.Fatalf("Pace after Forget: %v", err)
	}

	// Canceled context while waiting for a slot propagates ctx error.
	p.pace.mu.Lock()
	p.pace.next[6] = time.Now().Add(200 * time.Millisecond)
	p.pace.mu.Unlock()
	ctx2, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if err := p.Pace(ctx2, 6); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Pace(wait canceled) err = %v, want DeadlineExceeded", err)
	}
}

func TestAcquireReleaseSemaphore(t *testing.T) {
	ctx := context.Background()
	sem := make(chan struct{}, 1)
	if err := acquire(ctx, sem); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := acquire(cctx, sem); !errors.Is(err, context.Canceled) {
		t.Fatalf("acquire(canceled) err = %v", err)
	}
	release(sem)
	release(sem) // release on empty channel is a no-op
	if err := acquire(ctx, sem); err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
}

func TestLoginBudgetAndCircuitExtra(t *testing.T) {
	// Nil receiver helpers.
	var nilBudget *loginBudget
	if !nilBudget.take(1) || nilBudget.retryAfter(1) != 0 {
		t.Fatal("nil loginBudget helpers mismatch")
	}
	if newLoginBudget(0, 0).limit != DefaultLoginBudget || newLoginBudget(0, 0).window != DefaultLoginWindow {
		t.Fatal("newLoginBudget defaults not applied")
	}

	now := time.Now()
	b := newLoginBudget(2, time.Minute)
	b.now = func() time.Time { return now }
	if !b.take(1) || !b.take(1) {
		t.Fatal("budget takes failed")
	}
	if d := b.retryAfter(1); d <= 0 || d > time.Minute {
		t.Fatalf("retryAfter = %v", d)
	}
	if b.retryAfter(2) != 0 {
		t.Fatal("retryAfter(unused account) != 0")
	}
	// pruneLocked drops empty/expired accounts and keeps active ones once the
	// table is over the cap.
	big := newLoginBudget(2, time.Minute)
	big.now = func() time.Time { return now }
	for i := int64(0); i < maxBudgetAccounts; i++ {
		big.accounts[10000+i] = []time.Time{now}
	}
	big.accounts[100] = []time.Time{now.Add(-2 * time.Minute)}
	big.accounts[101] = []time.Time{now}
	big.accounts[200] = []time.Time{}
	big.pruneLocked(now)
	if _, ok := big.accounts[100]; ok {
		t.Fatal("pruneLocked kept expired account")
	}
	if _, ok := big.accounts[101]; !ok {
		t.Fatal("pruneLocked dropped active account")
	}
	if _, ok := big.accounts[200]; ok {
		t.Fatal("pruneLocked kept empty account")
	}
	if len(big.accounts) != maxBudgetAccounts+1 {
		t.Fatalf("pruneLocked left %d accounts, want %d", len(big.accounts), maxBudgetAccounts+1)
	}
	// take beyond maxBudgetAccounts triggers pruning without failing.
	for i := 0; i < 10; i++ {
		if !b.take(1000 + int64(i)) {
			t.Fatalf("bulk take failed at %d", i)
		}
	}

	// Circuit forget / prune.
	c := newCircuit()
	fixed := time.Now()
	c.now = func() time.Time { return fixed }
	for i := 0; i < 3; i++ {
		c.recordEmpty(7, "app")
	}
	if c.allow(7, "app") {
		t.Fatal("circuit should be open after repeated empty codes")
	}
	if d := c.retryAfter(7, "app"); d <= 0 {
		t.Fatalf("retryAfter(open) = %v", d)
	}
	c.forget(7)
	if !c.allow(7, "app") || c.retryAfter(7, "app") != 0 {
		t.Fatal("forget did not clear circuit state")
	}
	// Three distinct appIDs open the account layer.
	for _, app := range []string{"a", "b", "c"} {
		c.recordEmpty(8, app)
	}
	if c.allow(8, "other") {
		t.Fatal("account-level circuit should be open")
	}
	// pruneLocked only runs above the cap; it keeps cooling accounts and
	// drops dead targets.
	c.recordEmpty(9, "x") // single streak, no cooldown
	for i := 0; len(c.targets) < maxCircuitAccounts; i++ {
		id := int64(1<<20 + i)
		c.targets[id] = map[string]*circuitTarget{"z": {}}
	}
	c.pruneLocked(fixed)
	if _, ok := c.targets[8]; !ok {
		t.Fatal("pruneLocked dropped cooled account")
	}
	if _, ok := c.targets[9]; ok {
		t.Fatal("pruneLocked kept dead target")
	}
	// Streak reset after the reset window.
	later := fixed.Add(circuitStreakResetWindow + time.Minute)
	c.now = func() time.Time { return later }
	c.recordEmpty(10, "y")
	c.recordEmpty(10, "y")
	if !c.allow(10, "y") {
		t.Fatal("two empty codes should not open target circuit")
	}
	c.recordEmpty(10, "y")
	if c.allow(10, "y") {
		t.Fatal("three empty codes after window should open target circuit")
	}
}
