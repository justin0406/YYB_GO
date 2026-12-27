package protocol

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPacingRefusedErrorCarriesActualWait(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	p := &Pool{pace: newPacingGate()}
	p.pace.now = func() time.Time { return now }
	const accountID int64 = 42
	// Pretend the account already has a queued slot 30s in the future, which
	// exceeds DefaultPaceMaxWait (20s) and must be refused with that wait.
	p.pace.next[accountID] = now.Add(30 * time.Second)

	err := p.Pace(context.Background(), accountID)
	if !errors.Is(err, ErrPacingRefused) {
		t.Fatalf("Pace() error = %v, want ErrPacingRefused", err)
	}
	var paceErr *PacingRefusedError
	if !errors.As(err, &paceErr) {
		t.Fatalf("Pace() error type = %T, want *PacingRefusedError", err)
	}
	if paceErr.RetryAfter != 30*time.Second {
		t.Fatalf("RetryAfter = %v, want 30s (actual slot wait)", paceErr.RetryAfter)
	}
	if paceErr.AccountID != accountID {
		t.Fatalf("AccountID = %d, want %d", paceErr.AccountID, accountID)
	}
	// A refusal must not move the slot.
	if got := p.pace.next[accountID]; !got.Equal(now.Add(30 * time.Second)) {
		t.Fatalf("refused Pace moved the slot to %v", got)
	}
}

func TestCircuitRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := newCircuit()
	c.now = func() time.Time { return now }
	if got := c.retryAfter(1, "app"); got != 0 {
		t.Fatalf("closed circuit retryAfter = %v, want 0", got)
	}
	// Target layer: three empty codes open a 10-minute target cooldown.
	for i := 0; i < circuitTargetStreakLimit; i++ {
		c.recordEmpty(1, "app")
	}
	if c.allow(1, "app") {
		t.Fatal("expected target circuit open")
	}
	if got := c.retryAfter(1, "app"); got != circuitTargetCooldown {
		t.Fatalf("target retryAfter = %v, want %v", got, circuitTargetCooldown)
	}
	now = now.Add(4 * time.Minute)
	if got := c.retryAfter(1, "app"); got != circuitTargetCooldown-4*time.Minute {
		t.Fatalf("target retryAfter after 4m = %v, want %v", got, circuitTargetCooldown-4*time.Minute)
	}
	if got := c.retryAfter(1, "other-app"); got != 0 {
		t.Fatalf("other app retryAfter = %v, want 0", got)
	}
	// Account layer: distinct apps over a short window open a 15-minute account cooldown.
	c.recordEmpty(1, "app-2")
	c.recordEmpty(1, "app-3")
	if got := c.retryAfter(1, "unrelated"); got != circuitAccountCooldown {
		t.Fatalf("account retryAfter = %v, want %v", got, circuitAccountCooldown)
	}
	// Pool wrapper exposes the same value.
	p := &Pool{breaker: c}
	if got := p.CircuitRetryAfter(1, "app"); got != circuitAccountCooldown {
		t.Fatalf("Pool.CircuitRetryAfter = %v, want %v", got, circuitAccountCooldown)
	}
}

func TestLoginBudgetRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := newLoginBudget(3, 10*time.Minute)
	b.now = func() time.Time { return now }
	p := &Pool{budget: b}
	if got := p.LoginBudgetRetryAfter(9); got != 0 {
		t.Fatalf("untouched account retryAfter = %v, want 0", got)
	}
	for i := 0; i < 3; i++ {
		if !p.AllowLogin(9) {
			t.Fatalf("AllowLogin %d refused inside budget", i+1)
		}
	}
	if p.AllowLogin(9) {
		t.Fatal("AllowLogin allowed beyond budget")
	}
	if got := p.LoginBudgetRetryAfter(9); got != 10*time.Minute {
		t.Fatalf("retryAfter at window start = %v, want 10m", got)
	}
	now = now.Add(4 * time.Minute)
	if got := p.LoginBudgetRetryAfter(9); got != 6*time.Minute {
		t.Fatalf("retryAfter after 4m = %v, want 6m", got)
	}
	now = now.Add(6 * time.Minute)
	if got := p.LoginBudgetRetryAfter(9); got != 0 {
		t.Fatalf("retryAfter after window = %v, want 0", got)
	}
}
