package protocol

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestPoolRunFallbackClassification(t *testing.T) {
	ctx := context.Background()
	newPool := func() *Pool {
		return &Pool{cfg: Config{TCPProxy: "socks5://proxy:1080", TCPProxyFallbackDirect: true}}
	}

	type runResult struct {
		res      map[string]any
		err      error
		states   []string
		invalids []string
		opCalls  int
		opErrors []error
	}
	run := func(t *testing.T, p *Pool, stateErr map[string]error, opErrs []error) runResult {
		t.Helper()
		var rr runResult
		step := 0
		res, err := p.runWith(ctx,
			func(_ context.Context, proxy string) (WmpfSession, error) {
				rr.states = append(rr.states, proxy)
				if stateErr != nil {
					if e, ok := stateErr[proxy]; ok {
						return WmpfSession{}, e
					}
				}
				return WmpfSession{}, nil
			},
			func(_ context.Context, proxy string) error {
				rr.invalids = append(rr.invalids, proxy)
				return nil
			},
			"",
			func(_ context.Context, _ WmpfSession) (map[string]any, error) {
				rr.opCalls++
				var e error
				if step < len(opErrs) {
					e = opErrs[step]
				}
				step++
				if e != nil {
					return nil, e
				}
				return map[string]any{"ok": true}, nil
			})
		rr.res, rr.err = res, err
		return rr
	}

	t.Run("typed state errors do not fall back", func(t *testing.T) {
		for _, typed := range []error{
			fmt.Errorf("wrapped: %w", ErrAuthRejected),
			fmt.Errorf("wrapped: %w", ErrLoginBudgetExhausted),
			fmt.Errorf("wrapped: %w", ErrProtocol),
			fmt.Errorf("wrapped: %w", context.Canceled),
			fmt.Errorf("wrapped: %w", context.DeadlineExceeded),
		} {
			rr := run(t, newPool(), map[string]error{"socks5://proxy:1080": typed}, nil)
			if len(rr.states) != 1 || rr.states[0] != "socks5://proxy:1080" {
				t.Fatalf("states for %v = %v, want only the proxy attempt", typed, rr.states)
			}
			if !errors.Is(rr.err, typed) {
				t.Fatalf("err for %v = %v, want typed error returned as-is", typed, rr.err)
			}
			if rr.opCalls != 0 {
				t.Fatalf("op called %d times for %v, want 0", rr.opCalls, typed)
			}
		}
	})

	t.Run("transport state error falls back direct once", func(t *testing.T) {
		rr := run(t, newPool(), map[string]error{"socks5://proxy:1080": errors.New("dial tcp: connection refused")}, nil)
		if len(rr.states) != 2 || rr.states[1] != "" {
			t.Fatalf("states = %v, want proxy then direct", rr.states)
		}
		if rr.err != nil || rr.res["ok"] != true || rr.opCalls != 1 {
			t.Fatalf("result = (%v, %v), opCalls=%d, want success via direct", rr.res, rr.err, rr.opCalls)
		}
	})

	t.Run("typed op errors do not fall back or invalidate", func(t *testing.T) {
		for _, typed := range []error{
			fmt.Errorf("wrapped: %w", ErrAuthRejected),
			fmt.Errorf("wrapped: %w", ErrStaleSession),
			fmt.Errorf("wrapped: %w", ErrLoginBudgetExhausted),
			fmt.Errorf("wrapped: %w", ErrProtocol),
			fmt.Errorf("wrapped: %w", context.Canceled),
		} {
			rr := run(t, newPool(), nil, []error{typed})
			if len(rr.states) != 1 {
				t.Fatalf("states for op %v = %v, want no direct retry", typed, rr.states)
			}
			if len(rr.invalids) != 0 {
				t.Fatalf("invalidated %v for typed op error %v, want none", rr.invalids, typed)
			}
			if !errors.Is(rr.err, typed) {
				t.Fatalf("err = %v, want %v", rr.err, typed)
			}
		}
	})

	t.Run("transport op error invalidates proxy session and falls back", func(t *testing.T) {
		rr := run(t, newPool(), nil, []error{errors.New("read tcp: i/o timeout")})
		if len(rr.invalids) != 1 || rr.invalids[0] != "socks5://proxy:1080" {
			t.Fatalf("invalidated = %v, want proxy session invalidated", rr.invalids)
		}
		if len(rr.states) != 2 || rr.states[1] != "" {
			t.Fatalf("states = %v, want proxy then direct", rr.states)
		}
		if rr.err != nil || rr.opCalls != 2 {
			t.Fatalf("result = (%v, %v), opCalls=%d, want retry success", rr.res, rr.err, rr.opCalls)
		}
	})
}
