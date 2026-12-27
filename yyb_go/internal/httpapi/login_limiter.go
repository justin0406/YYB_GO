package httpapi

import (
	"math"
	"net"
	"net/http"
	"sync"
	"time"
)

// Login endpoint protection: /login is the only unauthenticated write entry.
// Every attempt consumes a per-IP token (bucket refills over a minute) and
// holds one of a small number of global slots, so neither a single source nor
// a botnet can brute-force the password or pile up goroutines in the failure
// delay.
const (
	loginBucketCapacity    = 10
	loginBucketWindow      = time.Minute
	loginMaxConcurrent     = 8
	loginLimiterMaxEntries = 4096
)

type loginBucket struct {
	tokens float64
	last   time.Time
}

type loginLimiter struct {
	now func() time.Time

	mu       sync.Mutex
	buckets  map[string]*loginBucket
	capacity float64
	refill   float64 // tokens per second
	sem      chan struct{}
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{
		now:      time.Now,
		buckets:  map[string]*loginBucket{},
		capacity: loginBucketCapacity,
		refill:   loginBucketCapacity / loginBucketWindow.Seconds(),
		sem:      make(chan struct{}, loginMaxConcurrent),
	}
}

// allow takes one token for ip. When denied it reports how long until the next
// token is available (for Retry-After).
func (l *loginLimiter) allow(ip string) (bool, time.Duration) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[ip]
	if b == nil {
		if len(l.buckets) >= loginLimiterMaxEntries {
			l.pruneLocked(now)
		}
		b = &loginBucket{tokens: l.capacity, last: now}
		l.buckets[ip] = b
	} else if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.capacity, b.tokens+elapsed*l.refill)
		b.last = now
	}
	if b.tokens < 1 {
		wait := time.Duration((1 - b.tokens) / l.refill * float64(time.Second))
		if wait < time.Second {
			wait = time.Second
		}
		return false, wait
	}
	b.tokens--
	return true, 0
}

// pruneLocked bounds the per-IP table: buckets that have fully refilled carry
// no more information than a fresh one, and if the table is still full the
// oldest half is dropped (an evicted IP starts with a full bucket again).
func (l *loginLimiter) pruneLocked(now time.Time) {
	for ip, b := range l.buckets {
		if now.Sub(b.last).Seconds()*l.refill >= l.capacity {
			delete(l.buckets, ip)
		}
	}
	if len(l.buckets) < loginLimiterMaxEntries {
		return
	}
	for len(l.buckets) >= loginLimiterMaxEntries {
		var oldestIP string
		var oldest time.Time
		first := true
		for ip, b := range l.buckets {
			if first || b.last.Before(oldest) {
				oldestIP, oldest, first = ip, b.last, false
			}
		}
		if oldestIP == "" {
			return
		}
		delete(l.buckets, oldestIP)
	}
}

func (l *loginLimiter) tryAcquireSlot() bool {
	select {
	case l.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l *loginLimiter) releaseSlot() {
	select {
	case <-l.sem:
	default:
	}
}

// clientIP uses the connection peer address only. X-Forwarded-For is
// deliberately ignored: without a trusted-proxy list it is attacker-controlled
// and would let every request pick a fresh rate-limit bucket.
func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}
