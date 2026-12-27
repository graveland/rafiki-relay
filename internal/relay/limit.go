// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// limits is one token bucket for each key.
type limits struct {
	every time.Duration
	burst int

	mu    sync.Mutex
	m     map[string]*bucket
	swept time.Time
}

type bucket struct {
	*rate.Limiter
	used time.Time
}

func newLimits(every time.Duration, burst int) *limits {
	return &limits{every: every, burst: burst, m: map[string]*bucket{}}
}

// take uses one token, or says how long to wait for the next.
func (l *limits) take(key string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	full := l.every * time.Duration(l.burst)
	if now.Sub(l.swept) > time.Minute {
		l.swept = now
		for k, b := range l.m {
			// A bucket that had time to fill up again is the same as none.
			if now.Sub(b.used) > full {
				delete(l.m, k)
			}
		}
	}
	b := l.m[key]
	if b == nil {
		b = &bucket{Limiter: rate.NewLimiter(rate.Every(l.every), l.burst)}
		l.m[key] = b
	}
	b.used = now
	r := b.ReserveN(now, 1)
	if wait := r.DelayFrom(now); wait > 0 {
		r.CancelAt(now)
		return wait
	}
	return 0
}

// once remembers values until they expire, to accept each only one time.
type once struct {
	mu    sync.Mutex
	m     map[string]time.Time
	swept time.Time
}

func newOnce() *once { return &once{m: map[string]time.Time{}} }

// first tells whether the value is new, and remembers it.
func (o *once) first(value string, now, expires time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if now.Sub(o.swept) > time.Minute {
		o.swept = now
		for k, t := range o.m {
			if now.After(t) {
				delete(o.m, k)
			}
		}
	}
	if t, ok := o.m[value]; ok && !now.After(t) {
		return false
	}
	o.m[value] = expires
	return true
}
