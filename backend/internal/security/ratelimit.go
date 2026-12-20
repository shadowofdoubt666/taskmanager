package security

import (
	"container/list"
	"net/http"
	"sync"
	"time"
)

// RateLimiter implements a bounded-memory LRU token bucket limiter so an
// attacker spraying millions of random source IPs cannot exhaust server RAM.
type RateLimiter struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	maxEntries int
	ttl        time.Duration
	entries    map[string]*list.Element
	lru        *list.List
	now        func() time.Time
}

type bucketEntry struct {
	key      string
	tokens   float64
	lastRef  time.Time
	lastSeen time.Time
}

func NewRateLimiter(perMinute float64, burst int, maxEntries int) *RateLimiter {
	if maxEntries < 64 {
		maxEntries = 64
	}
	if burst < 1 {
		burst = 1
	}
	return &RateLimiter{
		ratePerSec: perMinute / 60.0,
		burst:      float64(burst),
		maxEntries: maxEntries,
		ttl:        15 * time.Minute,
		entries:    make(map[string]*list.Element, min(maxEntries, 1024)),
		lru:        list.New(),
		now:        time.Now,
	}
}

func (rl *RateLimiter) Allow(key string) bool {
	if key == "" {
		return false
	}
	now := rl.now()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	if elem, ok := rl.entries[key]; ok {
		e := elem.Value.(*bucketEntry)
		elapsed := now.Sub(e.lastRef).Seconds()
		if elapsed > 0 {
			e.tokens += elapsed * rl.ratePerSec
			if e.tokens > rl.burst {
				e.tokens = rl.burst
			}
			e.lastRef = now
		}
		e.lastSeen = now
		rl.lru.MoveToFront(elem)
		if e.tokens < 1.0 {
			return false
		}
		e.tokens -= 1.0
		return true
	}

	for rl.lru.Len() >= rl.maxEntries {
		back := rl.lru.Back()
		if back == nil {
			break
		}
		ev := back.Value.(*bucketEntry)
		delete(rl.entries, ev.key)
		rl.lru.Remove(back)
	}

	if back := rl.lru.Back(); back != nil {
		ev := back.Value.(*bucketEntry)
		if now.Sub(ev.lastSeen) > rl.ttl {
			delete(rl.entries, ev.key)
			rl.lru.Remove(back)
		}
	}

	e := &bucketEntry{
		key:      key,
		tokens:   rl.burst - 1.0,
		lastRef:  now,
		lastSeen: now,
	}
	elem := rl.lru.PushFront(e)
	rl.entries[key] = elem
	return true
}

func (rl *RateLimiter) Len() int {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return len(rl.entries)
}

// ConcurrencyLimit wraps an http.Handler with a non-blocking in-flight request cap.
func ConcurrencyLimit(maxInFlight int, next http.Handler) http.Handler {
	sem := make(chan struct{}, maxInFlight)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"server busy"}`))
		}
	})
}
