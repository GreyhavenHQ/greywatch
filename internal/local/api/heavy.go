package api

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// Heavy read routes (summary, home, sessions, processes, destinations)
// scan every day file of their range. The desktop app reloads some of them
// on every live change, and a reload does not wait for the one before. A
// slow scan then piled up requests: each held its maps and its day files
// (and their SQLite page caches) until it finished, also after its client
// had gone. GreywatchEE reached 81 GB with 127 such requests (2026-12-07).
//
// heavyGroup bounds that work:
//   - identical requests in flight (same method, URL and caller kind) share
//     one run and its response;
//   - at most maxHeavy runs at once; a request that waits for a slot leaves
//     when its client goes;
//   - a run's context ends when no request waits for it any more, and the
//     store stops between day files (store.ListQuery.Ctx).

// maxHeavy is the number of heavy runs at once per server (per user).
const maxHeavy = 2

type heavyGroup struct {
	lastFree atomic.Int64 // unix ns of the last FreeOSMemory
	once     sync.Once
	slots    chan struct{}
	mu       sync.Mutex
	calls    map[string]*heavyCall
}

// heavyCall is one run; its response is set before done closes.
type heavyCall struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int // guarded by heavyGroup.mu
	status  int
	header  http.Header
	body    []byte
}

func (g *heavyGroup) init() {
	g.once.Do(func() {
		g.slots = make(chan struct{}, maxHeavy)
		g.calls = map[string]*heavyCall{}
	})
}

// wrap runs h through the group.
func (g *heavyGroup) wrap(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g.init()
		key := r.Method + " " + r.URL.RequestURI()
		if isAI(r) {
			key = "ai " + key // the AI gate may answer differently
		}
		g.mu.Lock()
		c := g.calls[key]
		if c == nil {
			// The run keeps the request's values (the connection) but not
			// its cancel: it ends when its last waiter leaves.
			ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
			c = &heavyCall{done: make(chan struct{}), cancel: cancel}
			g.calls[key] = c
			go g.run(key, c, h, r.WithContext(ctx))
		}
		c.waiters++
		g.mu.Unlock()

		select {
		case <-c.done:
			g.leave(key, c)
			for k, v := range c.header {
				w.Header()[k] = v
			}
			w.WriteHeader(c.status)
			_, _ = w.Write(c.body)
		case <-r.Context().Done():
			g.leave(key, c) // the client has gone: nothing to write
		}
	}
}

// leave drops a waiter; the last one cancels a run that has not finished,
// and a new identical request then starts a new run.
func (g *heavyGroup) leave(key string, c *heavyCall) {
	g.mu.Lock()
	defer g.mu.Unlock()
	c.waiters--
	if c.waiters > 0 {
		return
	}
	select {
	case <-c.done:
	default:
		c.cancel()
	}
	if g.calls[key] == c {
		delete(g.calls, key)
	}
}

func (g *heavyGroup) run(key string, c *heavyCall, h http.HandlerFunc, r *http.Request) {
	defer func() {
		c.cancel()
		g.mu.Lock()
		if g.calls[key] == c {
			delete(g.calls, key) // the next request runs again (fresh data)
		}
		g.mu.Unlock()
		close(c.done)
	}()
	rec := &recorder{header: http.Header{}, status: http.StatusOK}
	select {
	case g.slots <- struct{}{}:
	case <-r.Context().Done():
		fail(rec, http.StatusServiceUnavailable, "canceled", r.Context().Err())
		c.status, c.header, c.body = rec.status, rec.header, rec.body.Bytes()
		return
	}
	func() {
		defer func() {
			<-g.slots
			g.release()
		}()
		// A panic here is in the run's goroutine, not the request's: answer
		// 500 as net/http would, instead of stopping the process.
		defer func() {
			if p := recover(); p != nil {
				rec = &recorder{header: http.Header{}, status: http.StatusOK}
				fail(rec, http.StatusInternalServerError, "internal", fmt.Errorf("panic: %v", p))
			}
		}()
		h(rec, r)
	}()
	c.status, c.header, c.body = rec.status, rec.header, rec.body.Bytes()
}

// freeEvery bounds how often the end of a run returns memory to the OS.
const freeEvery = 10 * time.Second

// release returns the freed heap to the OS when no other run is in
// flight. A scan's maps are garbage when it ends, but Go hands their pages
// back slowly, and the footprint (Activity Monitor's "Memory") stayed at
// several GB for minutes after one summary.
func (g *heavyGroup) release() {
	if len(g.slots) > 0 {
		return
	}
	now := time.Now().UnixNano()
	last := g.lastFree.Load()
	if now-last < int64(freeEvery) || !g.lastFree.CompareAndSwap(last, now) {
		return
	}
	debug.FreeOSMemory()
}

// cancelAll ends every run (server close): the store stops them between
// day files, so a quit does not wait for their scans (store.Close waits for
// running queries).
func (g *heavyGroup) cancelAll() {
	g.init()
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, c := range g.calls {
		c.cancel()
		delete(g.calls, k)
	}
}

// recorder keeps a handler's response to give it to every waiter.
type recorder struct {
	header      http.Header
	status      int
	wroteHeader bool
	body        bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status, r.wroteHeader = code, true
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	r.wroteHeader = true
	return r.body.Write(b)
}
