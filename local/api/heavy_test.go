package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// serve runs one request through g with its own cancel.
func serve(g *heavyGroup, h http.HandlerFunc, url string) (*httptest.ResponseRecorder, context.CancelFunc, chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest(http.MethodGet, url, nil).WithContext(ctx)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { g.wrap(h)(w, r); close(done) }()
	return w, cancel, done
}

func wait[T any](t *testing.T, ch <-chan T, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout: %s", what)
	}
}

func TestHeavySharesIdentical(t *testing.T) {
	var g heavyGroup
	var runs atomic.Int32
	release := make(chan struct{})
	started := make(chan struct{}, 10)
	h := func(w http.ResponseWriter, r *http.Request) {
		runs.Add(1)
		started <- struct{}{}
		<-release
		w.Header().Set("X-Test", "1")
		writeJSON(w, http.StatusOK, map[string]int{"n": 7})
	}
	var ws []*httptest.ResponseRecorder
	var dones []chan struct{}
	w, _, d := serve(&g, h, "/v1/summary?from=1")
	ws, dones = append(ws, w), append(dones, d)
	wait(t, started, "first run")
	for i := 0; i < 4; i++ {
		w, _, d := serve(&g, h, "/v1/summary?from=1")
		ws, dones = append(ws, w), append(dones, d)
	}
	// All five wait on one run.
	deadline := time.Now().Add(5 * time.Second)
	for {
		g.mu.Lock()
		n := 0
		for _, c := range g.calls {
			n = c.waiters
		}
		g.mu.Unlock()
		if n == 5 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiters %d, want 5", n)
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	for _, d := range dones {
		wait(t, d, "response")
	}
	if n := runs.Load(); n != 1 {
		t.Fatalf("runs %d, want 1", n)
	}
	for i, w := range ws {
		if w.Code != http.StatusOK || w.Body.String() != "{\"n\":7}\n" || w.Header().Get("X-Test") != "1" {
			t.Fatalf("response %d: %d %q %v", i, w.Code, w.Body.String(), w.Header())
		}
	}
	// Done: the next request runs again.
	w, _, d = serve(&g, h, "/v1/summary?from=1")
	wait(t, d, "second run")
	if n := runs.Load(); n != 2 || w.Code != http.StatusOK {
		t.Fatalf("runs %d code %d", n, w.Code)
	}
}

func TestHeavyBoundAndCancel(t *testing.T) {
	var g heavyGroup
	release := make(chan struct{})
	started := make(chan string, 10)
	var mu sync.Mutex
	canceled := map[string]bool{}
	h := func(w http.ResponseWriter, r *http.Request) {
		started <- r.URL.RawQuery
		select {
		case <-release:
		case <-r.Context().Done():
			mu.Lock()
			canceled[r.URL.RawQuery] = true
			mu.Unlock()
			return
		}
		writeJSON(w, http.StatusOK, nil)
	}
	_, cancelA, doneA := serve(&g, h, "/v1/home?a")
	_, _, doneB := serve(&g, h, "/v1/home?b")
	wait(t, started, "a or b")
	wait(t, started, "a or b")
	// A third distinct request waits for a slot; its client leaves.
	_, cancelC, doneC := serve(&g, h, "/v1/home?c")
	time.Sleep(20 * time.Millisecond)
	select {
	case q := <-started:
		t.Fatalf("%s ran above the bound", q)
	default:
	}
	cancelC()
	wait(t, doneC, "c leaves")
	// The last waiter of a leaves: its run is canceled.
	cancelA()
	wait(t, doneA, "a leaves")
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		ok := canceled["a"]
		mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a's run was not canceled")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	wait(t, doneB, "b")
	select {
	case q := <-started:
		t.Fatalf("%s ran after its client left", q)
	case <-time.After(20 * time.Millisecond):
	}
}

func TestHeavyPanicAndCancelAll(t *testing.T) {
	var g heavyGroup
	w, _, d := serve(&g, func(http.ResponseWriter, *http.Request) { panic("boom") }, "/v1/summary")
	wait(t, d, "panic answer")
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("panic: code %d", w.Code)
	}
	started := make(chan struct{})
	ended := make(chan struct{})
	_, _, d = serve(&g, func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(ended)
	}, "/v1/sessions")
	wait(t, started, "run")
	g.cancelAll()
	wait(t, ended, "run canceled")
	wait(t, d, "response")
}
