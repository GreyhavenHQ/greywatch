package api

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// App tickets. Only the app may start a run with
// trigger app: such runs are the app's chat turns, and their text goes
// into later follow-ups. The helper is started by the app, but also by a
// terminal agent or an MCP client, and it used to take the trigger from its
// stdin. Now the app gets a one-time ticket from an app-only route
// (ai.app_ticket; the AI gate refuses it to the helper) and passes it to
// the helper with the request; ai.runs.create accepts trigger app only with
// a ticket it issued, not used and not older than appTicketTTL.
//
// On macOS the API serves only the signed Greywatch programs, and the
// helper always marks its requests as AI, so only the desktop app gets a
// ticket. On Linux the API knows the caller's user, not its
// program: a process of the same user can call the app-only routes.

const (
	// appTicketTTL: the app asks for the ticket right before it starts the
	// helper, which creates the run at once.
	appTicketTTL = 2 * time.Minute
	// maxAppTickets bounds the tickets not yet used; the oldest goes first.
	maxAppTickets = 16
)

type appTickets struct {
	mu sync.Mutex
	m  map[string]time.Time // ticket -> issued
}

// issue makes a new ticket.
func (a *appTickets) issue(now time.Time) (string, error) {
	t, err := randomToken()
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil {
		a.m = map[string]time.Time{}
	}
	a.expire(now)
	for len(a.m) >= maxAppTickets {
		var oldest string
		var at time.Time
		for k, v := range a.m {
			if oldest == "" || v.Before(at) {
				oldest, at = k, v
			}
		}
		delete(a.m, oldest)
	}
	a.m[t] = now
	return t, nil
}

// use reports whether t is a ticket issued, not used and not expired, and
// uses it up.
func (a *appTickets) use(t string, now time.Time) bool {
	if t == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expire(now)
	if _, ok := a.m[t]; !ok {
		return false
	}
	delete(a.m, t)
	return true
}

func (a *appTickets) expire(now time.Time) {
	for k, v := range a.m {
		if now.Sub(v) > appTicketTTL {
			delete(a.m, k)
		}
	}
}

// randomToken is 32 random bytes in hex.
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
