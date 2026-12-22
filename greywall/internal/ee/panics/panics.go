// Package panics logs the panics the capture recovers. Each goroutine that
// parses bytes a monitored process or a server chooses recovers a panic so
// one bad input ends one flow, not the root or SYSTEM process that serves
// every user. recover() must be
// called in the deferred function itself; Log only reports.
package panics

import (
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
)

// maxSites bounds the per-site counters; past it, new sites share one.
const maxSites = 1024

var (
	count atomic.Uint64
	out   atomic.Pointer[func(line string)]

	sitesMu sync.Mutex
	sites   = map[string]uint64{}
)

// SetOutput sends the panic lines to fn instead of logx (macOS: the host's
// log callback, since the core does not route logx). nil restores logx.
func SetOutput(fn func(line string)) {
	if fn == nil {
		out.Store(nil)
		return
	}
	out.Store(&fn)
}

// Log reports the recovered panic p of subject ("flow 3", "udp flow 7")
// and what was done about it ("flow closed"). Call it in the deferred
// function that recovered, so the stack still shows where p came from.
func Log(subject, outcome string, p any) {
	LogStack(subject, outcome, p, debug.Stack())
}

// LogStack is Log with the stack taken where the panic was recovered (a
// helper that recovers and returns, as keylog.Collector.Safe). The stack is
// logged for the first three panics of each site (the function that
// panicked) and then one in 1000 of that site: input that a process can
// repeat does not flood the log, and a new bug still shows its stack
// (one global count hid the stack of a second bug).
func LogStack(subject, outcome string, p any, stack []byte) {
	n := count.Add(1)
	line := fmt.Sprintf("%s: panic %d, %s: %v", subject, n, outcome, p)
	if s := siteCount(Site(stack)); s <= 3 || s%1000 == 0 {
		line += "\n" + string(stack)
	}
	if fn := out.Load(); fn != nil {
		(*fn)(line)
		return
	}
	logx.Logf(logx.Core, "%s", line)
}

func siteCount(site string) uint64 {
	sitesMu.Lock()
	defer sitesMu.Unlock()
	if _, ok := sites[site]; !ok && len(sites) >= maxSites {
		site = "(other)"
	}
	sites[site]++
	return sites[site]
}

// Site is the function that panicked and its line, read from a stack taken
// during or right after the panic ("" when the stack shows no panic): the
// first frame after the panic call that is not in the runtime (an index
// error panics through runtime.goPanicIndex).
func Site(stack []byte) string {
	lines := strings.Split(string(stack), "\n")
	seen := false
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if strings.HasPrefix(l, "\t") || l == "" {
			continue
		}
		if !seen {
			seen = strings.HasPrefix(l, "panic(")
			continue
		}
		if strings.HasPrefix(l, "runtime.") {
			continue
		}
		fn := l
		if j := strings.LastIndex(fn, "("); j > 0 {
			fn = fn[:j]
		}
		if i+1 < len(lines) {
			at := strings.TrimSpace(lines[i+1])
			if j := strings.LastIndex(at, " +0x"); j > 0 {
				at = at[:j]
			}
			return fn + " " + at
		}
		return fn
	}
	return ""
}

// Count is the number of panics recovered so far.
func Count() uint64 { return count.Load() }
