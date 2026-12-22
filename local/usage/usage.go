// Package usage measures the CPU and memory of Greywatch's own processes,
// for the app's sidebar. A Sample holds the cumulative CPU
// time; a Meter turns two samples of a process into a CPU rate.
package usage

import (
	"sync"
	"time"
)

// Sample is one reading of one process.
type Sample struct {
	// Name names the part ("Greywatch", "Network extension").
	Name string
	PID  int
	// CPU is the process's CPU time (user and system) since it started.
	CPU time.Duration
	// Mem is the process's memory in bytes: the physical footprint on
	// macOS (Activity Monitor's Memory), the resident set on Linux.
	Mem uint64
	// At is when the sample was taken.
	At time.Time
}

// ProcUsage is one process on the wire (usage.get).
type ProcUsage struct {
	Name string `json:"name"`
	PID  int    `json:"pid"`
	// CPU is the percent of one core over the last interval; absent until
	// the process has two samples.
	CPU *float64 `json:"cpu,omitempty"`
	Mem uint64   `json:"mem"`
}

// minInterval: a sample closer than this to the last one keeps the last
// rate (two readers at once, or an extension's report read twice).
const minInterval = 200 * time.Millisecond

// forget drops a process not sampled for this long (it exited).
const forget = time.Minute

type state struct {
	last Sample
	rate *float64
}

// Meter keeps the last sample of each process. Safe for concurrent use.
type Meter struct {
	mu   sync.Mutex
	seen map[key]*state
}

type key struct {
	name string
	pid  int
}

// Rates turns samples into ProcUsages, in the order of samples.
func (m *Meter) Rates(samples []Sample) []ProcUsage {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = map[key]*state{}
	}
	out := make([]ProcUsage, 0, len(samples))
	var newest time.Time
	for _, s := range samples {
		if s.At.After(newest) {
			newest = s.At
		}
		k := key{s.Name, s.PID}
		st := m.seen[k]
		switch {
		case st == nil:
			st = &state{last: s}
			m.seen[k] = st
		case s.At.Sub(st.last.At) >= minInterval:
			st.rate = rate(st.last, s)
			st.last = s
		}
		out = append(out, ProcUsage{Name: s.Name, PID: s.PID, CPU: st.rate, Mem: s.Mem})
	}
	for k, st := range m.seen {
		if newest.Sub(st.last.At) > forget {
			delete(m.seen, k)
		}
	}
	return out
}

// rate is the CPU of b since a, in percent of one core; nil when the
// counter went back (a new process with a recycled pid).
func rate(a, b Sample) *float64 {
	wall := b.At.Sub(a.At)
	if wall <= 0 || b.CPU < a.CPU {
		return nil
	}
	r := float64(b.CPU-a.CPU) / float64(wall) * 100
	return &r
}
