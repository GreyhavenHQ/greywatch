package usage

import (
	"testing"
	"time"
)

func TestMeterRates(t *testing.T) {
	t0 := time.Unix(1000, 0)
	var m Meter
	p := m.Rates([]Sample{{Name: "a", PID: 1, CPU: time.Second, Mem: 5, At: t0}})
	if len(p) != 1 || p[0].CPU != nil || p[0].Mem != 5 {
		t.Fatalf("first sample: %+v", p)
	}
	// 0.5 s of CPU in 1 s of wall time: 50 %.
	p = m.Rates([]Sample{{Name: "a", PID: 1, CPU: 1500 * time.Millisecond, Mem: 6, At: t0.Add(time.Second)}})
	if p[0].CPU == nil || *p[0].CPU != 50 || p[0].Mem != 6 {
		t.Fatalf("second sample: %+v", p)
	}
	// Read again at once (a second reader): the last rate, not 0 or a spike.
	p = m.Rates([]Sample{{Name: "a", PID: 1, CPU: 1501 * time.Millisecond, Mem: 6, At: t0.Add(time.Second + time.Millisecond)}})
	if p[0].CPU == nil || *p[0].CPU != 50 {
		t.Fatalf("close sample: %+v", p)
	}
	// A recycled pid (counter went back): no rate.
	p = m.Rates([]Sample{{Name: "a", PID: 1, CPU: 0, At: t0.Add(2 * time.Second)}})
	if p[0].CPU != nil {
		t.Fatalf("counter back: %+v", p)
	}
	// Two cores busy: 200 % of one core.
	p = m.Rates([]Sample{{Name: "a", PID: 1, CPU: 2 * time.Second, At: t0.Add(3 * time.Second)}})
	if p[0].CPU == nil || *p[0].CPU != 200 {
		t.Fatalf("two cores: %+v", p)
	}
}

func TestMeterForgets(t *testing.T) {
	t0 := time.Unix(1000, 0)
	var m Meter
	m.Rates([]Sample{{Name: "old", PID: 1, At: t0}, {Name: "new", PID: 2, At: t0}})
	m.Rates([]Sample{{Name: "new", PID: 2, At: t0.Add(2 * time.Minute)}})
	if _, ok := m.seen[key{"old", 1}]; ok {
		t.Fatal("an exited process is kept")
	}
}

func TestSelf(t *testing.T) {
	s, err := Self("test")
	if err != nil {
		t.Fatal(err)
	}
	if s.PID <= 0 || s.CPU <= 0 || s.Mem == 0 {
		t.Fatalf("self: %+v", s)
	}
	// Burn CPU until the counter grew by 30 ms. The unit is right when that
	// takes about 30 ms of wall time or more (a busy runner gives less CPU
	// per second), never less: mach ticks read as nanoseconds would grow 24
	// times too slowly and hit the limit; a counter in a too small unit
	// would grow faster than the wall clock.
	start := time.Now()
	var s2 Sample
	for {
		s2, err = Self("test")
		if err != nil {
			t.Fatal(err)
		}
		if s2.CPU-s.CPU >= 30*time.Millisecond {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("CPU grew by %v in %v of busy loop", s2.CPU-s.CPU, time.Since(start))
		}
	}
	// One thread: the CPU time cannot pass the wall time (a 10 ms tick of
	// slack for Linux).
	if d, wall := s2.CPU-s.CPU, time.Since(start); d > wall+10*time.Millisecond {
		t.Fatalf("CPU grew by %v in %v of wall time", d, wall)
	}
}
