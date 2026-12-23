package writer

import (
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// An exit record passes the writer unchanged and lands in proc_exits: the
// session shows as ended and its identity row keeps its arguments.
func TestProcExitRecord(t *testing.T) {
	st, w := setup(t, Options{NoDissect: true})
	stop := run(w)
	w.Proc(procinfo.Info{Session: "b:1:1", TS: t0.UnixMilli(), PID: 1, UID: 501, Path: "/usr/local/bin/claude", Args: []string{"claude", "-p"}, Started: true})
	w.Proc(procinfo.Exit("b:1:1", 501, 1, t0.Add(time.Minute).UnixMilli()))
	stop()
	rows, _, _, err := st.Sessions(store.SessionQuery{})
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	r := rows[0]
	if r.State != store.StateEnded || r.Ended != t0.Add(time.Minute).UnixMilli() || strings.Join(r.Args, " ") != "claude -p" {
		t.Fatalf("%+v", r)
	}
}

// With Alive, the writer stores an inferred exit for an agent process the
// host reports gone that has no exit record (the capture lost it).
func TestInfersLostExits(t *testing.T) {
	now := t0.Add(time.Hour)
	st, w := setup(t, Options{
		NoDissect: true, Now: func() time.Time { return now },
		Alive:      func(string) (bool, bool) { return false, true },
		InferDelay: 50 * time.Millisecond, InferInterval: 100 * time.Millisecond,
	})
	stop := run(w)
	w.Proc(procinfo.Info{Session: "b:1:1", TS: t0.UnixMilli(), PID: 1, UID: 501, Path: "/usr/local/bin/claude", Args: []string{"claude"}, Started: true})
	deadline := time.Now().Add(10 * time.Second)
	var r store.SessionRow
	for time.Now().Before(deadline) {
		rows, _, _, err := st.Sessions(store.SessionQuery{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 1 && rows[0].Ended != 0 {
			r = rows[0]
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	if r.State != store.StateEnded || r.Ended != t0.UnixMilli() || !r.EndedInferred {
		t.Fatalf("%+v", r)
	}
}
