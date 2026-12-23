package store

import (
	"errors"
	"testing"
	"time"
)

// Identity finds a session's row on the newest day or a day before it.
func TestIdentity(t *testing.T) {
	s := openTest(t, t.TempDir())
	t0 := day0()
	old := proc("b:1:1", "", t0, "/bin/old")
	old.SigningID, old.TeamID = "com.x.old", "TEAM"
	mustWrite(t, s, &Batch{Procs: []ProcRow{old, proc("b:2:1", "", t0.Add(48*time.Hour), "/bin/new")}})
	if id, err := s.Identity("b:1:1"); err != nil || id.Path != "/bin/old" || id.SigningID != "com.x.old" || id.TeamID != "TEAM" || id.PID != 1 {
		t.Fatalf("old: %+v %v", id, err)
	}
	if id, err := s.Identity("b:2:1"); err != nil || id.Path != "/bin/new" {
		t.Fatalf("new: %+v %v", id, err)
	}
	for _, bad := range []string{"", "b:9:1"} {
		if _, err := s.Identity(bad); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}
