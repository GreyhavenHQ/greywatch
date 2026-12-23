package store

import (
	"reflect"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// Linux keeps the session across an exec: `#!/usr/bin/env node` gives an
// env row, then a node row. The later exec row is the image; the agent
// match sees it, in either arrival order.
func TestMergeExecRowsLaterWins(t *testing.T) {
	t0 := day0()
	env := ProcRow{
		Session: "b:2:1", TS: ms(t0), PID: 2, UID: 501, ParentSession: "b:1:1", Started: true,
		Path: "/usr/bin/env", Args: []string{"/usr/bin/env", "node", "/usr/local/bin/claude"}, Hash: "envhash", Signature: procinfo.SigUnknown,
	}
	node := ProcRow{
		Session: "b:2:1", TS: ms(t0.Add(time.Millisecond)), PID: 2, UID: 501, Started: true,
		Path: "/usr/bin/node", Args: []string{"node", "/usr/local/bin/claude", "--resume"}, Signature: procinfo.SigUnknown,
	}
	want := ProcRow{
		Session: "b:2:1", TS: ms(t0), PID: 2, UID: 501, ParentSession: "b:1:1", Started: true,
		Path: "/usr/bin/node", Args: []string{"node", "/usr/local/bin/claude", "--resume"}, Signature: procinfo.SigUnknown,
	}
	for name, got := range map[string]ProcRow{"env first": mergeProc(env, node), "node first": mergeProc(node, env)} {
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, want)
		}
	}
	for name, order := range map[string][]ProcRow{"env first": {env, node}, "node first": {node, env}} {
		t.Run(name, func(t *testing.T) {
			s := openTest(t, t.TempDir())
			mustWrite(t, s, &Batch{Procs: []ProcRow{proc("b:1:1", "", t0.Add(-time.Second), "/bin/zsh", "zsh")}})
			for _, p := range order {
				mustWrite(t, s, &Batch{Procs: []ProcRow{p}})
			}
			if a, r := tagOf(t, s, day20, "b:2:1"); a != "claude-code" || r != "b:2:1" {
				t.Fatalf("agent %q root %q", a, r)
			}
			ids, err := s.identities([]string{day20}, []string{"b:2:1"})
			if err != nil || ids["b:2:1"].Path != "/usr/bin/node" || ids["b:2:1"].Hash != "" {
				t.Fatalf("stored %+v %v", ids["b:2:1"], err)
			}
		})
	}
}
