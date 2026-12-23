package fsmon

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// TestEBPFProcessTree drives only the BPF source. Fanotify, lazy evaluation,
// /proc seeding and the connector cannot make this test pass.
func TestEBPFProcessTree(t *testing.T) {
	if os.Getenv("GREYWATCH_PRIV_TESTS") == "" || os.Geteuid() != 0 {
		t.Skip("set GREYWATCH_PRIV_TESTS=1; requires host PID namespace and tracefs")
	}
	p, err := openBPFProcMonitor()
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	m := New(nil, proc.NewResolver(false))
	// The default profile owns every program.
	l, err := profile.Compile(nil, profile.Options{Home: "/root"})
	if err != nil {
		t.Fatal(err)
	}
	m.SetLocalLayers(func(uint32) *profile.Layer { return l }, l.WantsReads)
	parent := int32(os.Getpid())
	info, err := proc.Stat(int(parent))
	if err != nil {
		t.Fatal(err)
	}
	m.OnExec(parent, engine.Identity{Path: "/test-parent"}, info.StartTime, info.UID)
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	pid := int32(cmd.Process.Pid)
	p.reader.SetDeadline(time.Now().Add(5 * time.Second))
	seen := map[uint32]bool{}
	for !seen[1] || !seen[3] || !seen[2] {
		rec, err := p.reader.Read()
		if err != nil {
			t.Fatalf("read events: %v; seen %v", err, seen)
		}
		var ev procmonEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.NativeEndian, &ev); err != nil {
			t.Fatal(err)
		}
		if int32(ev.Pid) != pid {
			continue
		}
		m.handleBPFEvent(ev)
		seen[ev.Type] = true
		switch ev.Type {
		case 3:
			if int32(ev.Ppid) != parent || !m.Live(pid) {
				t.Fatalf("fork did not inherit: %+v", ev)
			}
		case 1:
			if !m.Live(pid) {
				t.Fatal("exec did not track")
			}
			m.treeMu.Lock()
			pi := m.tree[pid]
			m.treeMu.Unlock()
			if pi.self.Path == "" || pi.self.Path == "/test-parent" || pi.local != profile.DefaultID {
				t.Fatalf("exec kept the inherited image: %+v", pi)
			}
			if err := cmd.Process.Signal(unix.SIGTERM); err != nil {
				t.Fatal(err)
			}
		case 2:
			if m.Live(pid) || !m.Tracked(pid) {
				t.Fatal("exit did not leave a tombstone")
			}
		}
	}
}
