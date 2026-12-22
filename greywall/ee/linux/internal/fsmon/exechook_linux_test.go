package fsmon

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/proc"
)

// With the real eBPF source, the fork hook
// reports the /proc start times of child and parent and the exit hook a
// CLOCK_BOOTTIME time.
func TestEBPFHooks(t *testing.T) {
	if os.Getenv("GREYWATCH_PRIV_TESTS") == "" || os.Geteuid() != 0 {
		t.Skip("set GREYWATCH_PRIV_TESTS=1; requires host PID namespace and tracefs")
	}
	p, err := openBPFProcMonitor()
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	m := New(nil, proc.NewResolver(false))
	type fork struct {
		start, pstart uint64
		ppid          int32
		uid           uint32
	}
	var forks []fork
	var exitStart, exitAt uint64
	m.SetForkHook(func(_ int32, start uint64, ppid int32, pstart uint64, uid uint32) {
		forks = append(forks, fork{start, pstart, ppid, uid})
	})
	m.SetExitHook(func(_ int32, start, at uint64) { exitStart, exitAt = start, at })
	self, err := proc.Stat(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sleep", "0.2")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := int32(cmd.Process.Pid) //nolint:gosec // pid
	child, err := proc.StatIdentity(int(pid))
	if err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	p.reader.SetDeadline(time.Now().Add(5 * time.Second))
	for exitAt == 0 {
		rec, err := p.reader.Read()
		if err != nil {
			t.Fatalf("read events: %v", err)
		}
		var ev procmonEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.NativeEndian, &ev); err != nil {
			t.Fatal(err)
		}
		if int32(ev.Pid) == pid { //nolint:gosec // pid
			m.handleBPFEvent(ev)
		}
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		t.Fatal(err)
	}
	if len(forks) != 1 || forks[0] != (fork{child.StartTime, self.StartTime, int32(os.Getpid()), self.UID}) { //nolint:gosec // pid
		t.Fatalf("forks %+v, child start %d, self %+v", forks, child.StartTime, self)
	}
	if age := time.Duration(uint64(ts.Nano()) - exitAt); exitStart != child.StartTime || age < 0 || age > 5*time.Second { //nolint:gosec // boot ns
		t.Fatalf("exit start %d at %d (now %d)", exitStart, exitAt, ts.Nano())
	}
}

// The exec hook sees process execs, not
// thread execs, with the reported start time.
func TestExecHook(t *testing.T) {
	m := New(NopSink{}, nil)
	type call struct {
		pid   int32
		start uint64
	}
	var got []call
	m.SetExecHook(func(pid int32, start uint64) { got = append(got, call{pid, start}) })
	m.handleProcEvent(procEvent{what: procEventExec, pid: 7, tgid: 7, start: 99})
	m.handleProcEvent(procEvent{what: procEventExec, pid: 8, tgid: 7, start: 99})  // a thread
	m.handleProcEvent(procEvent{what: procEventExec, pid: 1 << 30, tgid: 1 << 30}) // connector: no start
	if len(got) != 2 || got[0] != (call{7, 99}) || got[1] != (call{1 << 30, 0}) {
		t.Fatalf("hook calls %+v", got)
	}
}

// The fork and exit hooks see eBPF's
// starts, parent start, uid and boot-time ns; the connector's exit has
// neither start nor time.
func TestForkExitHooks(t *testing.T) {
	m := New(NopSink{}, nil)
	type fork struct {
		pid    int32
		start  uint64
		ppid   int32
		pstart uint64
		uid    uint32
	}
	type exit struct {
		pid       int32
		start, at uint64
	}
	var forks []fork
	var exits []exit
	m.SetForkHook(func(pid int32, start uint64, ppid int32, pstart uint64, uid uint32) {
		forks = append(forks, fork{pid, start, ppid, pstart, uid})
	})
	m.SetExitHook(func(pid int32, start, at uint64) { exits = append(exits, exit{pid, start, at}) })
	m.handleBPFEvent(procmonEvent{Type: 3, Pid: 11, Ppid: 10, Uid: 1000, Start: 50, ParentStart: 40, At: 7})
	m.handleBPFEvent(procmonEvent{Type: 2, Pid: 11, Start: 50, At: 9})
	m.handleProcEvent(procEvent{what: procEventExit, pid: 1 << 30, tgid: 1 << 30, at: 123})
	if len(forks) != 1 || forks[0] != (fork{11, 50, 10, 40, 1000}) {
		t.Fatalf("forks %+v", forks)
	}
	if len(exits) != 2 || exits[0] != (exit{11, 50, 9}) || exits[1] != (exit{1 << 30, 0, 0}) {
		t.Fatalf("exits %+v", exits)
	}
}
