package fsmon

import "testing"

func TestRenameIntoMonitorPath(t *testing.T) {
	m, s := newMon(t, oneProfile, testHome)
	m.OnExec(100, claudeID, 7, testUID)
	m.OnFsEvent(100, "rename", "/tmp/source", "/home/dev/repo/target", "", false, 1000)
	f := s.drain()
	if len(f) != 1 || f[0].Payload.TargetPath != "/home/dev/repo/target" {
		t.Fatalf("frames %+v", f)
	}
}

func TestQueuedForkMetadata(t *testing.T) {
	m, _ := newMon(t, oneProfile, testHome)
	m.OnExec(100, claudeID, 7, testUID)
	m.forkRecorded(101, 100, 8, 7, testUID, 100)
	m.exitRecorded(101, 8, 300)
	m.forkRecorded(102, 101, 9, 8, testUID, 200)
	if !m.Live(102) {
		t.Fatal("queued child lost after parent exit")
	}
	m.forkRecorded(103, 101, 10, 8, testUID, 400)
	if m.Tracked(103) {
		t.Fatal("inherited after recorded parent death")
	}
	m.forkRecorded(104, 100, 11, 99, testUID, 500)
	if m.Tracked(104) {
		t.Fatal("inherited from wrong parent incarnation")
	}
}
