//go:build linux

package main

import (
	"time"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/fsmon"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/proc"
	linprocid "github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/procid"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/localsink"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/procid"
)

// processTap identifies the processes whose
// frames reach the stores: each session once per day, into its owner's
// store through the sink's Proc. Frames go through the returned sink.
func processTap(sink *localsink.Sink, ident *proc.Resolver, inScope func(uint32) bool) (*procid.Tap, procid.Sink) {
	tap := linprocid.New(ident, sink.Proc, inScope)
	return tap, procid.Sink{Frames: sink, Tap: tap}
}

// processHooks feeds fsmon's process events to the tap:
// every exec is a row, a fork names the exact parent, an exit ends the
// session. Each hook runs on fsmon's process event loop and only queues.
func processHooks(fsm *fsmon.Monitor, tap *procid.Tap) {
	fsm.SetExecHook(func(pid int32, start uint64) { tap.ExecLater(int(pid), 0, start, "") })
	fsm.SetForkHook(func(pid int32, start uint64, ppid int32, parentStart uint64, uid uint32) {
		tap.Fork(int(pid), start, int(ppid), parentStart, uid)
	})
	fsm.SetExitHook(func(pid int32, start, at uint64) { tap.Exit(int(pid), start, bootToWall(at, time.Now(), bootNow)) })
}

// bootNow is CLOCK_BOOTTIME in ns (the clock of eBPF's bpf_ktime_get_boot_ns).
func bootNow() (uint64, bool) {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return 0, false
	}
	return uint64(ts.Nano()), true //nolint:gosec // boot time is positive
}

// bootToWall converts an event's CLOCK_BOOTTIME ns to unix ms: now minus
// the event's age. 0 (no time), a time ahead of the clock or an unreadable
// clock: now.
func bootToWall(at uint64, now time.Time, boot func() (uint64, bool)) int64 {
	ms := now.UnixMilli()
	if at == 0 {
		return ms
	}
	b, ok := boot()
	if !ok || at > b {
		return ms
	}
	return ms - int64((b-at)/uint64(time.Millisecond)) //nolint:gosec // an age in ms fits
}
