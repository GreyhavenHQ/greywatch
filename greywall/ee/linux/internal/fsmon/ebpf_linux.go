package fsmon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/bpfutil"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
)

type bpfProcMonitor struct {
	objects procmonObjects
	links   []link.Link
	reader  *ringbuf.Reader
	done    chan struct{}
	running bool
}

func openBPFProcMonitor() (*bpfProcMonitor, error) {
	if err := bpfutil.Prepare(); err != nil {
		return nil, err
	}
	p := &bpfProcMonitor{done: make(chan struct{})}
	if err := loadProcmonObjects(&p.objects, nil); err != nil {
		return nil, fmt.Errorf("load process BPF: %w", err)
	}
	for _, tp := range []struct {
		name    string
		program *ebpf.Program
	}{
		{"sched_process_exec", p.objects.GreywatchExec},
		{"sched_process_exit", p.objects.GreywatchExit},
	} {
		l, err := link.Tracepoint("sched", tp.name, tp.program, nil)
		if err != nil {
			p.close()
			return nil, fmt.Errorf("attach %s: %w", tp.name, err)
		}
		p.links = append(p.links, l)
	}
	fork, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sched_process_fork", Program: p.objects.GreywatchFork})
	if err != nil {
		p.close()
		return nil, fmt.Errorf("attach process fork: %w", err)
	}
	p.links = append(p.links, fork)
	p.reader, err = ringbuf.NewReader(p.objects.Events)
	if err != nil {
		p.close()
		return nil, err
	}
	return p, nil
}

func (p *bpfProcMonitor) close() {
	for _, l := range p.links {
		_ = l.Close()
	}
	if p.reader != nil {
		_ = p.reader.Close()
	}
	if p.running {
		<-p.done
	}
	_ = p.objects.Close()
}

// run uses a deadline to check loss even if no more events arrive. A failed
// reader switches to the existing sweep until the monitor is restarted.
func (p *bpfProcMonitor) run(m *Monitor, stop <-chan struct{}) {
	defer close(p.done)
	var lost uint64
	nextCheck := time.Now().Add(time.Second)
	p.reader.SetDeadline(nextCheck)
	for {
		record, err := p.reader.Read()
		if errors.Is(err, os.ErrClosed) {
			return
		}
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			logx.Logf(logx.FS, "eBPF process reader failed, using /proc sweep: %v", err)
			// Its ring also carried the sensitive reads: fanotify's opens
			// are reported locally again.
			m.sensOn.Store(false)
			m.setPhase(Phase{State: "active", Reason: "eBPF process reader failed; using /proc sweep"})
			m.sweepLoop(stop)
			return
		}
		if err == nil {
			// The sensitive-read
			// program writes here too, so a read follows its exec.
			if raw := record.RawSample; len(raw) >= 4 && binary.NativeEndian.Uint32(raw) == sensEventType {
				if sens := m.rt.sens.Load(); sens != nil {
					sens.handleRaw(m, raw)
				}
			} else {
				var ev procmonEvent
				if binary.Read(bytes.NewReader(raw), binary.NativeEndian, &ev) == nil {
					m.handleBPFEvent(ev)
				}
			}
		}
		if time.Now().Before(nextCheck) {
			continue
		}
		var count uint64
		if err := p.objects.Lost.Lookup(uint32(0), &count); err == nil && count != lost {
			logx.Logf(logx.FS, "eBPF process events lost: %d; reconciling /proc", count-lost)
			if count > lost {
				m.statBPFLost.Add(count - lost)
			}
			m.sweep()
			m.seedTree()
			lost = count
		}
		nextCheck = time.Now().Add(time.Second)
		p.reader.SetDeadline(nextCheck)
	}
}

func (m *Monitor) handleBPFEvent(ev procmonEvent) {
	pid := int32(ev.Pid) //nolint:gosec // kernel pid_t
	switch ev.Type {
	case 1:
		m.noteProc(pid, 0, ev.Start, 0, ev.Uid, ev.At)
		m.handleProcEvent(procEvent{what: procEventExec, pid: pid, tgid: pid, at: ev.At, start: ev.Start, uid: ev.Uid})
	case 2:
		m.exitRecorded(pid, ev.Start, ev.At)
		if m.exitHook != nil {
			m.exitHook(pid, ev.Start, ev.At)
		}
	case 3:
		parent := int32(ev.Ppid) //nolint:gosec // kernel pid_t
		m.noteProc(pid, parent, ev.Start, ev.ParentStart, ev.Uid, ev.At)
		m.forkRecorded(pid, parent, ev.Start, ev.ParentStart, ev.Uid, ev.At)
		if m.forkHook != nil {
			m.forkHook(pid, ev.Start, parent, ev.ParentStart, ev.Uid)
		}
	}
}
