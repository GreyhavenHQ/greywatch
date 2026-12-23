//go:build linux

// fsbench runs the Linux fs monitor with the local layer, as greywatchd does,
// and nothing else: no nftables, no CA. It measures
// what file monitoring costs: run it as root, run a workload as a user in
// scope, then stop it (SIGINT/SIGTERM); it prints its counters and its own
// CPU and memory use as one JSON line. See testing/fs-bench.sh.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/pprof"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/fsmon"
	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/host"
	"github.com/GreyhavenHQ/greywatch/internal/local/writer"
)

type sink struct {
	users  *host.Users
	frames atomic.Uint64
	local  atomic.Uint64
}

func (s *sink) FsEvent(f endpointwire.FsEventFrame) {
	s.frames.Add(1)
	if f.Local == nil || f.Local.UID == 0 {
		return
	}
	s.local.Add(1)
	if s.users == nil {
		return
	}
	if u := s.users.Get(f.Local.UID); u != nil {
		u.Writer.Fs(f)
	}
}

type result struct {
	Mode        string       `json:"mode"`
	Seconds     float64      `json:"seconds"`
	CPUUserMs   int64        `json:"cpu_user_ms"`
	CPUSysMs    int64        `json:"cpu_sys_ms"`
	MaxRSSKB    int64        `json:"max_rss_kb"`
	Frames      uint64       `json:"frames"`
	LocalFrames uint64       `json:"local_frames"`
	Writer      writer.Stats `json:"writer"`
	StoreBytes  int64        `json:"store_bytes"`
	Fs          fsmon.Stats  `json:"fs"`
}

func main() {
	state := flag.String("state", "/var/tmp/fsbench", "store folder (emptied at start)")
	store := flag.Bool("store", true, "write local frames to per-user stores (false: count only)")
	uidMin := flag.Uint("uid-min", host.DefaultUIDMin, "lowest uid in scope")
	cpuProfile := flag.String("cpuprofile", "", "write a CPU profile of the run to this file")
	raw := flag.Bool("raw", false, "only a fanotify group with fsmon's marks on /, events read and dropped (the kernel's share of the cost)")
	flag.Parse()
	if *raw {
		if err := runRaw(); err != nil {
			fmt.Fprintln(os.Stderr, "fsbench:", err)
			os.Exit(1)
		}
		return
	}
	if *cpuProfile != "" {
		f, err := os.Create(*cpuProfile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fsbench:", err)
			os.Exit(1)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			fmt.Fprintln(os.Stderr, "fsbench:", err)
			os.Exit(1)
		}
		defer func() { pprof.StopCPUProfile(); _ = f.Close() }()
	}
	if err := run(*state, *store, uint32(*uidMin)); err != nil { //nolint:gosec // uid fits
		fmt.Fprintln(os.Stderr, "fsbench:", err)
		pprof.StopCPUProfile()
		os.Exit(1)
	}
}

func run(state string, store bool, uidMin uint32) error {
	if err := os.RemoveAll(state); err != nil {
		return err
	}
	inScope := host.HumanUsers(uidMin, host.DefaultUIDMax)
	s := &sink{}
	var users *host.Users
	if store {
		var err error
		if users, err = host.New(host.Options{BaseDir: filepath.Join(state, "users"), InScope: inScope}); err != nil {
			return err
		}
		s.users = users
	}
	layers := &host.Layers{BaseDir: filepath.Join(state, "users"), InScope: inScope}
	m := fsmon.New(s, proc.NewResolver(false))
	m.SetLocalLayers(layers.Get, layers.AnyWantsReads)
	layers.SetOnChange(m.UpdateSubscriptions)
	start := time.Now()
	if err := m.Start(fsmon.Options{}); err != nil {
		return err
	}
	mode := map[bool]string{true: "store", false: "count"}[store]
	fmt.Fprintf(os.Stderr, "fsbench: ready (%s)\n", mode)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	m.Stop()
	r := result{Mode: mode, Seconds: time.Since(start).Seconds(), Frames: s.frames.Load(), LocalFrames: s.local.Load(), Fs: m.Stats()}
	if users != nil {
		for _, uid := range users.Opened() {
			if u := users.Get(uid); u != nil {
				w := u.Writer.Stats()
				r.Writer.Written += w.Written
				r.Writer.Dropped += w.Dropped
				r.Writer.Failed += w.Failed
				r.Writer.Batches += w.Batches
			}
		}
		users.Close() // flushes; then the store size is final
		r.StoreBytes = dirBytes(filepath.Join(state, "users"))
	}
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err == nil {
		r.CPUUserMs = ru.Utime.Sec*1000 + int64(ru.Utime.Usec)/1000
		r.CPUSysMs = ru.Stime.Sec*1000 + int64(ru.Stime.Usec)/1000
		r.MaxRSSKB = ru.Maxrss
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}

func dirBytes(dir string) int64 {
	var n int64
	_ = filepath.Walk(dir, func(_ string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			n += fi.Size()
		}
		return nil
	})
	return n
}

// runRaw marks / as fsmon does with no optional events (FID mode, the base
// mask) and reads and drops every event: what the kernel's fanotify path
// costs a workload, with almost no user-space work.
func runRaw() error {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_REPORT_DFID_NAME, unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	if err != nil {
		return err
	}
	mask := uint64(unix.FAN_OPEN_EXEC | unix.FAN_CLOSE_WRITE | unix.FAN_CREATE | unix.FAN_DELETE | unix.FAN_ATTRIB | unix.FAN_ONDIR | unix.FAN_RENAME)
	if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, mask, unix.AT_FDCWD, "/"); err != nil {
		return err
	}
	var events, bytes atomic.Uint64
	types := []struct {
		name string
		bit  uint64
		n    atomic.Uint64
	}{
		{name: "create", bit: unix.FAN_CREATE}, {name: "close_write", bit: unix.FAN_CLOSE_WRITE},
		{name: "attrib", bit: unix.FAN_ATTRIB}, {name: "delete", bit: unix.FAN_DELETE},
		{name: "rename", bit: unix.FAN_RENAME}, {name: "open_exec", bit: unix.FAN_OPEN_EXEC},
	}
	go func() {
		buf := make([]byte, 256<<10)
		for {
			n, err := unix.Read(fd, buf)
			if err != nil {
				if err == unix.EINTR {
					continue
				}
				return
			}
			bytes.Add(uint64(n)) //nolint:gosec // n >= 0
			for b := buf[:n]; len(b) >= 24; {
				l := int(*(*uint32)(unsafe.Pointer(&b[0]))) //nolint:gosec // fanotify_event_metadata.event_len
				if l < 24 || l > len(b) {
					break
				}
				events.Add(1)
				mask := *(*uint64)(unsafe.Pointer(&b[8])) //nolint:gosec // fanotify_event_metadata.mask
				for i := range types {
					if mask&types[i].bit != 0 {
						types[i].n.Add(1)
					}
				}
				b = b[l:]
			}
		}
	}()
	start := time.Now()
	fmt.Fprintln(os.Stderr, "fsbench: ready (raw)")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	byType := map[string]uint64{}
	for i := range types {
		byType[types[i].name] = types[i].n.Load()
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"mode": "raw", "by_type": byType, "seconds": time.Since(start).Seconds(), "local_frames": events.Load(), "bytes": bytes.Load(),
		"cpu_user_ms": ru.Utime.Sec*1000 + int64(ru.Utime.Usec)/1000, "cpu_sys_ms": ru.Stime.Sec*1000 + int64(ru.Stime.Usec)/1000,
		"max_rss_kb": ru.Maxrss,
	})
}
