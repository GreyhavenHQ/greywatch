package attrib

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/bpfutil"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
)

// New selects a resolver. Forced ebpf mode fails startup if it cannot attach;
// auto falls back on load failure and on individual map misses.
func New(mode string) (Resolver, error) {
	switch mode {
	case "sockdiag":
		return NewSockDiag(), nil
	case "", "auto", "ebpf":
		r, err := NewEBPF(mode != "ebpf")
		if err == nil {
			return r, nil
		}
		if mode == "ebpf" {
			return nil, err
		}
		logx.Logf(logx.Core, "eBPF attribution unavailable, using sockdiag: %v", err)
		return NewSockDiag(), nil
	default:
		return nil, fmt.Errorf("unknown attribution backend %q", mode)
	}
}

// EBPF resolves connect-time tuples from kernel maps. Close after callers stop.
type EBPF struct {
	objects  attribObjects
	links    []link.Link
	fallback *SockDiag
	once     sync.Once
	closeErr error
}

// NewEBPF attaches the attribution object to cgroup v2. fallback enables
// sock_diag for sockets predating attachment or outside the covered cgroup.
func NewEBPF(fallback bool) (*EBPF, error) {
	if err := bpfutil.Prepare(); err != nil {
		return nil, fmt.Errorf("eBPF memlock: %w", err)
	}
	path, err := cgroupRoot()
	if err != nil {
		return nil, err
	}
	r := &EBPF{}
	if err := loadAttribObjects(&r.objects, nil); err != nil {
		return nil, fmt.Errorf("load attribution BPF: %w", err)
	}
	// Observe exec before any connect owner is recorded.
	for _, hook := range []struct {
		name    string
		program *ebpf.Program
	}{
		{"sched_process_exec", r.objects.GreywatchExec},
		{"sched_process_exit", r.objects.GreywatchExit},
	} {
		l, err := link.Tracepoint("sched", hook.name, hook.program, nil)
		if err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("attach %s: %w", hook.name, err)
		}
		r.links = append(r.links, l)
	}
	// Attach sock_ops first so new connects cannot leave an owner without
	// the tuple hook. All links are closed if any attachment fails.
	for _, a := range []struct {
		program *ebpf.Program
		kind    ebpf.AttachType
	}{
		{r.objects.GreywatchSockops, ebpf.AttachCGroupSockOps},
		{r.objects.GreywatchConnect4, ebpf.AttachCGroupInet4Connect},
		{r.objects.GreywatchConnect6, ebpf.AttachCGroupInet6Connect},
		{r.objects.GreywatchSendmsg4, ebpf.AttachCGroupUDP4Sendmsg},
		{r.objects.GreywatchSendmsg6, ebpf.AttachCGroupUDP6Sendmsg},
	} {
		l, err := link.AttachCgroup(link.CgroupOptions{Path: path, Attach: a.kind, Program: a.program})
		if err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("attach attribution BPF (%s): %w", a.kind, err)
		}
		r.links = append(r.links, l)
	}
	if fallback {
		r.fallback = NewSockDiag()
	}
	return r, nil
}

func cgroupRoot() (string, error) {
	for _, path := range []string{"/sys/fs/cgroup", "/sys/fs/cgroup/unified"} {
		var st unix.Statfs_t
		if err := unix.Statfs(path, &st); err == nil && st.Type == unix.CGROUP2_SUPER_MAGIC {
			return path, nil
		}
	}
	return "", errors.New("eBPF attribution requires a cgroup v2 mount")
}

func (r *EBPF) Name() string { return "ebpf" }

func (r *EBPF) Close() error {
	r.once.Do(func() {
		for i := len(r.links) - 1; i >= 0; i-- {
			r.closeErr = errors.Join(r.closeErr, r.links[i].Close())
		}
		r.closeErr = errors.Join(r.closeErr, r.objects.Close())
	})
	return r.closeErr
}

func (r *EBPF) Lookup(src, dst netip.AddrPort) (Result, bool) {
	start := time.Now()
	v, err := r.lookup(src, dst)
	if err == nil && v.Pid != 0 {
		return r.recorded(v, start)
	}
	if r.fallback != nil {
		res, ok := r.fallback.Lookup(src, dst)
		res.Elapsed = time.Since(start)
		return res, ok
	}
	return Result{Elapsed: time.Since(start)}, false
}

// recorded validates an owner read from a map against the live process.
func (r *EBPF) recorded(v attribVal, start time.Time) (Result, bool) {
	info, err := proc.Stat(int(v.Pid))
	// /proc starttime uses USER_HZ=100 on amd64/arm64. Compare against
	// BOOTTIME, including suspend, to reject a reused PID from a stale map.
	if err == nil && info.StartTime <= v.Ktime/10_000_000 {
		valid := func() bool {
			var epoch uint64
			current, err := proc.Stat(info.PID)
			return err == nil && current.StartTime == info.StartTime &&
				r.objects.ExecEpochs.Lookup(v.Pid, &epoch) == nil && epoch == v.Epoch
		}
		if valid() {
			return Result{PID: info.PID, UID: info.UID, Elapsed: time.Since(start), StillValid: valid}, true
		}
	}
	// A recorded but stale owner must not be resurrected by sockdiag.
	return Result{Elapsed: time.Since(start)}, false
}

// LookupUDP implements UDPResolver. sock_diag finds the flow's socket and
// its cookie; the connect and sendmsg hooks recorded the process by that
// cookie. A socket they did not see (it predates the attachment and has not
// sent since, or it is outside the covered cgroup) goes to the /proc scan
// when the fallback is on.
func (r *EBPF) LookupUDP(src, dst netip.AddrPort) (Result, bool) {
	start := time.Now()
	sk, err := QueryUDPSocket(src, dst)
	if err != nil || sk.Inode == 0 {
		return Result{Elapsed: time.Since(start)}, false
	}
	var v attribVal
	if err := r.objects.UdpOwners.Lookup(&sk.Cookie, &v); err == nil && v.Pid != 0 {
		res, ok := r.recorded(v, start)
		res.Inode = sk.Inode
		return res, ok
	}
	if r.fallback != nil {
		res, ok := r.fallback.owner(sk, start)
		res.Elapsed = time.Since(start)
		return res, ok
	}
	return Result{Inode: sk.Inode, Elapsed: time.Since(start)}, false
}

func (r *EBPF) lookup(src, dst netip.AddrPort) (attribVal, error) {
	var v attribVal
	s, d := src.Addr().Unmap(), dst.Addr().Unmap()
	if !s.IsValid() || !d.IsValid() || s.Is4() != d.Is4() {
		return v, errors.New("invalid attribution tuple")
	}
	if d.Is4() {
		k := attribKey4{Saddr: s.As4(), Daddr: d.As4(), Sport: src.Port(), Dport: dst.Port()}
		err := r.objects.Flows4.Lookup(&k, &v)
		if !errors.Is(err, ebpf.ErrKeyNotExist) {
			return v, err
		}
		// An AF_INET6 client can connect to an IPv4-mapped destination.
		// originalDst and RemoteAddr unmap it, but sock_ops stores it in flows6.
	}
	k := attribKey6{Saddr: s.As16(), Daddr: d.As16(), Sport: src.Port(), Dport: dst.Port()}
	err := r.objects.Flows6.Lookup(&k, &v)
	return v, err
}
