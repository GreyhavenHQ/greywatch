// Package netcap is the transparent-proxy data path of the Linux
// daemon: the platform redirects locally originated
// TCP to a loopback listener (Linux: nftables, linux/internal/netcap), and
// each accepted connection is attributed to its process, sniffed for its
// destination name, decided by its owner's local layer (observe / MITM /
// deny) and relayed. It is the port of the macOS libgreywatchcore
// (darwin/core) onto real sockets; only the OS plumbing differs, and it
// comes in through Platform, Processes, attribution.Resolver and Hint.
package netcap

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/attribution"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/logx"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/mitm"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

// Options configures a Capture.
type Options struct {
	ProxyPort int
	// InterceptPorts and ExcludeCIDRs narrow redirection; the platform
	// applies them.
	InterceptPorts []int
	ExcludeCIDRs   []string
	BypassPath     string
	LogData        bool
	// ConfigureEngine adjusts the engine configuration before the engine is
	// built (for example the forged leaves' CRL distribution point).
	ConfigureEngine func(*engine.Config)
	// Dialer opens upstream connections (the engine's); nil means a plain
	// dialer. Linux marks the sockets so its own redirect skips them.
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)
	// NoUDP keeps the platform from diverting UDP (QUIC): only TCP is
	// captured. The platform applies it (Linux).
	NoUDP bool
	// UDPSocketControl prepares each UDP socket the capture opens to a
	// server (a relayed flow's upstream); nil means none. Linux marks the sockets so its own UDP diversion skips them.
	UDPSocketControl func(network, address string, c syscall.RawConn) error
	// AttributionName overrides the resolver's name in status output (when the
	// platform tries another source before the resolver).
	AttributionName string
	// MaxFlows bounds the TCP flows open at once (0: DefaultMaxFlows). A
	// connection above it is closed at once and counted (State.Refused).
	MaxFlows int
	// MaxFlowsPerUser bounds one uid's TCP flows once the owner is known
	// (0: DefaultMaxFlowsPerUser). Above it the flow is closed and counted.
	MaxFlowsPerUser int
	// HalfCloseIdle bounds the silence of a relayed flow's direction that is
	// still open after the other one ended (0: DefaultHalfCloseIdle).
	HalfCloseIdle time.Duration
	// IdentityWait bounds how long the MITM gate (and a closing flow) waits
	// for attribution; 0 means DefaultIdentityWait. Per capture, so a test
	// can change it without racing other captures' flows.
	IdentityWait time.Duration
}

// DefaultHalfCloseIdle is the default Options.HalfCloseIdle. A peer that
// neither sends nor closes after the other side's half-close then ends the
// flow. Before, such a flow stayed until the daemon stopped, so a local
// process and a server that never answers could pin flows without bound.
// Each read restarts the time, so a slow answer
// that keeps sending is not cut. Longer than Linux's FIN_WAIT_2 timeout
// (60 s).
const DefaultHalfCloseIdle = 2 * time.Minute

// DefaultMaxFlows is the default Options.MaxFlows. Each flow holds two
// sockets, two goroutines and two 64 KiB pump buffers, so 16384 flows are
// about 32k descriptors (greywatchd.service LimitNOFILE=65536) and 2 GiB of
// buffers. Without a bound, a local process and a server that never answers
// could pin flows until the daemon could accept no connection, for every
// user. A normal desktop has hundreds.
const DefaultMaxFlows = 16384

// DefaultMaxFlowsPerUser is the default Options.MaxFlowsPerUser: a quarter
// of DefaultMaxFlows, so one user's idle connections cannot fill the global
// limit and refuse the other users' connections. Flows whose owner is not
// known share one more bucket of this size (unknownOwner). The limits are
// sized for descriptors: at them, one user's flows hold about 512 MiB of
// pump buffers and all flows about 2 GiB. A memory
// bound is the unit's job (MemoryMax).
const DefaultMaxFlowsPerUser = 4096

// DefaultIdentityWait is the default Options.IdentityWait.
const DefaultIdentityWait = 250 * time.Millisecond

// Platform is the OS plumbing: listeners, redirection and its watchdog.
type Platform interface {
	// Start binds the listeners and installs redirection; accepted
	// connections go to Capture.Serve. A watchdog it starts stops when
	// Capture.Stopping is closed.
	Start(c *Capture) error
	// Stop removes redirection (connections then flow directly) and closes
	// the listeners. Called once, after Stopping is closed.
	Stop()
}

// Processes validates and identifies the process a flow is attributed to.
type Processes interface {
	// Stat returns pid's start time (the platform's units); an error means
	// it has exited.
	Stat(pid int) (start uint64, err error)
	// SessionID is the stable id of the process instance (pid + start).
	SessionID(pid int, start uint64) string
	// StartedAfter reports whether a process with this start time was
	// created after t: a pid resolved after the fact that started after the
	// flow was accepted is a reused pid, not the connection's owner. Return
	// false when the platform can't tell.
	StartedAfter(start uint64, t time.Time) bool
	// Resolve returns pid's identity; valid is false when it can't be
	// trusted.
	Resolve(pid int) (id engine.Identity, valid bool)
}

// UIDs is an optional Processes extension: the
// owner number of a process instance for the local layer, when the
// attribution cannot give it. ok false
// means the owner has no local layer. Without it, attribution.Result.UID is
// used (Linux).
type UIDs interface {
	UID(pid int, start uint64) (uid uint32, ok bool)
}

// Hint is what the redirect already told the platform about a connection.
type Hint struct {
	// Owner is the process the redirect recorded; OwnerKnown says whether to use it before the
	// resolver.
	Owner      attribution.Result
	OwnerKnown bool
	// Lookup finds a UDP flow's owner when the platform did not record it
	// with the flow (Linux: the socket that holds the flow's addresses). It
	// runs on the flow's own goroutine, not on the platform's read loop.
	Lookup func() (attribution.Result, bool)
	// DialContext decorates the context the upstream is dialed with (for example
	// with the connection's redirect records, so the redirect leaves the proxy's
	// own connection alone).
	DialContext func(context.Context) context.Context
}

// Capture owns the engine, the live flow set and the OS plumbing.
type Capture struct {
	opts     Options
	eng      *engine.Engine
	resolver attribution.Resolver
	procs    Processes
	plat     Platform
	sink     Sink

	flowsMu  sync.Mutex
	flows    map[uint64]*flow
	udpFlows map[uint64]*udpFlow // by the platform's flow key
	nextID   atomic.Uint64

	// udpDiversion: the platform's report that it diverts UDP (status only).
	udpDiversion atomic.Bool

	// userFlows counts the flows of each owner uid, and of owners not
	// known (yet) under unknownOwner (under flowsMu; MaxFlowsPerUser).
	userFlows map[uint32]int
	// limitAudits: per uid, the refusals not audited yet and when the last
	// flow_limit event was written (under flowsMu).
	limitAudits map[uint32]*limitAudit

	logData     atomic.Bool
	mitmCA      atomic.Pointer[caPEM]
	mitmAllowed atomic.Bool
	mitmGate    sync.RWMutex
	bypass      atomic.Pointer[mitm.BypassList]

	identitySem chan struct{}

	stats struct {
		accepted, attributed, unattributed atomic.Uint64
		refused                            atomic.Uint64 // above MaxFlows or MaxFlowsPerUser
		udpFlows, udpUnknown, udpReleased  atomic.Uint64
		udpSteered                         atomic.Uint64
		udpUnowned, udpHostless            atomic.Uint64
	}

	stop     chan struct{}
	stopOnce sync.Once
	// run names this Capture in the conn_id of its flows (connID).
	run   int64
	state atomic.Pointer[State]

	// The per-uid local layer source, and the
	// sessions of flows it matched (for tagging transactions). local.go.
	localLayers atomic.Pointer[LocalLayers]
	sessions    localSessions
	// Learned MITM bypass and flow audit. local.go.
	localBypass atomic.Pointer[LocalBypass]
	localAudit  atomic.Pointer[LocalAudit]
	// key-log recording. tlsrec.go.
	localKeylog atomic.Pointer[LocalKeylog]
	recording   recActive
}

// New builds a Capture. resolver attributes flows, procs identifies their
// processes, plat is the OS plumbing (nil: none, connections come only
// through Serve); sink receives discoveries.
func New(opts Options, resolver attribution.Resolver, procs Processes, plat Platform, sink Sink) (*Capture, error) {
	if sink == nil {
		sink = NopSink{}
	}
	if opts.IdentityWait <= 0 {
		opts.IdentityWait = DefaultIdentityWait
	}
	c := &Capture{
		opts:        opts,
		resolver:    resolver,
		procs:       procs,
		plat:        plat,
		sink:        sink,
		flows:       map[uint64]*flow{},
		userFlows:   map[uint32]int{},
		limitAudits: map[uint32]*limitAudit{},
		udpFlows:    map[uint64]*udpFlow{},
		identitySem: make(chan struct{}, 8),
		stop:        make(chan struct{}),
		run:         time.Now().Unix(),
	}
	c.logData.Store(opts.LogData)
	c.bypass.Store(mitm.NewBypassList(nil))
	if opts.BypassPath != "" {
		c.ReloadBypass(opts.BypassPath)
	}
	if err := c.initEngine(); err != nil {
		return nil, err
	}
	c.setState(State{Phase: "starting"})
	return c, nil
}

// Options returns the options the Capture was built with.
func (c *Capture) Options() Options { return c.opts }

// Engine exposes the embedded engine (tests, status).
func (c *Capture) Engine() *engine.Engine { return c.eng }

// Start brings up the OS plumbing and the heartbeat of the open flows.
func (c *Capture) Start() error {
	if c.plat != nil {
		if err := c.plat.Start(c); err != nil {
			c.Stop()
			c.setState(State{Phase: "failed", Reason: err.Error()})
			return err
		}
	}
	go c.heartbeatLoop()
	c.setState(State{Phase: "active", RulesetPresent: true})
	logx.Logf(logx.Core, "transparent proxy active on :%d (attribution=%s)", c.opts.ProxyPort, c.attributionName())
	return nil
}

// Stop removes the OS plumbing (connections then flow directly) and tears
// down live flows. Idempotent; a stopped Capture can't be restarted.
func (c *Capture) Stop() {
	c.stopOnce.Do(func() {
		close(c.stop)
		if c.plat != nil {
			c.plat.Stop()
		}
		for _, f := range c.snapshotFlows() {
			f.close()
		}
		var wg sync.WaitGroup
		for _, f := range c.snapshotUDPFlows() {
			wg.Add(1)
			go func() { defer wg.Done(); f.close() }()
		}
		wg.Wait()
		c.setState(State{Phase: "stopped"})
	})
}

// SetUDPDiversion records whether the platform diverts UDP (QUIC) to the
// capture, for status output.
func (c *Capture) SetUDPDiversion(on bool) { c.udpDiversion.Store(on) }

// Stopping is closed when Stop begins.
func (c *Capture) Stopping() <-chan struct{} { return c.stop }

// SetRedirect records the platform watchdog's view of redirection: present
// (active again) or missing with the reason (degraded).
func (c *Capture) SetRedirect(present bool, reason string) {
	select {
	case <-c.stop:
		return
	default:
	}
	if present {
		if s := c.state.Load(); s == nil || s.Phase != "active" {
			c.setState(State{Phase: "active", RulesetPresent: true})
		}
		return
	}
	c.setState(State{Phase: "degraded", Reason: reason})
}

// ServeConn runs the flow state machine for an accepted client whose original
// destination is dst, attributing it through the resolver. Blocks until the
// flow ends.
func (c *Capture) ServeConn(client net.Conn, dst netip.AddrPort) {
	src, err := netip.ParseAddrPort(client.RemoteAddr().String())
	if err != nil {
		_ = client.Close()
		return
	}
	c.Serve(client, src, dst, Hint{})
}

// Serve runs the flow state machine for an accepted client: src is the
// client's address (as the resolver needs it), dst the original destination.
// Blocks until the flow ends.
func (c *Capture) Serve(client net.Conn, src, dst netip.AddrPort, h Hint) {
	f := &flow{
		c: c, id: c.nextID.Add(1), client: client,
		src: src, dst: dst, openedAt: time.Now(), hint: h,
		identityDone: make(chan struct{}), done: make(chan struct{}),
	}
	c.flowsMu.Lock()
	// Stop closes c.stop before it snapshots c.flows under flowsMu, so a
	// flow either registers in time to be closed by that snapshot or sees
	// the stop here; none outlives Stop.
	select {
	case <-c.stop:
		c.flowsMu.Unlock()
		_ = client.Close()
		return
	default:
	}
	if len(c.flows) >= c.maxFlows() {
		c.flowsMu.Unlock()
		// Counted before the close, so the count is in State when the
		// client sees the close (the per-user paths do the same).
		c.refused(fmt.Sprintf("flow limit %d", c.maxFlows()), dst)
		_ = client.Close()
		return
	}
	c.flows[f.id] = f
	c.flowsMu.Unlock()
	c.stats.accepted.Add(1)
	f.serve()
}

// refused counts a connection closed by a flow limit and logs the first
// one and then one in 1000, so a flood does not flood the log.
func (c *Capture) refused(limit string, dst netip.AddrPort) {
	if n := c.stats.refused.Add(1); n%1000 == 1 {
		logx.Logf(logx.Core, "%s reached: connection to %s refused (%d refused so far)", limit, dst, n)
	}
}

// unknownOwner is the userFlows key of flows whose owner is not known (yet):
// not a uid ((uid_t)-1 is invalid), so these flows cannot fill MaxFlows for
// every user either.
const unknownOwner = ^uint32(0)

// claimSlot counts f against its owner's MaxFlowsPerUser: the uid when
// known, else the unknown-owner bucket. serve calls it after the identity
// wait and resolveIdentityAsync when the uid arrives, so an owner known
// late is still held to its limit: the flow moves from the unknown bucket
// to the uid. false: over the limit, or the flow already
// closed (a slot taken then would never be given back); the caller ends it.
// flow.close gives the slot back.
func (c *Capture) claimSlot(f *flow, uid uint32, known bool) bool {
	key := unknownOwner
	if known {
		key = uid
	}
	c.flowsMu.Lock()
	defer c.flowsMu.Unlock()
	if c.flows[f.id] != f {
		return false
	}
	if f.userSlot {
		if f.slotUID == key || !known {
			return true // already counted (or known before, now asked as unknown)
		}
		c.releaseUserSlot(f) // known now: out of the unknown bucket
	}
	if c.userFlows[key] >= c.maxFlowsPerUser() {
		return false
	}
	c.userFlows[key]++
	f.userSlot, f.slotUID = true, key
	return true
}

// limitAudit is one uid's flow_limit audit state.
type limitAudit struct {
	last    time.Time
	pending int64
}

// limitAuditEvery is how often a uid's refusals are audited at most.
const limitAuditEvery = time.Minute

// refuseOverLimit counts and logs a flow ended by its owner's limit and, at
// most once a minute per uid, audits the refusals into the owner's store
// (the user saw connections fail with nothing in the
// audit). Unknown owners have no store to audit into.
func (c *Capture) refuseOverLimit(uid uint32, known bool, dst netip.AddrPort) {
	who := "unknown owners"
	if known {
		who = "uid " + strconv.FormatUint(uint64(uid), 10)
	}
	c.refused(fmt.Sprintf("flow limit %d for %s", c.maxFlowsPerUser(), who), dst)
	if !known {
		return
	}
	now := time.Now()
	c.flowsMu.Lock()
	a := c.limitAudits[uid]
	if a == nil {
		a = &limitAudit{}
		c.limitAudits[uid] = a
	}
	a.pending++
	var n int64
	if now.Sub(a.last) >= limitAuditEvery {
		n, a.pending, a.last = a.pending, 0, now
	}
	c.flowsMu.Unlock()
	if n == 0 {
		return
	}
	if fn := c.localAudit.Load(); fn != nil && *fn != nil {
		(*fn)(uid, audit.Event{
			TS: now.UnixMilli(), Reason: audit.FlowLimit, Host: dst.Addr().String(), Count: n,
			Detail: fmt.Sprintf("%d connections refused: this user has %d connections open (the limit)", n, c.maxFlowsPerUser()),
		})
	}
}

// releaseUserSlot gives f's slot back; the caller holds flowsMu.
func (c *Capture) releaseUserSlot(f *flow) {
	if !f.userSlot {
		return
	}
	f.userSlot = false
	if c.userFlows[f.slotUID]--; c.userFlows[f.slotUID] <= 0 {
		delete(c.userFlows, f.slotUID)
	}
}

func (c *Capture) maxFlowsPerUser() int {
	if c.opts.MaxFlowsPerUser > 0 {
		return c.opts.MaxFlowsPerUser
	}
	return DefaultMaxFlowsPerUser
}

func (c *Capture) halfCloseIdle() time.Duration {
	if c.opts.HalfCloseIdle > 0 {
		return c.opts.HalfCloseIdle
	}
	return DefaultHalfCloseIdle
}

func (c *Capture) maxFlows() int {
	if c.opts.MaxFlows > 0 {
		return c.opts.MaxFlows
	}
	return DefaultMaxFlows
}

// OpenFlows returns the live flow count.
func (c *Capture) OpenFlows() int {
	c.flowsMu.Lock()
	defer c.flowsMu.Unlock()
	return len(c.flows)
}

// State is the capture's health for status output.
type State struct {
	Phase  string `json:"phase"` // starting | active | degraded | failed | stopped
	Reason string `json:"reason,omitempty"`
	// RulesetPresent: the redirect is installed (Linux: the nftables table).
	RulesetPresent bool   `json:"ruleset_present"`
	Attribution    string `json:"attribution"`
	ProxyPort      int    `json:"proxy_port"`
	OpenFlows      int    `json:"open_flows"`
	Accepted       uint64 `json:"accepted"`
	Refused        uint64 `json:"refused,omitempty"` // closed above Options.MaxFlows or MaxFlowsPerUser
	Attributed     uint64 `json:"attributed"`
	Unattributed   uint64 `json:"unattributed"`
	MITMRunning    bool   `json:"mitm_running"`
	// UDPDiversion: the platform diverts UDP (QUIC) to the capture now
	// (SetUDPDiversion; Linux reports it). False: QUIC goes out directly,
	// with no record.
	UDPDiversion bool `json:"udp_diversion"`
	// UDP diversion (QUIC): flows opened and open now, and datagrams for a
	// flow the capture didn't know (a platform/record mismatch).
	UDPFlows   uint64 `json:"udp_flows"`
	UDPOpen    int    `json:"udp_open"`
	UDPUnknown uint64 `json:"udp_unknown,omitempty"`
	// UDPReleased counts flows handed back to the platform (not
	// intercepted: only their opening crossed the service).
	UDPReleased uint64 `json:"udp_released"`
	// UDPSteered counts QUIC flows refused so the client retries over TCP,
	// where the local layer's MITM applies.
	UDPSteered uint64 `json:"udp_steered,omitempty"`
	// UDPUnowned: flows refused because the platform looks the owner up
	// after the flow opened (Hint.Lookup) and found none. UDPHostless: flows
	// with no server name refused for a local profile that decides by name.
	UDPUnowned  uint64 `json:"udp_unowned"`
	UDPHostless uint64 `json:"udp_hostless"`
}

func (c *Capture) setState(s State) { c.state.Store(&s) }

func (c *Capture) attributionName() string {
	if c.opts.AttributionName != "" {
		return c.opts.AttributionName
	}
	return c.resolver.Name()
}

// Recording is the state for the local API's status (api.Config.Capture).
// Only an active capture records. A capture that starts is neither on nor
// off (starting): the desktop tray, which tells the user when the capture
// goes off and comes back, takes it as no news. All else is off: failed,
// stopped, and degraded (the redirect is missing: no traffic of the users is
// captured).
func (s State) Recording() (recording bool, reason string, starting bool) {
	switch s.Phase {
	case "active":
		return true, "", false
	case "starting", "":
		return false, "network capture is starting", true
	}
	reason = "network capture " + s.Phase
	if s.Reason != "" {
		reason += ": " + s.Reason
	}
	return false, reason, false
}

// Status returns a snapshot.
func (c *Capture) Status() State {
	s := State{Phase: "starting"}
	if p := c.state.Load(); p != nil {
		s = *p
	}
	s.Attribution = c.attributionName()
	s.ProxyPort = c.opts.ProxyPort
	s.OpenFlows = c.OpenFlows()
	s.Accepted = c.stats.accepted.Load()
	s.Refused = c.stats.refused.Load()
	s.Attributed = c.stats.attributed.Load()
	s.Unattributed = c.stats.unattributed.Load()
	s.MITMRunning = c.MITMRunning()
	s.UDPFlows, s.UDPUnknown, s.UDPReleased = c.stats.udpFlows.Load(), c.stats.udpUnknown.Load(), c.stats.udpReleased.Load()
	s.UDPSteered = c.stats.udpSteered.Load()
	s.UDPUnowned, s.UDPHostless = c.stats.udpUnowned.Load(), c.stats.udpHostless.Load()
	s.UDPDiversion = c.udpDiversion.Load()
	c.flowsMu.Lock()
	s.UDPOpen = len(c.udpFlows)
	c.flowsMu.Unlock()
	return s
}
