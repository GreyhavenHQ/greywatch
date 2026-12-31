package netcap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/attribution"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/logx"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/panics"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/plainhttp"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/sniff"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/tlskex"
)

// DialTimeout bounds an upstream dial (the engine's, and a platform dialer's
// own).
const DialTimeout = 10 * time.Second

const (
	// sniffDeadline bounds how long we wait for client bytes to classify the
	// destination name before dialing anyway (server-speaks-first protocols).
	sniffDeadline   = 250 * time.Millisecond
	relayLogPreview = 256
)

// flow is one intercepted TCP connection: the client socket the platform's
// redirect handed us, its original destination, and the relay/MITM state
// machine — a port of the macOS flowState onto a real socket (no host
// byte-pump, no write acks).
type flow struct {
	c        *Capture
	id       uint64
	client   net.Conn
	src, dst netip.AddrPort
	openedAt time.Time
	hint     Hint

	bytesIn  atomic.Int64 // upstream -> client
	bytesOut atomic.Int64 // client -> upstream

	mu          sync.Mutex
	pid         int
	start       uint64
	sessionID   string
	identity    engine.Identity
	cdhash      string
	host, proto string
	upstream    net.Conn
	// The owner's uid (from attribution), its
	// local layer and verdict, and the session retained for transactions.
	uid          uint32
	uidKnown     bool
	layer        *profile.Layer
	local        profile.FlowDecision
	localSession string
	// rec records a relayed flow's TLS bytes for the key log.
	rec *tlsRecorder
	// userSlot: the flow counts against slotUID's MaxFlowsPerUser (under
	// c.flowsMu).
	userSlot bool
	slotUID  uint32
	// overLimit: the flow was refused by its owner's limit (counted and
	// audited once, by serve or resolveIdentityAsync, whichever saw it).
	overLimit atomic.Bool
	// plain reads a plain HTTP flow (plain.go).
	plain atomic.Pointer[plainhttp.Tap]
	// The key exchange. kex reads a TLS flow's
	// hellos off the relay; mitmTLS is the intercepted flow's upstream
	// handshake (it wins over kex).
	kex     atomic.Pointer[tlskex.Tracker]
	mitmTLS atomic.Pointer[endpointwire.TLSInfo]
	// bypassRetry: the flow is intercepted to test its learned bypass
	// (learnedBypass); cleared by the first result.
	bypassRetry atomic.Uint64

	identityDone chan struct{}
	identityOnce sync.Once
	done         chan struct{}
	intercepting atomic.Bool
	closing      atomic.Bool // set first thing in close()
	closeOnce    sync.Once
	emitOnce     sync.Once

	sniffer []byte
}

func (f *flow) setSniffed(host, proto string) {
	f.mu.Lock()
	f.host, f.proto = host, proto
	f.mu.Unlock()
}

func (f *flow) getSniffed() (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.host, f.proto
}

func (f *flow) setIdentity(id engine.Identity, cdhash string) {
	f.mu.Lock()
	f.identity, f.cdhash = id, cdhash
	f.mu.Unlock()
}

func (f *flow) getIdentity() engine.Identity {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.identity
}

func (f *flow) getSessionID() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sessionID
}

func (f *flow) setUpstream(c net.Conn) {
	f.mu.Lock()
	f.upstream = c
	f.mu.Unlock()
}

func (f *flow) upstreamConn() net.Conn {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.upstream
}

// serve runs the flow to completion. Mirrors connectAndRelay on macOS.
func (f *flow) serve() {
	// recovered is deferred first, so it also covers a panic in close.
	defer f.recovered()
	defer f.close()
	go f.resolveIdentityAsync()

	host, proto, complete := f.collectSniff()
	f.setSniffed(host, proto)
	if proto == "tls" {
		f.kex.Store(tlskex.NewTracker(f.sniffer))
	}

	// Freeze the identity used by both enforcement and interception. Late
	// attribution can enrich telemetry, but must not change this decision.
	resolved := f.waitIdentity(f.c.opts.IdentityWait)
	id := engine.Identity{}
	if resolved {
		id = f.getIdentity()
	}
	// One owner's flows are bounded, so one user
	// cannot fill MaxFlows for all. A flow whose owner is not known yet
	// counts in the unknown-owner bucket; resolveIdentityAsync moves it to
	// the uid when that arrives.
	f.mu.Lock()
	uid, uidKnown := f.uid, f.uidKnown
	f.mu.Unlock()
	if !f.c.claimSlot(f, uid, uidKnown) {
		f.refuseOverLimit(uid, uidKnown)
		return
	}
	// After the wait, so the line carries the identity: a plain HTTP request
	// is sniffed before the owner is resolved.
	f.logFlowEvent(host, proto)
	// The owner's local layer and its verdict.
	ld := f.localDecision(id, host)
	// Before the MITM gate: a denied flow must not take the retry of a
	// learned bypass (it gives no result).
	if ld.Block {
		logx.Logf(logx.Profile, "deny (local profile %q) -> %s", ld.ProfileID, host)
		return // close emits the net event with the local deny; no upstream dialed
	}
	willMITM := f.shouldMITM(id, resolved, host, proto, complete, ld)
	if !willMITM && ld.NeedsMITM {
		if ld.Strict && ld.Enforce {
			ld.Block, ld.Result = true, engine.ResultDeny
			f.setLocal(ld)
			logx.Logf(logx.Profile, "deny (local profile %q) -> %s (strict; request rule unenforceable)", ld.ProfileID, host)
			return
		}
		if ld.Result == engine.ResultObserve || ld.Result == engine.ResultAllow {
			ld.Result = engine.ResultDenyUnenforceable
			f.setLocal(ld)
		}
	}
	if willMITM {
		f.relayMITM()
		return
	}

	// A relayed flow the owner wants bodies of
	// is recorded for the key-log tier.
	if r := f.startRecording(id, host, proto, ld); r != nil {
		f.mu.Lock()
		f.rec = r
		f.mu.Unlock()
	}
	up, err := f.dialUpstream()
	if err != nil {
		logx.Logf(logx.Core, "flow %d dial %s failed: %v", f.id, f.dst, err)
		return
	}
	f.setUpstream(up)
	// Read a plain HTTP flow off the relay.
	f.startPlain(id, host, proto, ld)
	f.relay(up)
}

// collectSniff buffers client bytes until it can classify the destination
// name, hits the cap, the client half-closes, or the deadline elapses. When
// it stops early, the protocol the bytes so far identify is kept for the
// flow's telemetry (a TLS handshake record or an HTTP request line cut short
// is still tls / http, without a host): only bytes that look like neither
// are "other". complete is false then: the name, if any, is unknown, so the
// flow can't be checked against the bypass list or a profile's hosts.
func (f *flow) collectSniff() (host, proto string, complete bool) {
	buf := make([]byte, 4096)
	deadline := time.Now().Add(sniffDeadline)
	defer func() { _ = f.client.SetReadDeadline(time.Time{}) }()
	partial := "other"
	for {
		_ = f.client.SetReadDeadline(deadline)
		n, err := f.client.Read(buf)
		if n > 0 {
			f.sniffer = append(f.sniffer, buf[:n]...)
			h, p, needMore := sniff.Host(f.sniffer)
			if !needMore {
				return h, p, true
			}
			if p != "" {
				partial = p
			}
			if len(f.sniffer) >= sniff.Cap {
				return "", partial, false
			}
		}
		if err != nil {
			return "", partial, false
		}
	}
}

// shouldMITM decides whether to intercept: TLS flow, MITM configured, the
// ClientHello read in full (complete: otherwise the server name is unknown
// and an empty one passes the bypass list and the host filters), identity
// resolved in time, the owner's local layer wants the bodies (or has a
// request rule), and the host not bypassed (static list, or the learned
// bypass). A flow that is wanted but not intercepted is audited for its
// owner, as the macOS core.
func (f *flow) shouldMITM(id engine.Identity, resolved bool, host, proto string, complete bool, ld profile.FlowDecision) bool {
	if proto != "tls" {
		return false
	}
	running := f.c.MITMRunning()
	if !complete {
		if running {
			logx.Logf(logx.Core, "flow %d: ClientHello incomplete within %v; not intercepting (passthrough)", f.id, sniffDeadline)
		}
		return false
	}
	if !resolved {
		if running {
			select {
			case <-f.done:
			default:
				logx.Logf(logx.Core, "flow %d: identity unresolved within %v; not intercepting %s (passthrough)", f.id, f.c.opts.IdentityWait, host)
				// The owner (known before its
				// binary is hashed) wanted the bodies.
				if ld.CaptureBodies || ld.NeedsMITM {
					f.audit(audit.IdentityUnresolved, id, host, 0,
						fmt.Sprintf("identity unresolved within %v; relayed without interception", f.c.opts.IdentityWait))
				}
			}
		}
		return false
	}
	if !ld.CaptureBodies && !ld.NeedsMITM {
		return false
	}
	if !running {
		f.audit(audit.NoCA, id, host, 0, "bodies wanted, but MITM is off (no CA, or CA trust not installed)")
		return false
	}
	if f.c.bypass.Load().Matches(host) {
		f.audit(audit.BypassStatic, id, host, 0, "host on the MITM bypass list")
		return false
	}
	return !f.learnedBypass(id, host)
}

func (f *flow) waitIdentity(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-f.identityDone:
		return true
	case <-timer.C:
		return false
	case <-f.done:
		return false
	}
}

// relayMITM hands the client side (with the buffered ClientHello replayed
// first) to the engine, which terminates TLS with a forged leaf, dials the
// upstream and relays decrypted traffic. Fail-closed: interception errors tear
// the flow down (pinned hosts belong in the bypass list).
func (f *flow) relayMITM() {
	f.c.mitmGate.RLock()
	if !f.c.MITMRunning() {
		f.c.mitmGate.RUnlock()
		return
	}
	f.intercepting.Store(true)
	f.c.mitmGate.RUnlock()
	client := &prefixConn{Conn: f.client, prefix: f.sniffer, f: f}
	f.sniffer = nil
	fl := engine.Flow{
		IP: f.dst.Addr().String(), Port: int(f.dst.Port()),
		Identity:  f.getIdentity(),
		SessionID: f.getSessionID(),
	}
	// per-request local body capture and request rules.
	if l := f.getLayer(); l != nil {
		id := fl.Identity
		fl.LocalCapture = func(host string) bool {
			return l.Flow(id, host).CaptureBodies
		}
		fl.LocalHold = localHold(l, id)
	}
	// Audit a failed handshake and learn the
	// bypass when the client rejects the leaf or the server wants a client
	// certificate.
	host, _ := f.getSniffed()
	fl.OnTLSInfo = func(in *endpointwire.TLSInfo) { f.mitmTLS.Store(in) }
	fl.OnTLSFailure = func(side string, err error) {
		f.onTLSFailure(fl.Identity, host, side, err)
	}
	fl.OnTLSAccepted = func() { f.onTLSAccepted(fl.Identity, host) }
	if err := f.c.eng.Handle(f.dialContext(), client, fl); err != nil && !errors.Is(err, io.EOF) {
		logx.Logf(logx.Core, "flow %d mitm relay ended: %v", f.id, err)
	}
}

// prefixConn replays the sniffed bytes before live client reads and accounts
// wire bytes for the net event (reads are client->upstream, writes the
// reverse), so the MITM path counts like the passthrough pumps.
type prefixConn struct {
	net.Conn
	prefix []byte
	f      *flow
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		p.f.bytesOut.Add(int64(n))
		return n, nil
	}
	n, err := p.Conn.Read(b)
	p.f.bytesOut.Add(int64(n))
	return n, err
}

func (p *prefixConn) Write(b []byte) (int, error) {
	n, err := p.Conn.Write(b)
	p.f.bytesIn.Add(int64(n))
	return n, err
}

func (p *prefixConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// dialUpstream opens the upstream through the engine's dialer.
func (f *flow) dialUpstream() (net.Conn, error) {
	return f.c.eng.Dial(f.dialContext(), engine.Flow{IP: f.dst.Addr().String(), Port: int(f.dst.Port())})
}

// dialContext is the context the upstream is dialed with, as the platform's
// hint decorates it.
func (f *flow) dialContext() context.Context {
	ctx := context.Background()
	if f.hint.DialContext != nil {
		ctx = f.hint.DialContext(ctx)
	}
	return ctx
}

// relay pumps bytes both ways with proper half-close: when one side sends EOF
// its peer's write side is shut, and the flow stays up until the other
// direction ends too, or is silent for Options.HalfCloseIdle. Any hard
// error tears both sides down.
func (f *flow) relay(up net.Conn) {
	var wg sync.WaitGroup
	// c2sIdle and s2cIdle switch on the idle deadline for the direction
	// that is still open when the other one ended.
	var c2sIdle, s2cIdle atomic.Bool
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer f.recovered()
		if len(f.sniffer) > 0 {
			f.plain.Load().Feed(plainhttp.ClientToServer, f.sniffer)
			n, err := up.Write(f.sniffer)
			f.bytesOut.Add(int64(n))
			f.logChunk("c->s", f.sniffer)
			f.recorder().add(0, f.sniffer[:n])
			if err != nil {
				f.close()
				return
			}
			f.sniffer = nil
		}
		if err := f.pump(up, f.client, &f.bytesOut, "c->s", &c2sIdle); err != nil {
			f.close()
			return
		}
		closeWrite(up)
		startIdle(&s2cIdle, up, f.c.halfCloseIdle())
	}()
	go func() {
		defer wg.Done()
		defer f.recovered()
		if err := f.pump(f.client, up, &f.bytesIn, "s->c", &s2cIdle); err != nil {
			f.close()
			return
		}
		closeWrite(f.client)
		startIdle(&c2sIdle, f.client, f.c.halfCloseIdle())
	}()
	wg.Wait()
}

// startIdle switches on the idle deadline of the other direction, whose
// reader is src. The deadline set here also ends a Read that is already
// waiting; the pump then renews it before each Read.
func startIdle(idle *atomic.Bool, src net.Conn, d time.Duration) {
	idle.Store(true)
	_ = src.SetReadDeadline(time.Now().Add(d))
}

// pump copies src->dst until EOF (returns nil) or a hard error. When idle is
// set (the other direction ended), each Read must start within
// Options.HalfCloseIdle; a timeout is an error and ends the flow.
func (f *flow) pump(dst io.Writer, src io.Reader, counter *atomic.Int64, dir string, idle *atomic.Bool) error {
	dl, _ := src.(interface{ SetReadDeadline(time.Time) error })
	idleFor := f.c.halfCloseIdle()
	buf := make([]byte, 65536)
	rec, recDir := f.recorder(), 0
	if dir == "s->c" {
		recDir = 1
	}
	// A plain HTTP flow's reader gets a copy, fed
	// before the write so a request is queued before its response.
	plain := f.plain.Load()
	// The server's hello, read off a copy.
	var kex *tlskex.Tracker
	if recDir == 1 {
		kex = f.kex.Load()
	}
	for {
		if dl != nil && idle.Load() {
			_ = dl.SetReadDeadline(time.Now().Add(idleFor))
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			f.logChunk(dir, buf[:n])
			plain.Feed(recDir, buf[:n])
			kex.Server(buf[:n])
			w, werr := dst.Write(buf[:n])
			rec.add(recDir, buf[:w])
			counter.Add(int64(w))
			if werr != nil {
				return werr
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				plain.EOF(recDir)
				return nil
			}
			select {
			case <-f.done:
				return nil // torn down by the other direction; not an error
			default:
			}
			return rerr
		}
	}
}

// recovered, deferred at the top of each of a flow's goroutines, turns a
// panic into the end of that flow: the sniffers and parsers on its path read
// bytes that a local process or a remote server chose, and a panic stopped
// the capture process for every user.
func (f *flow) recovered() {
	if p := recover(); p != nil {
		panics.Log("flow "+strconv.FormatUint(f.id, 10), "flow closed", p)
		f.close()
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// resolveIdentityAsync attributes the flow off the relay path: the owner the
// redirect recorded (Hint), else socket -> pid (the resolver); pid ->
// validated identity (Processes).
func (f *flow) resolveIdentityAsync() {
	// recovered (deferred first, so it runs last) closes the flow, and
	// close waits for identityDone: it is closed before that, or a panic
	// here would hold the flow for the capture's IdentityWait.
	defer f.recovered()
	defer f.identityOnce.Do(func() { close(f.identityDone) })
	c := f.c
	res, ok := f.hint.Owner, f.hint.OwnerKnown
	if !ok && f.src.IsValid() {
		res, ok = c.resolver.Lookup(f.src, f.dst)
	}
	if !ok {
		c.stats.unattributed.Add(1)
		logx.Logf(logx.Core, "flow %d: unattributed %s -> %s (%s)", f.id, f.src, f.dst, c.attributionName())
		return
	}
	o, ok := c.ownerOf(res, f.openedAt)
	if !ok {
		return
	}
	uid, uidKnown := res.UID, true
	if u, ok := c.procs.(UIDs); ok {
		uid, uidKnown = u.UID(o.pid, o.start)
	}
	f.mu.Lock()
	f.pid, f.start = o.pid, o.start
	f.uid, f.uidKnown = uid, uidKnown
	f.sessionID = o.sessionID
	f.mu.Unlock()
	// The owner is known now: hold it to its flow limit, also when it came
	// after serve's identity wait. Over the limit, the
	// flow ends without a net event, as in serve. close waits for
	// identityDone (closed when this returns), so it runs on its own.
	if uidKnown && !c.claimSlot(f, uid, true) {
		f.refuseOverLimit(uid, true)
		go f.close()
		return
	}

	id, cdhash, valid, ok := c.identify(res, f.done)
	if !ok {
		return
	}
	if valid {
		f.setIdentity(id, cdhash)
	}
}

// owner is a flow's validated owning process.
type owner struct {
	pid       int
	start     uint64
	sessionID string
}

// ownerOf validates res against the live process: an owner that exited, or
// whose pid was reused since it was recorded (or since the flow opened),
// is never attributed. Counts the outcome.
func (c *Capture) ownerOf(res attribution.Result, openedAt time.Time) (owner, bool) {
	start, err := c.procs.Stat(res.PID)
	if err != nil || (res.StartTime != 0 && start != res.StartTime) ||
		(res.StartTime == 0 && c.procs.StartedAfter(start, openedAt)) {
		c.stats.unattributed.Add(1)
		return owner{}, false
	}
	c.stats.attributed.Add(1)
	return owner{pid: res.PID, start: start, sessionID: c.procs.SessionID(res.PID, start)}, true
}

// identify resolves the owner's identity (bounded by the identity
// semaphore). cdhash is the content hash that joins the flow log line; ""
// when the identity is not valid. ok is false when the capture or the flow
// (done) stopped first.
func (c *Capture) identify(res attribution.Result, done <-chan struct{}) (id engine.Identity, cdhash string, valid, ok bool) {
	select {
	case c.identitySem <- struct{}{}:
	case <-c.stop:
		return id, "", false, false
	case <-done:
		return id, "", false, false
	}
	id, valid = c.procs.Resolve(res.PID)
	<-c.identitySem
	if res.StillValid != nil && !res.StillValid() {
		valid = false
	}
	if valid {
		cdhash = id.CDHash
	}
	return id, cdhash, valid, true
}

type flowEvent struct {
	Event         string `json:"event"`
	ProfileCdhash string `json:"profile_cdhash"`
	DstHost       string `json:"dst_host"`
	DstIP         string `json:"dst_ip"`
	DstPort       int    `json:"dst_port"`
	Proto         string `json:"proto"`
	PID           int    `json:"pid,omitempty"`
}

func (f *flow) logFlowEvent(host, proto string) {
	f.mu.Lock()
	cd, pid := f.cdhash, f.pid
	f.mu.Unlock()
	ev := flowEvent{Event: "flow", ProfileCdhash: cd, DstHost: host, DstIP: f.dst.Addr().String(), DstPort: int(f.dst.Port()), Proto: proto, PID: pid}
	if b, err := json.Marshal(ev); err == nil {
		logx.Logf(logx.Flow, "%s", b)
	}
}

func (f *flow) logChunk(dir string, data []byte) {
	if len(data) == 0 || !f.c.logData.Load() {
		return
	}
	preview := data
	if len(preview) > relayLogPreview {
		preview = preview[:relayLogPreview]
	}
	logx.Logf(logx.Data, "flow %d %s %d bytes: %q", f.id, dir, len(data), preview)
}

// close tears the flow down (idempotent): closes both sockets, waits (bounded)
// for a still-pending attribution so a short-lived flow on a first-seen binary
// is still reported, emits the flow's net event, and drops the flow
// from the live set. The client is never delayed: sockets close first.
func (f *flow) close() {
	f.closeOnce.Do(func() {
		f.closing.Store(true)
		_ = f.client.Close()
		if up := f.upstreamConn(); up != nil {
			_ = up.Close()
		}
		timer := time.NewTimer(f.c.opts.IdentityWait)
		select {
		case <-f.identityDone:
		case <-timer.C:
		}
		timer.Stop()
		f.emitOnce.Do(f.emitNetEvent)
		f.recorder().end()
		f.plain.Load().Close()
		f.releaseLocal()
		close(f.done)
		f.c.flowsMu.Lock()
		delete(f.c.flows, f.id)
		f.c.releaseUserSlot(f)
		f.c.flowsMu.Unlock()
	})
}

// refuseOverLimit marks the flow refused by its owner's limit: no net event
// (a flood must not fill the store), counted and audited once.
func (f *flow) refuseOverLimit(uid uint32, known bool) {
	f.emitOnce.Do(func() {})
	if f.overLimit.CompareAndSwap(false, true) {
		f.c.refuseOverLimit(uid, known, f.dst)
	}
}

// tlsInfo is the flow's key exchange so far: the
// intercepted upstream handshake's, else what the relay read; nil when the
// flow is not TLS.
func (f *flow) tlsInfo() *endpointwire.TLSInfo {
	if in := f.mitmTLS.Load(); in != nil {
		return in
	}
	return f.kex.Load().Info()
}
