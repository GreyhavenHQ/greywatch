package netcap

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/logx"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/panics"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/quic"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// UDP flows: the platform diverts a client's UDP
// flow (QUIC on UDP/443) and hands its datagrams here with OpenUDP /
// UDPDatagram / CloseUDP; replies go back through the flow's UDPReply. A flow
// buffers its opening datagrams while it reads the QUIC Initial's SNI, then
// is decided by its owner's local layer: a deny drops the datagrams (the
// client gives up on QUIC and falls back to TCP, where the same decision
// applies); a flow whose bodies the layer wants is refused too, so the
// client retries over TCP, where the MITM applies (udplocal.go); anything
// else is relayed to the original destination.

const (
	// A ClientHello arrives within the first few datagrams; a flow that
	// hasn't classified by then (not QUIC, or no SNI) is decided without a
	// name.
	udpClassifyMaxDatagrams = 4
	udpClassifyMaxBytes     = 8192
	// udpPendingMax bounds what waits while the flow is being decided.
	udpPendingMax = 64
	// udpUpstreamIdle closes a relay's upstream socket after this long
	// without traffic; the next datagram opens a new one.
	udpUpstreamIdle = 2 * time.Minute
)

// UDPReply sends one datagram back to a diverted flow's client.
type UDPReply func(payload []byte) error

// UDPControl is the platform's hold on a diverted flow. With one, a flow
// the capture won't intercept is handed back: the
// datagrams held while deciding go out from the client's own socket and the
// platform stops diverting it, so only a flow's opening crosses user mode
// and its replies come straight from the server. Without one (nil), the
// capture relays such flows itself.
type UDPControl interface {
	// Send sends a datagram to the server from the client's own socket.
	Send(payload []byte) error
	// Release stops the diversion: the flow's datagrams go out directly.
	Release() error
	// Block has the platform refuse the flow's datagrams (the client's send
	// fails, so it falls back to TCP at once).
	Block() error
}

// UDPTaker is an optional UDPControl extension for a platform that holds
// each diverted datagram until it is told what to do with it (Linux: the
// packet waits in the kernel's queue). Take tells it that the capture
// handles the flow's datagrams itself from here (a relay from the capture's
// own socket): the platform discards the ones it holds
// and the later ones, after it has given them to the capture.
type UDPTaker interface {
	Take()
}

type udpMode int

const (
	udpClassifying udpMode = iota
	udpDeciding
	udpRelay
	udpDrop
	udpForward // sent from the client's socket and released (UDPControl)
)

type udpFlow struct {
	c        *Capture
	id       uint64
	key      uint64 // the platform's flow id
	src, dst netip.AddrPort
	openedAt time.Time
	hint     Hint
	reply    UDPReply
	ctl      UDPControl // nil: relay ourselves

	bytesIn  atomic.Int64 // upstream -> client
	bytesOut atomic.Int64 // client -> upstream

	mu          sync.Mutex
	mode        udpMode
	sniffer     *quic.Sniffer
	pending     [][]byte
	pendingSize int
	host        string
	sessionID   string
	identity    engine.Identity
	upstream    *net.UDPConn
	lastSend    time.Time
	// The owner's uid, layer and local
	// verdict, and the retained session.
	uid          uint32
	uidKnown     bool
	layer        *profile.Layer
	local        profile.FlowDecision
	localSession string
	// The key exchange (nil: not QUIC v1).
	kex atomic.Pointer[quic.Kex]

	identityDone chan struct{}
	identityOnce sync.Once
	done         chan struct{}
	closing      atomic.Bool
	beat         beat // the heartbeat's state (events.go)
	closeOnce    sync.Once
	// attributed: the owner was found and identified (decide refuses a flow
	// whose owner a Hint.Lookup did not find).
	attributed atomic.Bool
	// noProcess: Hint.Lookup found the flow's socket and it is the
	// kernel's (attribution.Result.NoProcess).
	noProcess atomic.Bool
}

// OpenUDP registers a diverted UDP flow. key is the platform's id for it;
// src and dst are the client's address and the original destination; h
// carries the owner the platform recorded. reply sends a datagram back to the
// client; ctl, when the platform has one, hands flows it won't intercept
// back. A key already open is replaced.
func (c *Capture) OpenUDP(key uint64, src, dst netip.AddrPort, h Hint, reply UDPReply, ctl UDPControl) {
	f := &udpFlow{
		c: c, id: c.nextID.Add(1), key: key, src: src, dst: dst, openedAt: time.Now(), hint: h, reply: reply, ctl: ctl,
		sniffer: quic.NewSniffer(), identityDone: make(chan struct{}), done: make(chan struct{}),
	}
	c.flowsMu.Lock()
	select {
	case <-c.stop:
		c.flowsMu.Unlock()
		return
	default:
	}
	old := c.udpFlows[key]
	c.udpFlows[key] = f
	c.flowsMu.Unlock()
	if old != nil {
		go old.close()
	}
	c.stats.udpFlows.Add(1)
	go f.resolveIdentity()
}

// UDPDatagram delivers one datagram the client sent on flow key. Never
// blocks on the network: the platform's read loop calls it.
func (c *Capture) UDPDatagram(key uint64, data []byte) {
	c.flowsMu.Lock()
	f := c.udpFlows[key]
	c.flowsMu.Unlock()
	if f == nil {
		c.stats.udpUnknown.Add(1)
		return
	}
	// This is the platform's read loop for every flow: a panic on one
	// client's datagram ends that flow, not the process. onDatagram takes f.mu only in routeLocked and
	// upstreamForSend, which unlock by defer, so f.mu is free here.
	defer func() {
		if p := recover(); p != nil {
			panics.Log(f.name(), "flow closed", p)
			go f.close() // close waits for attribution: not on the read loop
		}
	}()
	f.onDatagram(data)
}

// udpTestPanic, set only by tests, panics at a stage under f.mu that no
// input reaches today ("route", "classify", "decide"), to show the lock is
// given back.
var udpTestPanic atomic.Pointer[func(stage string)]

func testPanic(stage string) {
	if fn := udpTestPanic.Load(); fn != nil {
		(*fn)(stage)
	}
}

func (f *udpFlow) name() string { return "udp flow " + strconv.FormatUint(f.id, 10) }

// recovered ends the flow after a panic in one of its goroutines. It must
// not run while f.mu is held (close takes it).
func (f *udpFlow) recovered() {
	if p := recover(); p != nil {
		panics.Log(f.name(), "flow closed", p)
		f.close()
	}
}

// CloseUDP ends flow key (the client's socket closed). Returns at once:
// the close itself waits briefly for attribution, off the caller's loop.
func (c *Capture) CloseUDP(key uint64) {
	c.flowsMu.Lock()
	f := c.udpFlows[key]
	c.flowsMu.Unlock()
	if f != nil {
		go f.close()
	}
}

// CloseAllUDP ends every UDP flow (the platform lost its diversion).
func (c *Capture) CloseAllUDP() {
	for _, f := range c.snapshotUDPFlows() {
		go f.close()
	}
}

func (c *Capture) snapshotUDPFlows() []*udpFlow {
	c.flowsMu.Lock()
	defer c.flowsMu.Unlock()
	out := make([]*udpFlow, 0, len(c.udpFlows))
	for _, f := range c.udpFlows {
		out = append(out, f)
	}
	return out
}

func (f *udpFlow) onDatagram(data []byte) {
	if f.closing.Load() {
		return
	}
	f.bytesOut.Add(int64(len(data)))
	f.kex.Load().Client(data) // nil until classified
	step, sni := f.routeLocked(data)
	switch step {
	case stepRelay:
		f.send(data)
	case stepForward:
		// Diverted before the release took effect: send it on as the
		// client's.
		if err := f.ctl.Send(data); err != nil {
			logx.Logf(logx.Core, "udp flow %d send: %v", f.id, err)
		}
	case stepDecide:
		go f.decide(sni)
	case stepClose:
		go f.close()
	}
}

// What onDatagram does after routeLocked, without f.mu.
type udpStep uint8

const (
	stepNone udpStep = iota
	stepRelay
	stepForward
	stepDecide
	stepClose
)

// routeLocked does the part of onDatagram that needs f.mu. The lock is
// given back by a defer, so a panic here never leaves it held and the
// read loop's recover can always close the flow.
func (f *udpFlow) routeLocked(data []byte) (step udpStep, sni string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	testPanic("route")
	switch f.mode {
	case udpDrop:
		return stepNone, ""
	case udpRelay:
		return stepRelay, ""
	case udpForward:
		return stepForward, ""
	case udpDeciding:
		f.queueLocked(data)
		return stepNone, ""
	}
	// Classifying: keep the datagram and look for the SNI. A flow that
	// doesn't open with a QUIC v1 Initial (DTLS / a VPN on the port, QUIC
	// mid-connection after a re-announce, another version) is decided at
	// once: holding its datagrams would stall it.
	first := len(f.pending) == 0
	f.queueLocked(data)
	sni, done, ok := f.classifyLocked(first, data)
	if !ok {
		f.mode, f.sniffer, f.pending, f.pendingSize = udpDrop, nil, nil, 0
		return stepClose, ""
	}
	if sni == "" && !done && len(f.pending) < udpClassifyMaxDatagrams && f.pendingSize < udpClassifyMaxBytes {
		return stepNone, ""
	}
	f.mode = udpDeciding
	// The SNI can come before the whole
	// ClientHello; Kex reads on (bounded).
	f.kex.Store(f.newKexLocked())
	f.sniffer = nil
	f.host = sni
	return stepDecide, sni
}

// classifyLocked reads the SNI from the client's first datagrams; f.mu is
// held. A panic in the QUIC parser is recovered here, where the lock is
// known to be held, and reported as !ok: the caller drops the flow.
func (f *udpFlow) classifyLocked(first bool, data []byte) (sni string, done, ok bool) {
	defer func() {
		if p := recover(); p != nil {
			panics.Log(f.name(), "flow dropped", p)
			sni, done, ok = "", true, false
		}
	}()
	testPanic("classify")
	done = first && !quic.IsInitial(data)
	if !done {
		sni, done = f.sniffer.Feed(data)
	}
	return sni, done, true
}

// newKexLocked starts the key-exchange reader from what the sniffer read;
// f.mu is held. A panic leaves the flow without one (nil reads nothing).
func (f *udpFlow) newKexLocked() (k *quic.Kex) {
	defer func() {
		if p := recover(); p != nil {
			panics.Log(f.name(), "key exchange not read", p)
			k = nil
		}
	}()
	return quic.NewKex(f.sniffer)
}

func (f *udpFlow) queueLocked(data []byte) {
	if len(f.pending) >= udpPendingMax {
		return // UDP: the client retransmits
	}
	f.pending = append(f.pending, append([]byte(nil), data...))
	f.pendingSize += len(data)
}

// decide runs once the flow is classified: waits (bounded) for the owner,
// asks its local layer, then commits to drop or relay and flushes what waited.
func (f *udpFlow) decide(host string) {
	// locked: f.mu is held by this goroutine, so the recover gives it back
	// before close takes it.
	locked := false
	defer func() {
		if p := recover(); p != nil {
			if locked {
				f.mu.Unlock()
			}
			panics.Log(f.name(), "flow closed", p)
			f.close()
		}
	}()
	c := f.c
	resolved := f.waitIdentity(f.c.opts.IdentityWait)
	id := engine.Identity{}
	if resolved {
		id = f.getIdentity()
	}
	// The owner's local layer and its verdict.
	ld := f.localDecision(id, host)
	// A flow with no server name (it did not open with a QUIC v1 Initial)
	// matches no host rule and no body host. A process could send one other
	// datagram first and then its handshake on the released flow, so a
	// profile that decides by name refuses the flow. The client uses TCP.
	hostless := false
	if host == "" && !ld.Block {
		if pid, ok := f.needsHost(id); ok {
			hostless = true
			ld.Matched, ld.ProfileID, ld.Block, ld.Result = true, pid, true, engine.ResultDeny
			f.setLocal(ld)
		}
	}
	// The platform looks the owner up after the flow opened (Hint.Lookup:
	// Linux, by the socket that holds the flow's addresses) and found none:
	// the socket was closed after the first datagram, more than one process
	// has it, or the identity did not come in time. Such a flow has no
	// layer, so no rule applies and no event is written; released, the same
	// addresses would then carry QUIC that is not seen. It is refused, so
	// the client uses TCP, where the owner is found from the connection. A
	// socket of the kernel (a tunnel) has no process and is let through.
	unowned := f.hint.Lookup != nil && !f.attributed.Load() && !f.noProcess.Load()
	localDrop, steer := false, false
	switch {
	case ld.Block:
		localDrop = true
	case resolved && f.steerToTCP(id, host, ld):
		steer = true
	}
	f.mu.Lock()
	locked = true
	testPanic("decide")
	if f.closing.Load() {
		// close() ran while this waited for the owner: commit nothing (no
		// upstream nobody would close), and give back the session
		// localDecision may have retained after close released.
		locked = false
		f.mu.Unlock()
		f.releaseLocal()
		return
	}
	mode := udpRelay
	switch {
	case unowned:
		mode = udpDrop
		c.stats.udpUnowned.Add(1)
		logx.Logf(logx.Core, "udp flow %d: %s -> %s refused: no owner found (the client retries over TCP)", f.id, f.src, f.dst)
	case localDrop && hostless:
		mode = udpDrop
		c.stats.udpHostless.Add(1)
		logx.Logf(logx.Profile, "deny (local profile %q) -> %s udp: no server name (not a QUIC v1 Initial)", ld.ProfileID, f.dst)
	case localDrop:
		mode = udpDrop
		logx.Logf(logx.Profile, "deny (local profile %q) -> %s udp", ld.ProfileID, host)
	case steer:
		// The retry over TCP is the flow the user sees; this one is not
		// reported locally.
		mode = udpDrop
		f.local = profile.FlowDecision{}
		c.stats.udpSteered.Add(1)
		logx.Logf(logx.Profile, "udp flow %d: QUIC to %s refused so the client retries over TCP (local profile %q wants its bodies)", f.id, host, ld.ProfileID)
	case ld.NeedsMITM:
		// The local layer's request rules, as on TCP: a flow they cannot
		// see into is refused (strict enforce) or labeled unenforceable.
		if ld.Strict && ld.Enforce {
			ld.Block, ld.Result = true, engine.ResultDeny
			mode = udpDrop
			logx.Logf(logx.Profile, "deny (local profile %q) -> %s udp (strict; request rule unenforceable)", ld.ProfileID, host)
		} else if ld.Result == engine.ResultObserve || ld.Result == engine.ResultAllow {
			ld.Result = engine.ResultDenyUnenforceable
		}
		f.local = ld
	}
	if mode == udpRelay && f.ctl != nil {
		mode = udpForward
	}
	pending := f.pending
	f.pending, f.pendingSize = nil, 0
	f.mode = mode
	locked = false
	f.mu.Unlock()
	switch mode {
	case udpDrop:
		if f.ctl != nil {
			if err := f.ctl.Block(); err != nil {
				logx.Logf(logx.Core, "udp flow %d block: %v", f.id, err)
			}
		}
	case udpForward:
		f.forward(pending)
	default:
		for _, p := range pending {
			f.send(p)
		}
	}
}

// forward hands an uninteresting flow back to the platform: the datagrams
// held while deciding go out from the client's socket, then the diversion
// stops. If the first send fails (nothing has left as the client yet), the
// flow is relayed from here instead, so it never changes address mid-
// handshake.
func (f *udpFlow) forward(pending [][]byte) {
	for i, p := range pending {
		if err := f.ctl.Send(p); err != nil {
			if i == 0 {
				logx.Logf(logx.Core, "udp flow %d: send from the client's socket failed (%v); relaying instead", f.id, err)
				f.mu.Lock()
				f.mode = udpRelay
				f.mu.Unlock()
				f.take()
				for _, q := range pending {
					f.send(q)
				}
				return
			}
			logx.Logf(logx.Core, "udp flow %d send: %v", f.id, err)
		}
	}
	if err := f.ctl.Release(); err != nil {
		logx.Logf(logx.Core, "udp flow %d release: %v (its datagrams keep crossing the service)", f.id, err)
		return
	}
	f.c.stats.udpReleased.Add(1)
}

// take tells a platform that holds the flow's datagrams that the capture
// handles them itself from here (UDPTaker).
func (f *udpFlow) take() {
	if t, ok := f.ctl.(UDPTaker); ok {
		t.Take()
	}
}

// send relays one client datagram upstream, opening the upstream socket
// when there is none (first datagram, or after an idle close or an error).
func (f *udpFlow) send(data []byte) {
	up := f.upstreamForSend()
	if up == nil {
		return
	}
	if _, err := up.Write(data); err != nil {
		f.dropUpstream(up)
	}
}

// upstreamForSend returns the upstream socket, opening it when there is
// none; nil when the flow is closing or the dial failed. f.mu is given back
// by a defer (see routeLocked).
func (f *udpFlow) upstreamForSend() *net.UDPConn {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closing.Load() {
		return nil
	}
	up := f.upstream
	if up == nil {
		var err error
		up, err = f.c.dialUDP(f.dst)
		if err != nil {
			logx.Logf(logx.Core, "udp flow %d dial %s: %v", f.id, f.dst, err)
			return nil
		}
		f.upstream = up
		go f.pumpReplies(up)
	}
	f.lastSend = time.Now()
	return up
}

// dialUDP opens a relayed flow's upstream socket (Options.UDPSocketControl
// applied).
func (c *Capture) dialUDP(dst netip.AddrPort) (*net.UDPConn, error) {
	if c.opts.UDPSocketControl == nil {
		return net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
	}
	d := net.Dialer{Control: c.opts.UDPSocketControl}
	conn, err := d.Dial("udp", dst.String())
	if err != nil {
		return nil, err
	}
	up, ok := conn.(*net.UDPConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("not a UDP socket")
	}
	return up, nil
}

// pumpReplies relays the upstream's datagrams to the client until the socket
// is closed, fails, or idles out.
func (f *udpFlow) pumpReplies(up *net.UDPConn) {
	defer f.dropUpstream(up)
	defer f.recovered() // server bytes (the key-exchange reader parses them)
	buf := make([]byte, 65535)
	kex := f.kex.Load()
	for {
		_ = up.SetReadDeadline(time.Now().Add(udpUpstreamIdle))
		n, err := up.Read(buf)
		if n > 0 {
			f.bytesIn.Add(int64(n))
			kex.Server(buf[:n])
			if rerr := f.reply(buf[:n]); rerr != nil {
				logx.Logf(logx.Core, "udp flow %d reply: %v", f.id, rerr)
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				f.mu.Lock()
				idle := time.Since(f.lastSend) >= udpUpstreamIdle
				f.mu.Unlock()
				if !idle {
					continue
				}
			}
			return
		}
	}
}

// dropUpstream closes up if it is still the flow's upstream.
func (f *udpFlow) dropUpstream(up *net.UDPConn) {
	f.mu.Lock()
	if f.upstream == up {
		f.upstream = nil
	}
	f.mu.Unlock()
	_ = up.Close()
}

// resolveIdentity attributes the flow to the owner the platform recorded,
// or to the one Hint.Lookup finds.
func (f *udpFlow) resolveIdentity() {
	defer f.recovered() // runs last: identityDone is closed first
	defer f.identityOnce.Do(func() { close(f.identityDone) })
	c := f.c
	res, known := f.hint.Owner, f.hint.OwnerKnown
	if !known && f.hint.Lookup != nil {
		res, known = f.hint.Lookup()
	}
	if !known {
		f.noProcess.Store(res.NoProcess)
		c.stats.unattributed.Add(1)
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
	f.sessionID = o.sessionID
	f.uid, f.uidKnown = uid, uidKnown
	f.mu.Unlock()
	id, _, valid, ok := c.identify(res, f.done)
	if !ok {
		return
	}
	if valid {
		f.mu.Lock()
		f.identity = id
		f.mu.Unlock()
	}
	f.attributed.Store(true)
}

func (f *udpFlow) getIdentity() engine.Identity {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.identity
}

func (f *udpFlow) waitIdentity(d time.Duration) bool {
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

// emitNetEvent is flow.emitNetEvent for a UDP flow.
func (f *udpFlow) emitNetEvent(phase string) bool {
	f.mu.Lock()
	ev := netEvent{
		proto: "udp", dst: f.dst, host: f.host,
		identity: f.identity, sessionID: f.sessionID, openedAt: f.openedAt,
		connID: f.c.connID("u", f.id), phase: phase,
		local: f.local, uid: f.uid, tls: f.kex.Load().Info(),
	}
	f.mu.Unlock()
	ev.bytesIn, ev.bytesOut = f.bytesIn.Load(), f.bytesOut.Load()
	return f.c.emitNet(ev)
}

// close ends the flow (idempotent): closes the upstream, waits (bounded) for
// a pending attribution so a short flow is still reported, emits the net
// event and forgets the flow.
func (f *udpFlow) close() {
	f.closeOnce.Do(func() {
		f.closing.Store(true)
		f.mu.Lock()
		up := f.upstream
		f.upstream = nil
		f.mode = udpDrop
		f.pending = nil
		f.mu.Unlock()
		if up != nil {
			_ = up.Close()
		}
		timer := time.NewTimer(f.c.opts.IdentityWait)
		select {
		case <-f.identityDone:
		case <-timer.C:
		}
		timer.Stop()
		f.emitNetEvent("close")
		f.releaseLocal()
		close(f.done)
		f.c.flowsMu.Lock()
		if f.c.udpFlows[f.key] == f {
			delete(f.c.udpFlows, f.key)
		}
		f.c.flowsMu.Unlock()
	})
}
