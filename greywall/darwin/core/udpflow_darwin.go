package main

/*
#include <stdint.h>
#include <stdlib.h>

// Callback the host (Swift) registers so Go can push upstream->client datagrams
// back into the NE UDP flow. Unlike the TCP write callback, each invocation is
// exactly one datagram (UDP is message-oriented): the host writes it to the
// flow's remote endpoint.
typedef void (*gw_udp_write_cb)(uint64_t flow_id, const uint8_t *buf, int len);

static void gw_invoke_udp_write(gw_udp_write_cb cb, uint64_t flow_id, const uint8_t *buf, int len) {
    if (cb != NULL) {
        cb(flow_id, buf, len);
    }
}

// Callback for a datagram that came from an address other than the flow's
// first remote: the host writes it to the client as sent by host:port. One
// client socket can talk to many remotes (see udpFlow.sock).
typedef void (*gw_udp_write_from_cb)(uint64_t flow_id, const char *host, int port, const uint8_t *buf, int len);

static void gw_invoke_udp_write_from(gw_udp_write_from_cb cb, uint64_t flow_id, const char *host, int port, const uint8_t *buf, int len) {
    if (cb != NULL) {
        cb(flow_id, host, port, buf, len);
    }
}
*/
import "C"

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/panics"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/quic"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// udpWriteCB delivers upstream->client datagrams to the host (set by
// gw_set_udp_write_cb). Flow teardown reuses the TCP close callback via hostClose
// — "tear down flow id" is identical for both flow kinds, and NE flow ids are
// unique across TCP and UDP, so the host maps the id to whichever flow it is.
var udpWriteCB C.gw_udp_write_cb

//export gw_set_udp_write_cb
func gw_set_udp_write_cb(cb C.gw_udp_write_cb) {
	udpWriteCB = cb
}

// hostUDPWriteFn is swappable in tests (mirrors hostWriteFn); production stores
// the cgo bridge below.
var hostUDPWriteFn atomic.Value // func(uint64, []byte)

func init() {
	hostUDPWriteFn.Store(func(id uint64, data []byte) { cgoHostUDPWrite(id, data) })
}

// hostUDPWrite delivers one upstream datagram to the host for flow id.
func hostUDPWrite(id uint64, data []byte) { hostUDPWriteFn.Load().(func(uint64, []byte))(id, data) }

var udpWriteFromCB C.gw_udp_write_from_cb

//export gw_set_udp_write_from_cb
func gw_set_udp_write_from_cb(cb C.gw_udp_write_from_cb) {
	udpWriteFromCB = cb
}

// hostUDPWriteFromFn is empty in production (the cgo callback runs); only a
// test stores it.
var hostUDPWriteFromFn atomic.Value // func(uint64, netip.AddrPort, []byte)

// hostUDPWriteFrom delivers one datagram that src sent, src not being the
// flow's first remote.
func hostUDPWriteFrom(id uint64, src netip.AddrPort, data []byte) {
	if len(data) == 0 {
		return
	}
	if f, ok := hostUDPWriteFromFn.Load().(func(uint64, netip.AddrPort, []byte)); ok {
		f(id, src, data)
		return
	}
	host := C.CString(src.Addr().String())
	defer C.free(unsafe.Pointer(host))
	C.gw_invoke_udp_write_from(udpWriteFromCB, C.uint64_t(id), host, C.int(src.Port()),
		(*C.uint8_t)(unsafe.Pointer(&data[0])), C.int(len(data)))
}

func cgoHostUDPWrite(id uint64, data []byte) {
	if len(data) == 0 {
		return
	}
	C.gw_invoke_udp_write(udpWriteCB, C.uint64_t(id), (*C.uint8_t)(unsafe.Pointer(&data[0])), C.int(len(data)))
}

// udpMode is a UDP flow's routing state. A flow starts classifying (buffering the
// first datagrams while it reads the QUIC Initial SNI), then commits to exactly
// one of: MITM (terminate QUIC, capture, relay) or transparent relay.
type udpMode int

const (
	udpClassifying udpMode = iota
	udpMITM
	udpRelay
)

// udpClassifyMaxDatagrams / udpClassifyMaxBytes bound how much of a flow's opening
// is buffered while classifying. A QUIC ClientHello arrives within the first few
// datagrams; anything that hasn't classified by then (non-QUIC, or a ClientHello
// with no SNI) falls through to transparent relay.
const (
	udpClassifyMaxDatagrams = 4
	udpClassifyMaxBytes     = 8192
)

// udpFlow is one intercepted UDP flow (e.g. a QUIC connection). See udpMode for
// the lifecycle; the routing seams (classify/decideMITM/mitmStarter/relayStarter)
// default to the production implementations and are overridden in tests.
type udpFlow struct {
	id      uint64
	dstIP   string
	dstPort int

	openedAt   time.Time
	pid        int
	pidVersion uint32
	bytesIn    atomic.Int64 // upstream -> client
	bytesOut   atomic.Int64 // client -> upstream

	classify     func([]byte) (sni string, done bool)
	resolveMITM  func(fs *udpFlow, sni string) (mitm bool)
	mitmStarter  func(fs *udpFlow, sni string, buffered [][]byte)
	relayStarter func(fs *udpFlow, buffered [][]byte)

	mu       sync.Mutex
	mode     udpMode
	sniffer  *quic.Sniffer
	buffered [][]byte
	bufBytes int
	adapter  *udpPacketConn
	upstream *net.UDPConn // relay mode: sock (the first remote's datagrams go out there)
	// sock is the flow's one upstream socket, not connected, made at the
	// first need (socket). One client socket can talk to many remotes: the
	// system gives this flow ALL datagrams of a client socket whose first
	// datagram went to port 443, also those to other addresses and ports (a
	// VPN client that sends WireGuard packets and port-443 helper traffic
	// from one socket). Each datagram must go to its own destination, and
	// all from one local port, so that the address a STUN server reports is
	// the one the peers see.
	sock *net.UDPConn
	// first is dstIP:dstPort, the remote of the flow's first datagram: the
	// only one that is classified and can be intercepted.
	first netip.AddrPort
	// multi: the client sent to a second remote, so its socket is not
	// connected and takes datagrams from any address. Before that only
	// first's datagrams go back to the client (as with a connected socket).
	multi    bool
	profile  appProfile           // resolved source-binary identity
	verified bool                 // profile's code signature passed validation (learned-bypass key)
	sess     flowSession          // the flow's session reference (local_darwin.go)
	domain   string               // sniffed SNI, for the net-event Domain (empty if none)
	local    profile.FlowDecision // local layer verdict, set by resolveUDPMITM
	uid      uint32
	boundIf  uint32 // interface the client bound the flow to, 0 = none
	// The key exchange (nil: not QUIC v1).
	kex atomic.Pointer[quic.Kex]

	identityDone chan struct{} // closed once identity resolution finishes
	identityOnce sync.Once

	sendErrLogged atomic.Bool // sendUpstream logs its first error only

	done      chan struct{}
	closeOnce sync.Once
	emitOnce  sync.Once // guards the single close-time net event
	connID    string    // names the connection in its net events
	beat      netBeat   // the heartbeat's state (netlifecycle_darwin.go)
}

var (
	udpFlowsMu sync.Mutex
	udpFlows   = map[uint64]*udpFlow{}
)

// gw_udp_open registers a UDP flow. token is the flow's kernel audit token (see
// gw_flow_open). The upstream isn't dialed and no QUIC server is started yet — the
// flow classifies from its first datagrams first (see onDatagram).
//
//export gw_udp_open
func gw_udp_open(flowID C.uint64_t, token *C.uint8_t, tokenLen C.int, host *C.char, port C.int, boundIf C.uint32_t) C.int {
	var tokenBytes []byte
	if tokenLen > 0 {
		tokenBytes = C.GoBytes(unsafe.Pointer(token), tokenLen)
	}
	return C.int(openUDPFlowOn(uint64(flowID), tokenBytes, C.GoString(host), int(port), uint32(boundIf)))
}

// openUDPFlow registers a classifying UDP flow. Split from the cgo wrapper so it's
// exercisable from tests with Go types. Always returns 0: there's no dial to fail
// at open (it's deferred to the routing decision).
func openUDPFlow(id uint64, token []byte, dstIP string, dstPort int) int {
	return openUDPFlowOn(id, token, dstIP, dstPort, 0)
}

// openUDPFlowOn is openUDPFlow for a flow that its client bound to the
// interface with index boundIf (0 = not bound). The flow's upstream sockets
// (relay and QUIC interception) are bound to the same interface.
func openUDPFlowOn(id uint64, token []byte, dstIP string, dstPort int, boundIf uint32) int {
	pid, pidVersion := auditTokenIDs(token)
	fs := &udpFlow{
		id:           id,
		connID:       netConnID("u", id),
		boundIf:      boundIf,
		dstIP:        dstIP,
		dstPort:      dstPort,
		openedAt:     time.Now(),
		pid:          pid,
		pidVersion:   pidVersion,
		uid:          auditTokenUID(token),
		sniffer:      quic.NewSniffer(),
		identityDone: make(chan struct{}),
		done:         make(chan struct{}),
	}
	if a, err := netip.ParseAddr(dstIP); err == nil && dstPort > 0 && dstPort <= 65535 {
		fs.first = netip.AddrPortFrom(a.Unmap(), uint16(dstPort))
	}
	fs.classify = fs.classifyQUIC
	fs.resolveMITM = resolveUDPMITM
	fs.mitmStarter = startUDPMITM
	fs.relayStarter = startUDPRelay

	udpFlowsMu.Lock()
	udpFlows[id] = fs
	udpFlowsMu.Unlock()

	// Resolve identity off the datagram path (mirrors flowState); classification
	// buffers the opening datagrams meanwhile, so it's usually ready by decision.
	go fs.resolveIdentity(token)
	return 0
}

// gw_udp_datagram delivers one client->upstream datagram read off the NE flow.
//
//export gw_udp_datagram
func gw_udp_datagram(flowID C.uint64_t, buf *C.uint8_t, length C.int) {
	if length <= 0 {
		return
	}
	udpDatagram(uint64(flowID), C.GoBytes(unsafe.Pointer(buf), length))
}

// udpDatagram routes one client datagram to the flow's state machine.
func udpDatagram(id uint64, data []byte) {
	fs := lookupUDP(id)
	if fs == nil {
		return
	}
	// Called from the host's thread through cgo: a Go panic here would end
	// the network extension. It ends this flow instead (asynchronously: the
	// host's close callback must not re-enter on this thread). onDatagram
	// takes fs.mu only in routeLocked, which unlocks by defer.
	defer func() {
		if p := recover(); p != nil {
			panics.Log(fs.name(), "flow closed", p)
			go fs.closeAndNotify()
		}
	}()
	fs.onDatagram(data)
}

// classifyQUIC is the production classifier: the QUIC Initial parser. A flow
// whose first datagram is not a QUIC Initial is settled at once (relay): it
// is not QUIC, and its datagrams (a STUN request) must not wait for the cap.
// Called with fs.mu held (classifyLocked).
func (fs *udpFlow) classifyQUIC(data []byte) (sni string, done bool) {
	sni, done = fs.sniffer.Feed(data)
	if !done && fs.sniffer.DCID() == nil {
		return "", true
	}
	return sni, done
}

func (fs *udpFlow) name() string { return "udp flow " + strconv.FormatUint(fs.id, 10) }

// recovered ends the flow after a panic in one of its goroutines. It must
// not run while fs.mu is held.
func (fs *udpFlow) recovered() {
	if p := recover(); p != nil {
		panics.Log(fs.name(), "flow closed", p)
		fs.closeAndNotify()
	}
}

// classifyLocked runs the classifier (the QUIC Initial parser); fs.mu is
// held. A panic is recovered here, where the lock is known to be held, and
// reported as !ok: the caller drops the flow.
func (fs *udpFlow) classifyLocked(data []byte) (sni string, done, ok bool) {
	defer func() {
		if p := recover(); p != nil {
			panics.Log(fs.name(), "flow dropped", p)
			sni, done, ok = "", true, false
		}
	}()
	sni, done = fs.classify(data)
	return sni, done, true
}

// newKexLocked starts the key-exchange reader; fs.mu is held. A panic
// leaves the flow without one (nil reads nothing).
func (fs *udpFlow) newKexLocked() (k *quic.Kex) {
	defer func() {
		if p := recover(); p != nil {
			panics.Log(fs.name(), "key exchange not read", p)
			k = nil
		}
	}()
	return quic.NewKex(fs.sniffer)
}

// onDatagram drives the flow's routing. The host delivers a flow's datagrams
// serially, so classification needs no cross-datagram locking beyond guarding the
// shared mode/adapter/upstream against close and the relay/MITM readers.
func (fs *udpFlow) onDatagram(data []byte) {
	fs.bytesOut.Add(int64(len(data))) // client -> server, counted once on arrival
	fs.kex.Load().Client(data)        // nil until classified
	r := fs.routeLocked(data)
	switch {
	case r.closeFlow:
		go fs.closeAndNotify()
	case r.adapter != nil:
		r.adapter.Push(data)
	case r.upstream != nil:
		fs.sendUpstream(r.upstream, fs.first, data)
	case r.decided:
		if r.sni != "" {
			if fs.resolveMITM(fs, r.sni) {
				fs.mitmStarter(fs, r.sni, r.buffered)
				return
			}
		}
		fs.relayStarter(fs, r.buffered)
	}
}

// udpRoute is what onDatagram does after routeLocked, without fs.mu.
type udpRoute struct {
	adapter   *udpPacketConn // MITM: push the datagram
	upstream  *net.UDPConn   // relay: write the datagram
	decided   bool           // classified: start the MITM or the relay
	sni       string
	buffered  [][]byte
	closeFlow bool // the classifier panicked: drop the flow
}

// routeLocked does the part of onDatagram that needs fs.mu. The lock is
// given back by a defer, so a panic here never leaves it held and
// udpDatagram's recover can always close the flow.
func (fs *udpFlow) routeLocked(data []byte) (r udpRoute) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	switch fs.mode {
	case udpMITM:
		r.adapter = fs.adapter
		return r
	case udpRelay:
		r.upstream = fs.upstream
		return r
	}

	// Classifying: buffer the datagram and try to read the SNI.
	cp := append([]byte(nil), data...)
	fs.buffered = append(fs.buffered, cp)
	fs.bufBytes += len(cp)
	sni, done, ok := fs.classifyLocked(data)
	if !ok {
		fs.buffered, fs.bufBytes, fs.sniffer = nil, 0, nil
		r.closeFlow = true
		return r
	}
	decided := sni != "" || done ||
		len(fs.buffered) >= udpClassifyMaxDatagrams || fs.bufBytes >= udpClassifyMaxBytes
	if !decided {
		return r
	}
	r.decided, r.sni, r.buffered = true, sni, fs.buffered
	fs.buffered = nil
	// The SNI can come before the whole
	// ClientHello; Kex reads on (bounded).
	fs.kex.Store(fs.newKexLocked())
	fs.sniffer = nil // done classifying; release the fragment buffer
	fs.domain = sni  // net-event Domain (empty for non-QUIC / no-SNI)
	return r
}

// resolveUDPMITM gates QUIC interception. MITM requires a configured engine,
// a host that is not on the learned bypass, and — once identity resolves
// (bounded wait) — a local profile that wants the host's bodies.
// Mirrors the TCP shouldMITM gate; a slow or unresolved
// identity falls through to transparent relay (fail-open, like TCP).
func resolveUDPMITM(fs *udpFlow, sni string) bool {
	e := proxyEngine
	if e == nil {
		return false
	}
	if !fs.waitIdentity(identityWaitForMITM) {
		auditFlow(audit.IdentityUnresolved, fs.uid, engine.Identity{}, sni,
			"QUIC: identity unresolved in time; relayed without interception")
		return false
	}
	// Host-aware: a destination the profile does not want bodies for is not
	// intercepted (relays transparently), mirroring the TCP gate.
	id := fs.getProfile().engineIdentity()
	ld := localFlow(fs.uid, id, sni)
	fs.mu.Lock()
	fs.local = ld
	verified := fs.verified
	fs.sess.retain(sessionID(fs.pid, fs.pidVersion), fs.uid, id, verified) // Not after teardown
	fs.mu.Unlock()
	if !ld.CaptureBodies {
		return false
	}
	if !e.MITMEnabled() {
		auditFlow(audit.NoCA, fs.uid, id, sni, "QUIC: bodies wanted, but MITM is off")
		return false
	}
	if learnedBypass(fs.uid, id, verified, sni, fs.pid) { // as the TCP gate
		return false
	}
	return true
}

// resolveIdentity resolves the flow's source-binary identity off the datagram
// path and stores it, signalling identityDone. Mirrors flowState.resolveIdentityAsync
// (minus the engine upstream-enrichment the byte-engine path needs).
func (fs *udpFlow) resolveIdentity(token []byte) {
	defer fs.recovered() // runs last: identityDone is closed first
	defer fs.identityOnce.Do(func() { close(fs.identityDone) })
	if len(token) == 0 {
		return
	}
	profile, cdhash := resolveToken(token)
	fs.mu.Lock()
	fs.profile = profile
	fs.verified = cdhash != ""
	fs.mu.Unlock()
}

func (fs *udpFlow) getProfile() appProfile {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.profile
}

// emitNetEvent buffers a net event of the flow and reports whether it did,
// mirroring flowState.emitNetEvent (see there for phase) — so a QUIC
// connection the local layer matched appears with its domain (sniffed SNI),
// byte counts and duration. The close caller guards with emitOnce.
func (fs *udpFlow) emitNetEvent(phase string) bool {
	if proxyEngine == nil {
		return false
	}
	fs.mu.Lock()
	domain := fs.domain
	fs.mu.Unlock()
	id := fs.getProfile().engineIdentity()
	ld := localFlow(fs.uid, id, domain)
	if ld.Block {
		// QUIC flows are never blocked at connect, so a deny is reported
		// as deny_unenforceable.
		ld.Result = engine.ResultDenyUnenforceable
	}
	local := udpLocalTag(ld, id, fs.uid, fs.isVerified(), fs.kex.Load().Info())
	if local == nil {
		return false
	}
	return appendNetEvent(endpointwire.NetEventFrame{
		TS:        time.Now().UnixMilli(),
		Kind:      endpointwire.NetEventKind,
		SessionID: sessionID(fs.pid, fs.pidVersion),
		ConnID:    fs.connID,
		Local:     local,
		Payload: endpointwire.NetEventPayload{
			DestIP:     fs.dstIP,
			DestPort:   fs.dstPort,
			Domain:     domain,
			Protocol:   "udp",
			BytesIn:    fs.bytesIn.Load(),
			BytesOut:   fs.bytesOut.Load(),
			DurationMs: time.Since(fs.openedAt).Milliseconds(),
			Result:     engine.ResultObserve,
			Phase:      phase,
		},
	})
}

// waitIdentity blocks until identity resolution finishes, the deadline elapses,
// or the flow is torn down; true only if identity actually resolved.
func (fs *udpFlow) waitIdentity(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-fs.identityDone:
		return true
	case <-timer.C:
		return false
	case <-fs.done:
		return false
	}
}

// startUDPMITM terminates the flow's QUIC connection through an in-process HTTP/3
// MITM (serveQUICMITM), replaying the buffered client datagrams into it. Runs the
// server on its own goroutine; teardown when it returns.
func startUDPMITM(fs *udpFlow, sni string, buffered [][]byte) {
	adapter := newUDPPacketConn(fs.id)
	adapter.SentToClient = func(n int) { fs.bytesIn.Add(int64(n)) } // server -> client
	fs.mu.Lock()
	fs.mode = udpMITM
	fs.adapter = adapter
	fs.mu.Unlock()

	// The upstream connection's key exchange.
	upstream := newQUICUpstream(fs.dstIP, fs.dstPort, sni, fs.boundIf, fs.kex.Load().Upstream)
	// Per-request host gate: ask the local layer about each request's
	// :authority (which can differ from the connection SNI on a coalesced
	// HTTP/3 connection), mirroring the TCP MITM's LocalCapture check.
	// A request of a host the profile wants no bodies for is relayed but
	// not captured.
	identity := fs.getProfile().engineIdentity()
	capture := func(host string) bool {
		return localFlow(fs.uid, identity, host).CaptureBodies
	}
	go func() {
		defer func() { _ = upstream.Close() }()
		defer fs.recovered()
		// The SessionID (process tag) attributes each captured transaction to
		// this flow, same as the TCP path.
		if err := serveQUICMITM(adapter, fs.dstIP, fs.dstPort, sni, sessionID(fs.pid, fs.pidVersion), capture, upstream, fs.kex.Load()); err != nil {
			logf(catCore, "udp flow %d quic mitm ended: %v", fs.id, err)
		}
		fs.closeAndNotify()
	}()
	for _, d := range buffered {
		adapter.Push(d)
	}
}

// startUDPRelay relays the first remote's datagrams transparently through the
// flow's socket, flushing the buffered client datagrams first. Used for
// non-QUIC UDP, QUIC with no SNI, and hosts we don't MITM — so nothing is
// dropped or degraded.
func startUDPRelay(fs *udpFlow, buffered [][]byte) {
	if !fs.first.IsValid() {
		logf(catCore, "udp flow %d: remote %q is not an address; flow closed", fs.id, fs.dstIP)
		fs.closeAndNotify()
		return
	}
	conn, err := fs.socket()
	if err != nil {
		logf(catCore, "udp flow %d socket for %s:%d failed%s: %v", fs.id, fs.dstIP, fs.dstPort, boundNote(fs.boundIf), err)
		fs.closeAndNotify()
		return
	}
	fs.mu.Lock()
	fs.mode = udpRelay
	fs.upstream = conn
	fs.mu.Unlock()

	for _, d := range buffered { // bytes counted on arrival in onDatagram
		fs.sendUpstream(conn, fs.first, d)
	}
}

// socket returns the flow's upstream socket and makes it at the first call
// (with its reader). It fails for a flow that is closed.
func (fs *udpFlow) socket() (*net.UDPConn, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	select {
	case <-fs.done: // teardown closes fs.done before it reads fs.sock
		return nil, net.ErrClosed
	default:
	}
	if fs.sock != nil {
		return fs.sock, nil
	}
	c, err := listenUDPOn(fs.boundIf) // not connected: one local port for all remotes
	if err != nil {
		return nil, err
	}
	fs.sock = c
	go fs.pumpInbound(c)
	return c, nil
}

// sendUpstream writes one datagram to dst. A failed send is a lost datagram,
// not the end of the flow: one remote that cannot be reached (an ICE
// candidate on another network, the network gone for a moment) must not cut
// the client's other remotes. The client's close ends the flow.
func (fs *udpFlow) sendUpstream(c *net.UDPConn, dst netip.AddrPort, data []byte) {
	if _, err := c.WriteToUDPAddrPort(data, dst); err != nil && !errors.Is(err, net.ErrClosed) {
		if fs.sendErrLogged.CompareAndSwap(false, true) {
			logf(catCore, "udp flow %d send to %s failed (logged once per flow): %v", fs.id, dst, err)
		}
	}
}

// gw_udp_datagram_to delivers one client datagram for host:port, an address
// other than the flow's first remote (those come through gw_udp_datagram).
//
//export gw_udp_datagram_to
func gw_udp_datagram_to(flowID C.uint64_t, host *C.char, port C.int, buf *C.uint8_t, length C.int) {
	if length <= 0 || port <= 0 || port > 65535 {
		return
	}
	a, err := netip.ParseAddr(C.GoString(host))
	if err != nil {
		return
	}
	udpDatagramTo(uint64(flowID), netip.AddrPortFrom(a.Unmap(), uint16(port)), C.GoBytes(unsafe.Pointer(buf), length))
}

// udpDatagramTo relays one client datagram to dst through the flow's socket.
// Only the first remote is classified: this one goes out at once.
func udpDatagramTo(id uint64, dst netip.AddrPort, data []byte) {
	fs := lookupUDP(id)
	if fs == nil {
		return
	}
	if dst == fs.first {
		udpDatagram(id, data)
		return
	}
	defer func() { // called from the host's thread, as udpDatagram
		if p := recover(); p != nil {
			panics.Log(fs.name(), "flow closed", p)
			go fs.closeAndNotify()
		}
	}()
	fs.bytesOut.Add(int64(len(data)))
	c, err := fs.socket()
	if err != nil {
		return // the flow is closed
	}
	fs.mu.Lock()
	fs.multi = true
	fs.mu.Unlock()
	fs.sendUpstream(c, dst, data)
}

// pumpInbound gives the datagrams that come to the flow's socket back to
// the client, each with its source, until the socket closes.
func (fs *udpFlow) pumpInbound(c *net.UDPConn) {
	defer fs.recovered()
	buf := make([]byte, 65535) // max UDP payload
	for {
		n, src, err := c.ReadFromUDPAddrPort(buf)
		if n > 0 {
			src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
			fs.mu.Lock()
			mode, multi := fs.mode, fs.multi
			fs.mu.Unlock()
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			switch {
			case src == fs.first:
				// In MITM mode the socket never sent to the first remote (the
				// QUIC upstream has its own socket): such a datagram is not an
				// answer, and the client's QUIC connection is the MITM's.
				if mode != udpMITM {
					fs.bytesIn.Add(int64(n))
					fs.kex.Load().Server(pkt)
					hostUDPWrite(fs.id, pkt)
				}
			case multi:
				fs.bytesIn.Add(int64(n))
				hostUDPWriteFrom(fs.id, src, pkt)
			}
		}
		if err != nil {
			select {
			case <-fs.done: // already closing; the Close() woke this Read
			default:
				fs.closeAndNotify()
			}
			return
		}
	}
}

// gw_udp_close tears down a UDP flow the host is closing (no callback back).
//
//export gw_udp_close
func gw_udp_close(flowID C.uint64_t) {
	if fs := lookupUDP(uint64(flowID)); fs != nil {
		fs.close()
	}
}

func (fs *udpFlow) teardown() {
	fs.emitOnce.Do(func() { fs.emitNetEvent("close") }) // the connection's last net event
	close(fs.done)
	fs.mu.Lock()
	adapter, sock := fs.adapter, fs.sock
	fs.mu.Unlock()
	if adapter != nil {
		_ = adapter.Close()
	}
	if sock != nil {
		_ = sock.Close()
	}
	udpFlowsMu.Lock()
	delete(udpFlows, fs.id)
	udpFlowsMu.Unlock()
	fs.mu.Lock()
	release := fs.sess.close()
	fs.mu.Unlock()
	if release {
		releaseSession(sessionID(fs.pid, fs.pidVersion))
	}
}

func (fs *udpFlow) close() {
	fs.closeOnce.Do(fs.teardown)
}

// closeAndNotify tears down the flow and, if this call closed it, asks the host
// to tear down its side too (Go-initiated close: upstream error / MITM ended).
// Mirrors the TCP closeAndNotify; the notify runs outside closeOnce so a reentrant
// gw_udp_close lands on the no-op close() path.
func (fs *udpFlow) closeAndNotify() {
	closedHere := false
	fs.closeOnce.Do(func() {
		closedHere = true
		fs.teardown()
	})
	if closedHere {
		hostClose(fs.id)
	}
}

// isVerified reports whether the flow's code signature passed validation.
func (fs *udpFlow) isVerified() bool {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.verified
}

func lookupUDP(id uint64) *udpFlow {
	udpFlowsMu.Lock()
	defer udpFlowsMu.Unlock()
	return udpFlows[id]
}

// udpLocalTag is netLocalTag with the flow's key exchange (device-only like the rest of the tag).
func udpLocalTag(ld profile.FlowDecision, id engine.Identity, uid uint32, verified bool, kex *endpointwire.TLSInfo) *endpointwire.LocalTag {
	t := netLocalTag(ld, id, uid, verified)
	if t != nil {
		t.TLS = kex
	}
	return t
}
