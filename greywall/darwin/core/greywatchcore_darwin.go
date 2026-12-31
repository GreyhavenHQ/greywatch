package main

/*
#include <stdint.h>
#include <stdlib.h>

// Callback the host (Swift) registers so Go can push upstream->client bytes
// back into the NE flow. A call with buf==NULL && len==0 signals upstream EOF.
typedef void (*gw_write_cb)(uint64_t flow_id, const uint8_t *buf, int len);

// Callback the host registers to surface Go log lines via unified logging. The
// category lets the host route lines to distinct os_log categories (core /
// profile / flow / data) so they can be streamed/filtered independently.
typedef void (*gw_log_cb)(const char *category, const char *msg);

static void gw_invoke_write(gw_write_cb cb, uint64_t flow_id, const uint8_t *buf, int len) {
    if (cb != NULL) {
        cb(flow_id, buf, len);
    }
}

static void gw_invoke_log(gw_log_cb cb, const char *category, const char *msg) {
    if (cb != NULL) {
        cb(category, msg);
    }
}

// Callback the host registers so Go can ask it to fully tear down a flow (e.g.
// the upstream dial failed). Distinct from the EOF write (NULL,0), which only
// closes the flow's write side.
typedef void (*gw_close_cb)(uint64_t flow_id);

static void gw_invoke_close(gw_close_cb cb, uint64_t flow_id) {
    if (cb != NULL) {
        cb(flow_id);
    }
}

// Callback the host registers so Go can tell it that the upstream of a TCP
// flow is connected: the host opens the flow to the client only then (a
// client must not see "connected" for a server that cannot be reached).
typedef void (*gw_open_cb)(uint64_t flow_id);

static void gw_invoke_open(gw_open_cb cb, uint64_t flow_id) {
    if (cb != NULL) {
        cb(flow_id);
    }
}

// Callback the host registers so Go can ask for the next client read of a
// TCP flow, after gw_flow_inbound returned 0 (queue full).
typedef void (*gw_read_cb)(uint64_t flow_id);

static void gw_invoke_read(gw_read_cb cb, uint64_t flow_id) {
    if (cb != NULL) {
        cb(flow_id);
    }
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/panics"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/plainhttp"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/sniff"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/tlskex"
)

var (
	writeCB C.gw_write_cb
	logCB   C.gw_log_cb
	closeCB C.gw_close_cb
	openCB  C.gw_open_cb
	readCB  C.gw_read_cb

	flowsMu sync.Mutex
	flows   = map[uint64]*flowState{}
)

type flowState struct {
	id      uint64
	dstIP   string
	dstPort int

	// Net-event accounting (see emitNetEvent). openedAt, pid and pidVersion are
	// set once at gw_flow_open (before any goroutine), so they need no lock; the
	// byte counters are atomic (written by the pumps, read at close).
	openedAt   time.Time
	pid        int
	pidVersion uint32
	bytesIn    atomic.Int64 // upstream -> client (received by the originating process)
	bytesOut   atomic.Int64 // client -> upstream (sent by the originating process)

	upstream  net.Conn
	outbound  chan []byte   // client -> upstream
	writeDone chan struct{} // host signals a flow.write completed (backpressure)
	done      chan struct{}
	closeOnce sync.Once
	emitOnce  sync.Once // guards the single close-time net event

	clientDone     chan struct{} // host signals the client half-closed (EOF)
	clientDoneOnce sync.Once

	// inMu guards readPaused together with the length of outbound: the
	// host reads the client only while the queue has room (gw_flow_inbound
	// never blocks the host's thread).
	inMu       sync.Mutex
	readPaused bool // the queue was full: the host waits for hostRead

	hostOpenedC    chan struct{} // closed when the host opened the flow to the client
	hostOpenedOnce sync.Once

	identityDone     chan struct{} // closed once identity resolution finishes
	identityDoneOnce sync.Once

	mu            sync.Mutex // guards profile + profileCdhash + host + proto + local
	profileCdhash string     // resolved off the relay path, may be set late
	profile       appProfile // full resolved identity, may be set late
	host          string     // sniffed SNI / HTTP Host, set after collectSniff
	proto         string     // sniffed protocol classification (tls|http|other)
	// local is the local layer's verdict (local_darwin.go), resolved once in
	// connectAndRelay and reused by emitNetEvent.
	local    profile.FlowDecision
	localSet bool
	sess     flowSession // the flow's session reference (local_darwin.go)
	uid      uint32      // effective uid of the source process (audit token)
	// boundIf is the index of the interface the client bound the flow to
	// itself, 0 if it did not. The upstream connections use the same one.
	boundIf uint32
	// rec records the raw TLS bytes for the key-log tier (tlsrec_darwin.go),
	// nil when not recording. Set under mu; ended by close.
	rec       *tlsRecorder
	recClosed bool
	// plain reads a plain HTTP flow
	// (plain_darwin.go).
	plain atomic.Pointer[plainhttp.Tap]
	// The key exchange. kex reads a TLS flow's
	// hellos off the relay; mitmTLS is the intercepted flow's upstream
	// handshake (it wins over kex).
	kex     atomic.Pointer[tlskex.Tracker]
	mitmTLS atomic.Pointer[endpointwire.TLSInfo]
	// bypassRetry: the flow is intercepted to test its learned bypass
	// (shouldMITM); cleared by the first result.
	bypassRetry atomic.Uint64

	sniffer []byte // client bytes buffered while sniffing the destination name
}

// tlsInfo is the flow's key exchange so far; nil
// when the flow is not TLS.
func (fs *flowState) tlsInfo() *endpointwire.TLSInfo {
	if in := fs.mitmTLS.Load(); in != nil {
		return in
	}
	return fs.kex.Load().Info()
}

// resolveLocal evaluates the local layer for this flow once identity is in,
// caches the verdict, and registers the session for the HTTP callbacks.
func (fs *flowState) resolveLocal(host string) profile.FlowDecision {
	id := fs.getProfile().engineIdentity()
	ld := localFlow(fs.uid, id, host)
	verified := fs.getProfileCdhash() != ""
	fs.mu.Lock()
	fs.local, fs.localSet = ld, true
	fs.sess.retain(sessionID(fs.pid, fs.pidVersion), fs.uid, id, verified)
	fs.mu.Unlock()
	return ld
}

// releaseLocalSession drops the flow's session reference, if it took one.
func (fs *flowState) releaseLocalSession() {
	fs.mu.Lock()
	r := fs.sess.close()
	fs.mu.Unlock()
	if r {
		releaseSession(sessionID(fs.pid, fs.pidVersion))
	}
}

func (fs *flowState) setLocal(ld profile.FlowDecision) {
	fs.mu.Lock()
	fs.local = ld
	fs.mu.Unlock()
}

func (fs *flowState) getLocal() (profile.FlowDecision, bool) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.local, fs.localSet
}

func (fs *flowState) setSniffed(host, proto string) {
	fs.mu.Lock()
	fs.host = host
	fs.proto = proto
	fs.mu.Unlock()
}

func (fs *flowState) getSniffed() (host, proto string) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.host, fs.proto
}

func (fs *flowState) setProfile(p appProfile, cdhash string) {
	fs.mu.Lock()
	fs.profile = p
	fs.profileCdhash = cdhash
	fs.mu.Unlock()
}

func (fs *flowState) getProfile() appProfile {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.profile
}

func (fs *flowState) getProfileCdhash() string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.profileCdhash
}

type flowEvent struct {
	Event         string `json:"event"`
	ProfileCdhash string `json:"profile_cdhash"` // the verified code hash, "" if unknown
	DstHost       string `json:"dst_host"`       // SNI / HTTP Host, "" if none
	DstIP         string `json:"dst_ip"`
	DstPort       int    `json:"dst_port"`
	Proto         string `json:"proto"` // tls | http | other
}

// appProfile is the identity of a single binary, as resolved host-side from the
// flow's audit token. Fields are pointers so absent values round-trip as null.
// Script is the target script path of an interpreter-hosted tool, set only when
// the binary is a known interpreter (see identityToProfile); omitted otherwise.
type appProfile struct {
	Path      *string `json:"path"`
	SigningID *string `json:"signing_id"`
	TeamID    *string `json:"team_id"`
	Cdhash    *string `json:"cdhash"`
	Script    *string `json:"script,omitempty"`
}

//export gw_init
func gw_init() {
	// NE extensions run under a tight memory budget; keep the Go runtime lean.
	debug.SetGCPercent(20)
	initEngine()
}

//export gw_set_write_cb
func gw_set_write_cb(cb C.gw_write_cb) {
	writeCB = cb
}

//export gw_set_log_cb
func gw_set_log_cb(cb C.gw_log_cb) {
	logCB = cb
	// Recovered panics (shared packages log through panics) reach the host log.
	panics.SetOutput(func(line string) { logf(catCore, "%s", line) })
}

//export gw_set_close_cb
func gw_set_close_cb(cb C.gw_close_cb) {
	closeCB = cb
}

//export gw_set_open_cb
func gw_set_open_cb(cb C.gw_open_cb) {
	openCB = cb
}

//export gw_set_read_cb
func gw_set_read_cb(cb C.gw_read_cb) {
	readCB = cb
}

// Host delivery hooks, indirected so tests can substitute them without the cgo
// callbacks. The host copies bytes synchronously, so callers may reuse their
// buffer once these return. hostWrite with empty data signals upstream EOF
// (closes the flow's write side to the client).
//
// Stored behind atomic.Value, not plain vars: they're read from many concurrent
// relay/close goroutines (hostWrite/hostClose below) while a test's withHostHooks
// swaps and restores them, so a plain var is a data race. Set once at init in
// production; the value is always present, so the loads need no nil guard.
var (
	hostWriteFn atomic.Value // func(uint64, []byte)
	hostCloseFn atomic.Value // func(uint64)
	hostOpenFn  atomic.Value // func(*flowState)
	hostReadFn  atomic.Value // func(uint64)
)

func init() {
	hostWriteFn.Store(func(id uint64, data []byte) { cgoHostWrite(id, data) })
	hostCloseFn.Store(func(id uint64) { cgoHostClose(id) })
}

// hostOpen tells the host that the upstream of fs is connected. The host
// opens the flow to the client and answers with gw_flow_opened. hostOpenFn
// and hostReadFn are empty in production (the cgo callback runs): only the
// test binary stores them, from an init whose order against the one above is
// not fixed.
func hostOpen(fs *flowState) {
	if f, ok := hostOpenFn.Load().(func(*flowState)); ok {
		f(fs)
		return
	}
	C.gw_invoke_open(openCB, C.uint64_t(fs.id))
}

// hostRead asks the host for the next client read of flow id.
func hostRead(id uint64) {
	if f, ok := hostReadFn.Load().(func(uint64)); ok {
		f(id)
		return
	}
	C.gw_invoke_read(readCB, C.uint64_t(id))
}

// hostWrite delivers upstream bytes to the host for flow id (empty data = EOF).
func hostWrite(id uint64, data []byte) { hostWriteFn.Load().(func(uint64, []byte))(id, data) }

// hostClose asks the host to tear down flow id.
func hostClose(id uint64) { hostCloseFn.Load().(func(uint64))(id) }

func cgoHostWrite(id uint64, data []byte) {
	if len(data) == 0 {
		C.gw_invoke_write(writeCB, C.uint64_t(id), nil, 0)
		return
	}
	C.gw_invoke_write(writeCB, C.uint64_t(id), (*C.uint8_t)(unsafe.Pointer(&data[0])), C.int(len(data)))
}

func cgoHostClose(id uint64) {
	C.gw_invoke_close(closeCB, C.uint64_t(id))
}

// logRelayData gates per-chunk payload logging. Off by default: it's very noisy
// and exposes payload bytes (mostly TLS ciphertext post-handshake), so it's a
// debugging aid only.
var logRelayData atomic.Bool

//export gw_set_log_data
func gw_set_log_data(enabled C.int) {
	logRelayData.Store(enabled != 0)
}

// relayLogPreview bounds how many bytes of each chunk are logged.
const relayLogPreview = 256

// logChunk logs a bounded, escaped preview of one relayed chunk when data
// logging is on. dir is "c->s" (client->upstream) or "s->c" (upstream->client).
func (fs *flowState) logChunk(dir string, data []byte) {
	if len(data) == 0 || !logRelayData.Load() {
		return
	}
	preview := data
	if len(preview) > relayLogPreview {
		preview = preview[:relayLogPreview]
	}
	logf(catData, "flow %d %s %d bytes: %q", fs.id, dir, len(data), preview)
}

// gw_flow_open registers the flow and kicks off the upstream connect on a
// goroutine, then returns immediately. The host calls it BEFORE it opens the
// flow to the client, and opens the flow when Go reports the upstream
// connected (the open callback). The dial and identity resolution must
// not run inline: this is called from the host's handleNewFlow, which has to
// return promptly — a blocking dial there serializes and stalls all new flows.
//
// token is the flow's kernel audit token (audit_token_t bytes), from which Go
// resolves and validates the source binary's signing identity. It is copied
// here because the caller's buffer is only valid for the duration of the call.
//
//export gw_flow_open
func gw_flow_open(flowID C.uint64_t, token *C.uint8_t, tokenLen C.int, host *C.char, port C.int, boundIf C.uint32_t) C.int {
	dstIP := C.GoString(host)
	dstPort := int(port)

	var tokenBytes []byte
	if tokenLen > 0 {
		tokenBytes = C.GoBytes(unsafe.Pointer(token), tokenLen)
	}
	pid, pidVersion := auditTokenIDs(tokenBytes)

	fs := &flowState{
		id:           uint64(flowID),
		dstIP:        dstIP,
		dstPort:      dstPort,
		openedAt:     time.Now(),
		pid:          pid,
		pidVersion:   pidVersion,
		uid:          auditTokenUID(tokenBytes),
		boundIf:      uint32(boundIf),
		outbound:     make(chan []byte, 16),
		writeDone:    make(chan struct{}, 1),
		done:         make(chan struct{}),
		clientDone:   make(chan struct{}),
		identityDone: make(chan struct{}),
	}

	flowsMu.Lock()
	flows[fs.id] = fs
	flowsMu.Unlock()

	go fs.connectAndRelay(tokenBytes)
	return 0
}

// dialTimeout bounds the upstream connect. Now that the dial is off the
// handleNewFlow path a slow connect no longer stalls other flows, but we still
// cap it so dead destinations are torn down rather than lingering.
const dialTimeout = 10 * time.Second

// connectAndRelay dials the upstream, sniffs the destination name, asks the
// local layer for its verdict (deny, intercept or relay), and then runs the
// relay. Runs on its own goroutine so it can block freely. collectSniff
// has a deadline so a flow that sends no client bytes (server-speaks-first
// protocols) is still relayed.
func (fs *flowState) connectAndRelay(token []byte) {
	// Sniffing parses the client's ClientHello; the relay feeds the key-log
	// recorder, the key-exchange tracker and the plain-HTTP reader.
	defer fs.recovered()
	// Identity resolution (SecCodeCheckValidity + ancestry walk) is slow and must
	// not gate the dial; resolve it off to the side and enrich best-effort.
	go fs.resolveIdentityAsync(token)

	// The upstream is dialed BEFORE the host opens the flow to the client.
	// The other order tells the client "connected" for an address that does
	// not answer: the client then cannot fall back to another address (IPv6
	// to IPv4, a second server address) and waits the full dial timeout. A
	// failed dial closes the flow unopened, which the client sees as a failed
	// connect. The deny and interception decisions need the client's first
	// bytes, so they come after: a denied flow closes this connection with no
	// byte sent, and an intercepted flow drops it (the engine dials its own).
	conn, err := fs.dialUpstream()
	if err != nil {
		logf(catCore, "flow %d dial %s:%d failed%s: %v", fs.id, fs.dstIP, fs.dstPort, boundNote(fs.boundIf), err)
		fs.closeAndNotify()
		return
	}
	if !fs.setUpstream(conn) {
		return // the flow closed during the dial
	}
	fs.enrichUpstreamIdentity(fs.getProfile())
	hostOpen(fs)
	openTimer := time.NewTimer(hostOpenTimeout)
	select {
	case <-fs.hostOpenedChan():
		openTimer.Stop()
	case <-fs.done:
		openTimer.Stop()
		return
	case <-openTimer.C:
		// The host gave no answer (a client that went away during the dial
		// may get none): the flow and its upstream must not stay.
		logf(catCore, "flow %d: the host did not open the flow in %s; closed", fs.id, hostOpenTimeout)
		fs.closeAndNotify()
		return
	}

	host, proto := fs.collectSniff()
	fs.setSniffed(host, proto)
	if proto == "tls" {
		fs.kex.Store(tlskex.NewTracker(fs.sniffer))
	}
	fs.emitFlowEvent(host, proto)

	// The local layer needs the identity; wait once (bounded, same as the
	// MITM gate), then cache its verdict.
	fs.waitIdentity(identityWaitForMITM)
	ld := fs.resolveLocal(host)

	if proxyEngine != nil {
		// The local layer's rules. A deny refuses the flow: the
		// upstream connection closes with no byte sent, so the client gets
		// the accept-then-close TLS EOF. closeAndNotify emits the single
		// close net event (via emitOnce), tagged with the cached verdict.
		// Before the MITM gate: a denied flow must not take the retry of a
		// learned bypass (it gives no result).
		if ld.Block {
			logf(catProfile, "deny (local profile %q) -> %s", ld.ProfileID, host)
			fs.closeAndNotify()
			return
		}
		willMITM := fs.shouldMITM(host, proto)
		// A request-level rule can only be evaluated on an intercepted flow.
		// When the profile has one but this flow won't be intercepted
		// (bypassed host, MITM off), the rule is unenforceable: fail open
		// (relay) but report deny_unenforceable so the gap is auditable —
		// or, when strict+enforce, refuse the flow instead.
		if !willMITM && ld.NeedsMITM {
			if ld.Strict && ld.Enforce {
				ld.Block, ld.Result = true, engine.ResultDeny
				fs.setLocal(ld)
				logf(catProfile, "deny (local profile %q) -> %s (strict; request rule unenforceable)", ld.ProfileID, host)
				fs.closeAndNotify()
				return
			}
			if ld.Result == engine.ResultObserve || ld.Result == engine.ResultAllow {
				ld.Result = engine.ResultDenyUnenforceable
				fs.setLocal(ld)
			}
		}
		if willMITM {
			// Intercept for full-URL capture + request rules (the hold hook
			// applies them). Decided before the buffered ClientHello is
			// forwarded.
			fs.dropUpstream() // the engine dials its own upstream
			fs.relayMITM()
			return
		}
	}

	fs.enrichUpstreamHost(host)
	fs.enrichUpstreamIdentity(fs.getProfile())

	// A flow the local layer wants bodies for,
	// not intercepted: record its TLS bytes for the key-log tier.
	fs.setRecorder(fs.startRecording(host, proto, ld))
	// Read a plain HTTP flow off the relay.
	fs.startPlain(host, proto, ld)

	go fs.pumpInbound()
	fs.pumpOutbound()
}

// setRecorder installs r unless the flow already closed (then r ends now).
func (fs *flowState) setRecorder(r *tlsRecorder) {
	if r == nil {
		return
	}
	fs.mu.Lock()
	closed := fs.recClosed
	if !closed {
		fs.rec = r
	}
	fs.mu.Unlock()
	if closed {
		r.end()
	}
}

func (fs *flowState) endRecording() {
	fs.mu.Lock()
	r := fs.rec
	fs.recClosed = true
	fs.mu.Unlock()
	r.end()
}

// identityWaitForMITM bounds how long the MITM gate waits for identity
// resolution before falling back to passthrough. Kept tight so a slow
// securityd lookup degrades to passthrough rather than stalling the flow.
const identityWaitForMITM = 250 * time.Millisecond

// shouldMITM decides whether to intercept this flow: a TLS flow whose owner's
// local profile wants the host's bodies (capture_bodies) or has a request
// rule for it, and only when a MITM CA is configured.
// Identity is host-independent, so it can be resolved before the ClientHello is
// forwarded; this waits (bounded) for it. Returns false (→ passthrough) if MITM
// is unconfigured, the flow is not TLS, the host is on the learned bypass,
// identity is unresolved, or the local layer does not want it.
func (fs *flowState) shouldMITM(host, proto string) bool {
	e := proxyEngine
	if e == nil || proto != "tls" {
		return false
	}
	if !fs.waitIdentity(identityWaitForMITM) {
		// Identity didn't resolve in time (e.g. securityd contention under load).
		// We can't tell which profile owns this flow, so it falls through to
		// passthrough and isn't intercepted. Log so the degradation is visible
		// (skip if the flow is already gone).
		select {
		case <-fs.done:
		default:
			logf(catCore, "flow %d: identity unresolved within %v; not intercepting %s (passthrough)", fs.id, identityWaitForMITM, host)
			auditFlow(audit.IdentityUnresolved, fs.uid, engine.Identity{}, host,
				fmt.Sprintf("identity unresolved within %v; relayed without interception", identityWaitForMITM))
		}
		return false
	}
	// Host-aware: only a host the profile wants (default profile: AI hosts
	// only, decision O2) is intercepted.
	id := fs.getProfile().engineIdentity()
	ld, _ := fs.getLocal()
	if !ld.CaptureBodies && !ld.NeedsMITM {
		return false
	}
	// Wanted, but not possible: say why.
	if !e.MITMEnabled() {
		auditFlow(audit.NoCA, fs.uid, id, host, "bodies wanted, but MITM is off (no CA, or CA trust not installed)")
		return false
	}
	// A client that rejects the forged leaf (certificate pinning) breaks
	// under interception; its learned (program, host) pair is passed through.
	// From time to time one flow of such a pair is intercepted again, to
	// test the entry (bypass.Learned.Check).
	bypassed, retry := learnedCheck(fs.uid, id, fs.getProfileCdhash() != "", host, fs.pid)
	if bypassed {
		return false
	}
	fs.bypassRetry.Store(retry)
	return true
}

// waitIdentity blocks until identity resolution finishes, the deadline elapses,
// or the flow is torn down. Returns true only if identity actually resolved.
func (fs *flowState) waitIdentity(d time.Duration) bool {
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

// relayMITM intercepts the flow: it hands the client side to the engine (which
// terminates TLS with a forged leaf, dials the upstream, and relays decrypted
// traffic), then tears the flow down. The engine owns the upstream here, so the
// passthrough dial/pumps are not used.
//
// Note this is fail-CLOSED, unlike passthrough: once we forge a leaf there is no
// falling back, so a flow whose interception fails (cert-pinned client, upstream
// handshake error) is torn down rather than carried. The failure is learned
// (onTLSFailure), so shouldMITM skips the pair the next time.
func (fs *flowState) relayMITM() {
	defer fs.closeAndNotify()
	client := newClientConn(fs)
	f := engine.Flow{
		IP: fs.dstIP, Port: fs.dstPort,
		Dialer:   dialerFor(fs.boundIf),
		Identity: fs.getProfile().engineIdentity(),
		// Carry the source-process tag so each decrypted transaction (OnTransaction)
		// correlates to this connection's net event.
		SessionID: sessionID(fs.pid, fs.pidVersion),
		// The local layer's per-request host gate.
		LocalCapture: func(host string) bool {
			return localFlow(fs.uid, fs.getProfile().engineIdentity(), host).CaptureBodies
		},
		// The local layer's request rules.
		LocalHold: localHold(fs.uid, fs.getProfile().engineIdentity()),
		// The upstream handshake's key exchange.
		OnTLSInfo: func(in *endpointwire.TLSInfo) { fs.mitmTLS.Store(in) },
		// Learn the bypass when the client rejects our leaf.
		OnTLSFailure: func(side string, err error) {
			id := fs.getProfile().engineIdentity()
			host, _ := fs.getSniffed()
			// One result per retry: a later failure of the flow is a new strike.
			onTLSFailure(fs.uid, id, fs.getProfileCdhash() != "", host, side, err, fs.pid, fs.bypassRetry.Swap(0))
		},
	}
	// The program accepted our leaf: a bare close of its next connections
	// is no rejection, and a learned bypass that this flow tested ends.
	f.OnTLSAccepted = func() {
		host, _ := fs.getSniffed()
		onTLSAccepted(fs.uid, fs.getProfile().engineIdentity(), fs.getProfileCdhash() != "", host, fs.pid, fs.bypassRetry.Swap(0))
	}
	if err := proxyEngine.Handle(context.Background(), client, f); err != nil {
		logf(catCore, "flow %d mitm relay ended: %v", fs.id, err)
	}
}

// resolveIdentityAsync resolves + records the source binary's identity off the
// relay path and stores it on the flow (for the flow event + engine enrichment).
// Concurrency is bounded because the work is securityd-bound and the extension
// has a tight resource budget.
func (fs *flowState) resolveIdentityAsync(token []byte) {
	defer fs.recovered() // runs last: identityDone is closed first
	// Signal the MITM gate (and anything else waiting) once resolution settles,
	// including the no-token case where there is nothing to resolve.
	defer fs.identityDoneOnce.Do(func() { close(fs.identityDone) })
	if len(token) == 0 {
		return
	}
	profile, cdhash := resolveToken(token)
	fs.setProfile(profile, cdhash)
	fs.enrichUpstreamIdentity(profile) // best-effort if the upstream exists yet
}

// hostOpenTimeout bounds the wait for the host's answer to the open callback
// (gw_flow_opened, or a close). The open is local and takes milliseconds.
var hostOpenTimeout = 15 * time.Second

// sniffDeadline bounds how long collectSniff waits for client bytes to classify
// the destination name before dialing anyway. Covers server-speaks-first
// protocols and silent clients, where no bytes arrive to sniff.
const sniffDeadline = 250 * time.Millisecond

// collectSniff buffers client bytes (into fs.sniffer) until it can classify the
// destination name, hits the byte cap, the client half-closes, or the deadline
// elapses. The buffered bytes are flushed to the upstream by pumpOutbound once
// the flow is dialed.
func (fs *flowState) collectSniff() (host, proto string) {
	timer := time.NewTimer(sniffDeadline)
	defer timer.Stop()
	for {
		select {
		case data := <-fs.outbound:
			fs.tookOutbound()
			fs.sniffer = append(fs.sniffer, data...)
			h, p, needMore := sniff.Host(fs.sniffer)
			if !needMore {
				return h, p
			}
			if len(fs.sniffer) >= sniff.Cap {
				return "", "other"
			}
		case <-fs.clientDone:
			return "", "other"
		case <-fs.done:
			return "", "other"
		case <-timer.C:
			return "", "other"
		}
	}
}

// identitySem bounds how many flows resolve identity concurrently. Tuned low
// because the work is securityd-bound, not CPU-bound, and the extension has a
// tight resource budget.
var identitySem = make(chan struct{}, 8)

// handleIdentity resolves the socket-opening binary from its audit token and
// returns its profile plus its cdhash ("" unless SecCodeCheckValidity passed:
// no field of an unverified profile is trusted).
func handleIdentity(token []byte) (appProfile, string) {
	profile, _, valid := resolveProfile(token)
	if !valid || profile.Cdhash == nil {
		return profile, ""
	}
	return profile, *profile.Cdhash
}

// gw_flow_inbound delivers client->upstream bytes read off the NE flow. The
// bytes are copied immediately, so the caller's buffer may be reused on return.
//
// It never blocks: the host calls it from the flow's read callback, and a
// block there stops the host's other flows too (one upload to a server that
// does not read stopped all new connections of the machine). The result is
// the backpressure: 1 = read the client again now, 0 = the queue is full,
// read again when Go calls the read callback.
//
//export gw_flow_inbound
func gw_flow_inbound(flowID C.uint64_t, buf *C.uint8_t, length C.int) C.int {
	fs := lookup(uint64(flowID))
	if fs == nil {
		return 0
	}
	if length <= 0 {
		return 1
	}
	if fs.queueOutbound(C.GoBytes(unsafe.Pointer(buf), length)) {
		return 1
	}
	return 0
}

// queueOutbound queues one client chunk and reports if the host reads on.
// false = the queue is full now (hostRead follows when a chunk leaves it),
// or the flow is closed.
func (fs *flowState) queueOutbound(data []byte) (more bool) {
	fs.inMu.Lock()
	defer fs.inMu.Unlock()
	select {
	case <-fs.done:
		return false
	default:
	}
	select {
	case fs.outbound <- data:
	default:
		// The host read while it had to wait. The chunk cannot be dropped
		// (the stream would be wrong), so the flow ends.
		logf(catCore, "flow %d: client chunk with a full queue; flow closed", fs.id)
		go fs.closeAndNotify()
		return false
	}
	if len(fs.outbound) < cap(fs.outbound) {
		return true
	}
	fs.readPaused = true
	return false
}

// tookOutbound runs after each receive from fs.outbound: it restarts the
// host's client reads if they wait for room.
func (fs *flowState) tookOutbound() {
	fs.inMu.Lock()
	resume := fs.readPaused && len(fs.outbound) < cap(fs.outbound)
	if resume {
		fs.readPaused = false
	}
	fs.inMu.Unlock()
	if resume {
		hostRead(fs.id)
	}
}

// gw_flow_opened tells Go that the host opened the flow to the client (the
// answer to the open callback). The client's first bytes can come now.
//
//export gw_flow_opened
func gw_flow_opened(flowID C.uint64_t) {
	if fs := lookup(uint64(flowID)); fs != nil {
		fs.markHostOpened()
	}
}

func (fs *flowState) hostOpenedChan() chan struct{} {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.hostOpenedC == nil {
		fs.hostOpenedC = make(chan struct{})
	}
	return fs.hostOpenedC
}

func (fs *flowState) markHostOpened() {
	c := fs.hostOpenedChan()
	fs.hostOpenedOnce.Do(func() { close(c) })
}

// gw_flow_write_done releases the inbound pump to send its next chunk.
//
//export gw_flow_write_done
func gw_flow_write_done(flowID C.uint64_t) {
	fs := lookup(uint64(flowID))
	if fs == nil {
		return
	}
	select {
	case fs.writeDone <- struct{}{}:
	default:
	}
}

// gw_flow_client_eof signals that the client closed its write side (sent EOF).
// The flow is half-closed: the upstream write side is shut, but the response
// keeps relaying until the upstream itself ends.
//
//export gw_flow_client_eof
func gw_flow_client_eof(flowID C.uint64_t) {
	fs := lookup(uint64(flowID))
	if fs == nil {
		return
	}
	fs.clientDoneOnce.Do(func() { close(fs.clientDone) })
}

//export gw_flow_close
func gw_flow_close(flowID C.uint64_t) {
	if fs := lookup(uint64(flowID)); fs != nil {
		fs.close()
	}
}

func (fs *flowState) pumpOutbound() {
	// Flush the bytes buffered while sniffing the destination name.
	if len(fs.sniffer) > 0 {
		if err := fs.writeUpstream(fs.sniffer); err != nil {
			fs.closeAndNotify()
			return
		}
		fs.sniffer = nil
	}
	for {
		select {
		case data := <-fs.outbound:
			fs.tookOutbound()
			if err := fs.writeUpstream(data); err != nil {
				fs.closeAndNotify()
				return
			}
		case <-fs.clientDone:
			// Client half-closed (sent EOF). Flush anything still queued, then
			// close only the upstream write side so the server sees EOF. The flow
			// stays open so pumpInbound can finish relaying the response
			// (half-close, not a full teardown — closing both ways truncates it).
			if !fs.drainOutbound() {
				fs.closeAndNotify()
				return
			}
			fs.plain.Load().EOF(plainhttp.ClientToServer)
			// Works for both the direct *net.TCPConn and the engine's wrapper conn.
			if cw, ok := fs.upstream.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			return
		case <-fs.done:
			return
		}
	}
}

func (fs *flowState) writeUpstream(data []byte) error {
	fs.logChunk("c->s", data)
	// Before the write, so a request is queued
	// before its response.
	fs.plain.Load().Feed(plainhttp.ClientToServer, data)
	n, err := fs.upstream.Write(data)
	fs.bytesOut.Add(int64(n))
	fs.rec.add(0, data[:n]) // set before the pumps start
	return err
}

// drainOutbound forwards any already-queued client chunks without blocking.
// Returns false if a write to the upstream failed.
func (fs *flowState) drainOutbound() bool {
	for {
		select {
		case data := <-fs.outbound:
			fs.tookOutbound()
			if err := fs.writeUpstream(data); err != nil {
				return false
			}
		default:
			return true
		}
	}
}

func (fs *flowState) pumpInbound() {
	defer fs.recovered()
	buf := make([]byte, 65536)
	kex := fs.kex.Load()
	for {
		n, err := fs.upstream.Read(buf)
		if n > 0 {
			fs.bytesIn.Add(int64(n))
			fs.rec.add(1, buf[:n])
			kex.Server(buf[:n])
			fs.plain.Load().Feed(plainhttp.ServerToClient, buf[:n])
			fs.logChunk("s->c", buf[:n])
			hostWrite(fs.id, buf[:n])
			// Wait for the host's flow.write to complete before reading more.
			select {
			case <-fs.writeDone:
			case <-fs.done:
				return
			}
		}
		if err != nil {
			// Upstream finished: give the client a clean EOF on its read side,
			// then tear the whole flow down on both sides.
			// Only a clean end ends a close-delimited
			// response; after a reset the close (Finish) marks it cut.
			if errors.Is(err, io.EOF) {
				fs.plain.Load().EOF(plainhttp.ServerToClient)
			}
			hostWrite(fs.id, nil)
			fs.closeAndNotify()
			return
		}
	}
}

func (fs *flowState) emitFlowEvent(host, proto string) {
	ev := flowEvent{Event: "flow", ProfileCdhash: fs.getProfileCdhash(), DstHost: host, DstIP: fs.dstIP, DstPort: fs.dstPort, Proto: proto}
	if b, err := json.Marshal(ev); err == nil {
		logf(catFlow, "%s", b)
	}
}

// emitNetEvent buffers the flow's net event for the app to stamp with a
// durable seq and store: one frame per connection, at its close. A flow the
// local layer did not match produces nothing. The frame carries no seq (the
// app owns it); its Result is always "observe", and a local rule's outcome
// rides the tag (netLocalTag). The callers guard with emitOnce.
//
// Byte accounting covers both relay paths: the passthrough pumps and the MITM
// clientConn each feed bytesIn/bytesOut for their own flows (a flow uses one path
// or the other, never both), so the counts are wire bytes in either case.
func (fs *flowState) emitNetEvent() {
	if proxyEngine == nil {
		return
	}
	host, _ := fs.getSniffed()
	ld, _ := fs.getLocal()
	local := netLocalTag(ld, fs.getProfile().engineIdentity(), fs.uid, fs.getProfileCdhash() != "")
	if local == nil {
		return
	}
	local.TLS = fs.tlsInfo() // the key exchange, device-only
	appendNetEvent(endpointwire.NetEventFrame{
		TS:        time.Now().UnixMilli(),
		Kind:      endpointwire.NetEventKind,
		SessionID: sessionID(fs.pid, fs.pidVersion),
		Local:     local,
		Payload: endpointwire.NetEventPayload{
			DestIP:     fs.dstIP,
			DestPort:   fs.dstPort,
			Domain:     host,
			Protocol:   "tcp",
			BytesIn:    fs.bytesIn.Load(),
			BytesOut:   fs.bytesOut.Load(),
			DurationMs: time.Since(fs.openedAt).Milliseconds(),
			Result:     engine.ResultObserve,
		},
	})
}

// close tears down the Go side of the flow. Idempotent. Used when the host
// already initiated the close (via gw_flow_close), so it does not call back.
func (fs *flowState) close() {
	fs.closeOnce.Do(func() {
		fs.emitOnce.Do(fs.emitNetEvent)
		fs.releaseLocalSession()
		close(fs.done)
		fs.endRecording()
		fs.plain.Load().Close()
		fs.closeUpstream()
		flowsMu.Lock()
		delete(flows, fs.id)
		flowsMu.Unlock()
	})
}

// closeAndNotify tears down the flow and, if this call was the one that actually
// closed it, asks the host to tear down its side too. Used when Go initiates the
// close (dial failure, upstream write error). The notify runs outside closeOnce
// so the host's reentrant gw_flow_close lands on the no-op close() path instead
// of deadlocking on sync.Once.
func (fs *flowState) closeAndNotify() {
	closedHere := false
	fs.closeOnce.Do(func() {
		closedHere = true
		fs.emitOnce.Do(fs.emitNetEvent)
		fs.releaseLocalSession()
		close(fs.done)
		fs.endRecording()
		fs.plain.Load().Close()
		fs.closeUpstream()
		flowsMu.Lock()
		delete(flows, fs.id)
		flowsMu.Unlock()
	})
	if closedHere {
		hostClose(fs.id)
	}
}

// recovered ends the flow after a panic in one of its goroutines and asks
// the host to close its side: one bad input
// ends one flow, not the network extension.
func (fs *flowState) recovered() {
	if p := recover(); p != nil {
		panics.Log("flow "+strconv.FormatUint(fs.id, 10), "flow closed", p)
		fs.closeAndNotify()
	}
}

// resolveToken resolves an audit token to the binary's identity, at most
// cap(identitySem) at once. The slot is given back by a defer: a panic in
// handleIdentity must not keep it, or lookups would stop once all are held.
func resolveToken(token []byte) (appProfile, string) {
	identitySem <- struct{}{}
	defer func() { <-identitySem }()
	if fn := identityLookup.Load(); fn != nil {
		return (*fn)(token)
	}
	return handleIdentity(token)
}

// identityLookup, set only by tests, replaces handleIdentity. Atomic: flows
// of other tests may resolve while a test sets it (a plain package variable gave a data race).
var identityLookup atomic.Pointer[func([]byte) (appProfile, string)]

func lookup(id uint64) *flowState {
	flowsMu.Lock()
	defer flowsMu.Unlock()
	return flows[id]
}

// Log categories, mapped host-side to distinct os_log categories.
const (
	catCore    = "core"    // relay setup, dial failures
	catProfile = "profile" // identity and local profile decisions
	catFlow    = "flow"    // per-flow SNI/Host events
	catData    = "data"    // verbose per-chunk payload previews
)

func logf(category, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if logCB != nil {
		ccat := C.CString(category)
		cmsg := C.CString(msg)
		C.gw_invoke_log(logCB, ccat, cmsg)
		C.free(unsafe.Pointer(ccat))
		C.free(unsafe.Pointer(cmsg))
		return
	}
	fmt.Fprintln(os.Stderr, msg)
}

func main() {}
