// Command esfcore is the Endpoint Security Go core, built as a c-archive
// (libgreywatchesfs) and linked into the EndpointSecurityExtension system
// extension. It owns the es_new_client, subscribes to filesystem + process
// events, scopes them to the process trees the local layer's profiles own
// (internal/local/profile), applies each profile's path scope and file rules, and
// buffers seq-less fs frames the app drains over XPC.
//
// The C/ES glue lives in es_bridge_darwin.c; this file is the Go logic +
// exported control surface (gwfs_*) + the callbacks the ES message handler
// invokes (esfOn*). Matching reuses the shared engine package, so the file
// and network extensions agree on identity + path scope by construction.
package main

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -fblocks -Wall
#cgo LDFLAGS: -lEndpointSecurity -lbsm -framework Foundation -framework CoreFoundation -framework Security
#include <stdlib.h>
#include "es_bridge_darwin.h"
*/
import "C"

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// maxBuffer caps the seq-less frame buffer between XPC drains. "All accesses
// including reads" is high volume; if the app stops draining we drop the oldest
// (at-most-once, allowed in V0 — see the wire contract), never grow unbounded.
const maxBuffer = 8 << 20 // 8 MiB of pending NDJSON

// overflowChunk is how much of the oldest buffer is reclaimed in one go when
// maxBuffer is exceeded — see appendFrame for why trimming the minimum is a
// performance trap.
const overflowChunk = 1 << 20 // 1 MiB

// newline is a package-level slice so the overflow path's bytes.Count calls
// don't allocate.
var newline = []byte{'\n'}

// coalesceWindowMs collapses repeated identical accesses — the same process
// doing the same op on the same path (e.g. a compiler re-reading a header, a
// tool polling a file) — to at most one frame per window. This is the primary
// read-volume control: an observe stream wants "app X touched path Y", not every
// syscall. coalesceMax bounds the dedup map; on overflow it's cleared wholesale
// (cheap, rare — worst case one extra frame per key afterward).
const (
	coalesceWindowMs = 5000
	coalesceMax      = 1 << 16
)

var (
	dedupMu sync.Mutex
	dedup   = make(map[string]int64, 1024) // "pid|op|access|path" -> last emit ms
)

// coalesce reports whether this access should be emitted (true) or dropped as a
// recent duplicate (false).
func coalesce(pid int32, op, access, path string, tsMs int64) bool {
	key := strconv.Itoa(int(pid)) + "|" + op + "|" + access + "|" + path
	dedupMu.Lock()
	defer dedupMu.Unlock()
	if last, ok := dedup[key]; ok && tsMs-last < coalesceWindowMs && tsMs >= last {
		return false
	}
	if len(dedup) >= coalesceMax {
		dedup = make(map[string]int64, 1024)
	}
	dedup[key] = tsMs
	return true
}

// A DENIED op still produces its NOTIFY event. The primary client sees the
// unlink/rename the AUTH client just refused, evaluates the same rule, and —
// since a NOTIFY means "this already happened" — stamps deny_unenforceable.
// Verified on device: every blocked unlink arrived twice, as the AUTH deny and
// its NOTIFY echo at the same millisecond, same pid, same path. Left alone
// that doubles every blocked op in the audit trail AND reports the block as
// unenforceable, the exact opposite of what the kernel did.
//
// So every AUTH deny leaves a single-use marker here and the NOTIFY path
// consumes it instead of emitting. ONLY an op the AUTH tier actually refused
// is ever suppressed: a genuine deny_unenforceable — shadow mode, a pre-policy
// fd, the first op of a descendant not yet selected onto the AUTH client —
// leaves no marker and still reports, which is the entire point of that
// result. The window is short and markers are single-use, so a second attempt
// that genuinely slipped past AUTH is never mistaken for an echo.
//
// Markers are a QUEUE per key, not one timestamp. The AUTH and NOTIFY streams
// are separate ES client queues and interleave freely, so a tight retry loop
// delivers deny, deny, echo, echo as readily as deny, echo, deny, echo. A
// single slot let the second deny overwrite the first and then leaked BOTH
// echoes — the reduced form of the double-report this exists to stop.
const (
	authDenyEchoWindowMs = 1000
	// The deny and its echo are different ES messages carrying their own
	// timestamps, so the echo's can land a hair BEFORE the deny's. Tolerating
	// that costs nothing; treating it as "not an echo" both leaked the frame
	// and consumed the marker, so the real echo had nothing left to match.
	authDenyEchoSkewMs = 50
	// Total markers held. Stale ones are pruned before anything is discarded,
	// so this bound is only reached when echoes are genuinely not arriving.
	authDenyEchoMax = 1 << 12
	// Per key, so one hot (pid, op, path) cannot consume the whole budget.
	authDenyEchoPerKey = 64
)

var (
	authDenyMu sync.Mutex
	// key -> AUTH deny timestamps in ms, oldest first (appended in AUTH order).
	authDeny      = make(map[string][]int64, 256)
	authDenyCount int
)

// authDenyKey deliberately leaves ACCESS out: the AUTH tier decides an
// unlink/rename without an access class at all (it passes ""), while the
// NOTIFY the kernel echoes back may name one. Keying on access would miss
// exactly the echoes this exists to catch. pid is likewise unqualified by
// pidversion: a reused pid repeating the same op on the same path inside the
// window would have to be an exact match to matter.
func authDenyKey(pid int32, op, path, targetPath string) string {
	return strconv.Itoa(int(pid)) + "|" + op + "|" + path + "|" + targetPath
}

// pruneAuthDenyLocked drops markers too old to be any future notify's echo.
// Entries are appended in AUTH order, so the stale ones are at the front.
func pruneAuthDenyLocked(nowMs int64) {
	for key, marks := range authDeny {
		i := 0
		for i < len(marks) && nowMs-marks[i] >= authDenyEchoWindowMs {
			i++
		}
		if i == 0 {
			continue
		}
		authDenyCount -= i
		statAuthDenyEchoUnused.Add(uint64(i))
		if i == len(marks) {
			delete(authDeny, key)
			continue
		}
		authDeny[key] = marks[i:]
	}
}

// authDenyStatsLagMs: how far behind the clock pruneAuthDenyForStats works.
// A NOTIFY can reach Go a while after its own timestamp when ES is busy, and
// its marker must still be there; the counter is current within this lag
// plus the window.
const authDenyStatsLagMs = 5000

// pruneAuthDenyForStats drops the markers no echo can still match before the
// counters are read, so auth_deny_echo_unused is current. Otherwise it moves
// only when something touches the map: on an OS that stopped echoing, with
// denies on different paths, it read 0 until authDenyEchoMax markers piled
// up and then jumped. Marker times are ES message times (wall clock).
func pruneAuthDenyForStats(nowMs int64) {
	authDenyMu.Lock()
	defer authDenyMu.Unlock()
	pruneAuthDenyLocked(nowMs - authDenyStatsLagMs)
}

// markAuthDeny records that the AUTH tier refused this exact op. Called for
// EVERY deny, including one whose frame coalescing drops: the kernel echoes
// each refused SYSCALL, not each emitted frame.
func markAuthDeny(pid int32, op, path, targetPath string, tsMs int64) {
	authDenyMu.Lock()
	defer authDenyMu.Unlock()
	if authDenyCount >= authDenyEchoMax {
		// Prune first. Wholesale clearing is what used to discard LIVE markers
		// for concurrent denies as soon as the map filled with ones whose echo
		// never came.
		pruneAuthDenyLocked(tsMs)
		if authDenyCount >= authDenyEchoMax {
			// Still full of markers inside the window: echoes are not arriving
			// at this rate at all (an OS version that really does suppress the
			// NOTIFY after a deny). Dropping them costs at most one duplicate
			// frame per blocked op and can never lose a deny.
			statAuthDenyEchoUnused.Add(uint64(authDenyCount))
			authDeny = make(map[string][]int64, 256)
			authDenyCount = 0
		}
	}
	key := authDenyKey(pid, op, path, targetPath)
	marks := authDeny[key]
	if len(marks) >= authDenyEchoPerKey {
		marks = marks[1:] // oldest first: the one least likely to still have an echo coming
		authDenyCount--
		statAuthDenyEchoUnused.Add(1)
	}
	authDeny[key] = append(marks, tsMs)
	authDenyCount++
}

// hasAuthDeny reports whether a marker for this key could match a NOTIFY at
// tsMs (consumeAuthDeny's test), without consuming it. A cheap lookup before the rules are evaluated.
func hasAuthDeny(pid int32, op, path, targetPath string, tsMs int64) bool {
	key := authDenyKey(pid, op, path, targetPath)
	authDenyMu.Lock()
	defer authDenyMu.Unlock()
	marks := authDeny[key]
	i := 0
	for i < len(marks) && tsMs-marks[i] >= authDenyEchoWindowMs {
		i++
	}
	return i < len(marks) && tsMs >= marks[i]-authDenyEchoSkewMs
}

// consumeAuthDeny reports whether this NOTIFY is the echo of an AUTH deny
// within the window, consuming the marker it matched. Markers too old to be
// this notify's echo are dropped on the way — that is how the map sheds
// entries for ops whose echo never came. Markers NEWER than the notify are
// kept: their own echoes are still to come.
func consumeAuthDeny(pid int32, op, path, targetPath string, tsMs int64) bool {
	key := authDenyKey(pid, op, path, targetPath)
	authDenyMu.Lock()
	defer authDenyMu.Unlock()
	marks, ok := authDeny[key]
	if !ok {
		return false
	}
	i := 0
	for i < len(marks) && tsMs-marks[i] >= authDenyEchoWindowMs {
		i++
	}
	statAuthDenyEchoUnused.Add(uint64(i)) // too old for this or any later echo
	hit := i < len(marks) && tsMs >= marks[i]-authDenyEchoSkewMs
	if hit {
		i++
	}
	authDenyCount -= i
	if i >= len(marks) {
		delete(authDeny, key)
	} else {
		authDeny[key] = marks[i:]
	}
	return hit
}

// maxTree bounds how many processes the tree tracks. Refreshing an
// already-tracked entry is never subject to this bound — only inserts that
// GROW the tree are (onFork's child insert, onExec's ppid-inherit branch and
// its top-level insert, onFsEvent's adoption), so a runaway forking or
// re-execing subtree can't accumulate unboundedly. See statTreeOverflow.
//
// Deliberately equal to AUTH_MIRROR_MAX (es_bridge_darwin.c): both bounded
// structures grow on the same paths. The C-side mirror can still be
// exhausted independently of this bound; g_auth_select_failures
// (es_bridge_darwin.c, surfaced via gwfs_stats) is what shows THAT
// happening, not statTreeOverflow.
const maxTree = 4096

var (
	// tree tracks pids that belong to a profile's process subtree, so the
	// per-event hot path is an O(1) membership test rather than a per-event
	// identity resolution. Seeded on an EXEC of an image a profile owns;
	// inherited on FORK from a tracked parent; ALSO inherited on EXEC when
	// the exec'd pid (or its ppid, covering a missed FORK) is already
	// tracked — see onExec. Pruned on EXIT, and healed
	// at the FORK boundary: a fork from an untracked parent deletes any stale
	// entry left over for that pid (pid-reuse hazard — see onFork).
	treeMu sync.Mutex
	tree   = map[int32]procInfo{}

	// pendingExec holds the outcome of an exec that has been DECIDED but not
	// yet committed: AUTH_EXEC is delivered while the kernel still holds the
	// exec, which can still fail or be denied by another ES client. Guarded by
	// treeMu (the two are always read together and must agree). Consulted only
	// for a pid with no tree entry — see onAuthExec/procForAuth — and cleared
	// when the exec commits (onExec) or the process exits (onExit).
	pendingExec = map[int32]procInfo{}

	bufMu    sync.Mutex
	buf      []byte
	bootUUID = readBootSessionUUID()

	// pendingMu guards the drained-but-un-acked batch, independent of bufMu:
	// new frames keep accumulating into buf while a batch awaits the app's ack.
	// At-least-once delivery: gwfs_drain_events REDELIVERS pending unchanged
	// until gwfs_ack_events confirms it, so a deny event can't vanish in an app
	// restart between drain and durable store. Dedup across redeliveries is the
	// app's job, keyed on (incarnation, drain_id) — see drainHeader.
	pendingMu    sync.Mutex
	pending      []byte // header + frames of the last drained, un-acked batch
	pendingID    uint64
	drainCounter uint64
	// incarnation is a fresh UUID per extension process start. drainCounter
	// resets to 0 on every restart, so the app needs incarnation to tell "the
	// same un-acked batch, redelivered" apart from "drain_id 1 of a NEW
	// instance after a restart".
	incarnation = newIncarnationID()

	// startStatus is the last esf_start result (a GWFS_* code), so the app can
	// query the ES-client health over XPC (gwfs_status) without restarting the
	// extension. Defaults to GWFS_ERROR until esf_start runs — the app shows
	// "starting" for that transient window.
	startStatus atomic.Int32

	// Capture counters. "All accesses including reads" only stays viable if the
	// filtering actually holds, so every drop reason is counted separately and
	// reported through gwfs_stats: an operator (and a load test) can see whether
	// volume is being controlled by process scope, path filters, or coalescing,
	// and whether the buffer is overflowing — the plan's "instrument events/sec
	// from day one". Cheap: one atomic add on a path that already does a map
	// lookup and a JSON marshal.
	statSeen      atomic.Uint64 // fs events handed to Go (post kernel mute)
	statUntracked atomic.Uint64 // dropped: pid not in a monitored tree
	statFiltered  atomic.Uint64 // dropped: outside the profile's scope
	statCoalesced atomic.Uint64 // dropped: duplicate of a recent identical access
	statEmitted   atomic.Uint64 // buffered for the app to drain
	statOverflow  atomic.Uint64 // dropped: buffer full, oldest frames discarded

	// statEnforcementDropped is the subset of statOverflow whose dropped lines
	// carried an enforcement outcome (deny/would_deny/deny_unenforceable) —
	// see countEnforcementDrops. Overflow is allowed to lose observe traffic
	// silently; losing a deny frame is the one thing that must never be
	// invisible, so this is surfaced separately even though preferential
	// retention isn't implemented yet.
	statEnforcementDropped atomic.Uint64

	// statBadPush counts local layer pushes rejected for any reason.
	statBadPush atomic.Uint64
	// statLayerSaveFailed counts local layers that could not be kept for
	// the next start (savedlayer_darwin.go).
	statLayerSaveFailed atomic.Uint64

	// statAuthPanicRecovered counts recover()s inside the esfAuthOpenFlags/
	// esfAuthFsAllow/esfOnExec export shims (see their defer/recover wrappers).
	// The spec's fail-open clause covers a panic same as any other decision
	// failure: the wrapper answers fail-open (flags unchanged / allow / skip
	// AUTH selection) rather than letting the panic reach cgo and crash the
	// extension host, but that must never be SILENT fail-open — a nonzero count
	// here means an AUTH-path decision is throwing, which needs investigation
	// even though no op was ever blocked incorrectly by it.
	statAuthPanicRecovered atomic.Uint64

	// statTreeOverflow counts tree inserts skipped because len(tree) had
	// already reached maxTree — onFork's child insert, onExec's ppid-inherit
	// branch and top-level insert, and onFsEvent's lazy-adoption insert, the
	// paths that grow the tree beyond what's already tracked. A nonzero count means a
	// subtree is being under-enforced/under-captured past the bound, which
	// should be rare and is worth an operator's attention, not silent.
	statTreeOverflow atomic.Uint64

	// statAdopted counts pids lazily adopted on the NOTIFY fs path (see
	// onFsEvent): an untracked actor whose parent is tracked (matching
	// incarnation) heals into the tree instead of being dropped. Distinct
	// from statTreeOverflow/statUntracked — this is the success count for
	// the healing path those two describe the failure/non-applicability of.
	statAdopted atomic.Uint64

	// statParentMismatch counts every inherit/adoption refused because the
	// parent WAS tracked but its incarnation didn't match (both the stored
	// and incoming pidversion nonzero and unequal) — onExec's ppid-inherit
	// branch, onFork, and onFsEvent's adoption attempt all feed it. This is
	// the recycled-pid case the parent-incarnation check targets: a stale
	// but STILL-nonzero stored pidversion because the real ancestor died
	// and a new, unrelated process reused its pid. It is deliberately
	// distinct from the stale-but-legitimate case (the same tracked
	// ancestor is still alive, but ITS OWN stored pidversion is stale
	// because a re-exec's NOTIFY_EXEC was muted — see the self-heal in
	// onFsEvent) — that case now heals silently before it can ever reach
	// this counter, so a nonzero statParentMismatch is a genuine refusal,
	// not routine staleness.
	statParentMismatch atomic.Uint64

	// statAuthDenyEcho counts NOTIFY frames suppressed as the kernel's echo of
	// an op the AUTH tier had just denied (see markAuthDeny). Expected to track
	// the deny count roughly 1:1 on a macOS that delivers those notifies; it
	// going quiet while denies keep climbing means the echo stopped arriving
	// and the suppression is inert, not that anything is being hidden.
	statAuthDenyEcho atomic.Uint64

	// statAuthDenyEchoUnused counts markers dropped without matching an echo:
	// too old, pushed out by newer ones for the same key, or cleared with a
	// full map. Each one is a window in which a genuine notify for the same
	// pid, op and path (deny_unenforceable, say) could have been swallowed
	// instead. Near zero while echoes arrive; climbing with the deny count
	// means the OS stopped echoing and the window is open on every deny.
	statAuthDenyEchoUnused atomic.Uint64

	// statStaleExec counts lifecycle messages describing an incarnation older
	// than the one already tracked, refused rather than applied. ES orders
	// messages within a client but not across them, so the AUTH and primary
	// clients can deliver two execs of the same pid out of order; a nonzero
	// value means that actually happened on this device, which is worth
	// knowing before trusting any cross-client reasoning. See staleExecLocked.
	statStaleExec atomic.Uint64
)

// procInfo is what we remember about a tracked process: the identity of the
// root of its tree, the pidversion for the session_id tag, and the local
// profile that owns it.
type procInfo struct {
	identity   engine.Identity
	pidversion uint32
	// uid is the process's effective uid, used to pick THAT user's local
	// layer — an ES client is system-wide.
	uid uint32
	// local is the local profile that owns the process.
	local string
	// self is the process's own image
	// identity (identity is the tracked root's, kept across execs); localID
	// is the identity that owns local (an ancestor's, for a child that kept
	// its parent's profile). File rules match except on self; the local
	// scope is localID's profile.
	self    engine.Identity
	localID engine.Identity
}

// selected reports whether the C bridge selects the process on the AUTH
// client: its local profile enforces fs rules.
// Other processes get NOTIFY events only.
func (pi procInfo) selected() bool { return localFsEnforcing(pi) }

func init() { startStatus.Store(int32(C.GWFS_ERROR)) }

//export gwfs_start
func gwfs_start() C.int {
	startMu.Lock()
	defer startMu.Unlock()
	s := int32(C.esf_start()) // GWFS_* status code
	startStatus.Store(s)
	if s == int32(C.GWFS_OK) {
		// savedlayer_darwin.go: the users' last layers, so
		// the built-in rule is in force before any host app pushes.
		if restoreLayers() > 0 {
			layersChanged()
		}
	} else if startRetryStop == nil && retryableStart(s) {
		// macOS does not always restart the extension when the user grants
		// Full Disk Access: without a retry the client can stay down (and
		// the status "needs Full Disk Access") until the next restart,
		// while the clients that start on a layer push come up.
		startRetryStop = make(chan struct{})
		go retryStart(lateStart, startRetryInterval, startRetryStop)
	}
	return C.int(s)
}

// startRetryInterval is the time between two tries to start the primary
// client while it has no Full Disk Access. A try is one es_new_client call.
const startRetryInterval = 2 * time.Second

var (
	// startMu makes a start, a late start and a stop one at a time, and
	// guards startRetryStop.
	startMu sync.Mutex
	// startRetryStop is not nil while the retry runs; gwfs_stop closes it.
	startRetryStop chan struct{}
	// layerPushed is set when a host app pushed a layer to this process.
	layerPushed atomic.Bool
	// layerMu makes the install of a pushed layer and the late restore of
	// the saved layers one at a time: a saved layer never replaces a
	// pushed one (restoreMissingLayers).
	layerMu sync.Mutex
)

// retryableStart reports whether a later esf_start can have a different
// result: only the Full Disk Access refusal, which the user can remove.
func retryableStart(s int32) bool { return s == int32(C.GWFS_NEEDS_FULL_DISK_ACCESS) }

// retryStart calls try each interval until try reports that no more tries
// are necessary, or until stop is closed.
func retryStart(try func() (done bool), interval time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if try() {
				return
			}
		}
	}
}

// lateStart is one retry of the start. It reports true when the retry must
// end: the client is up, the result is permanent, or the core stopped.
func lateStart() bool {
	startMu.Lock()
	defer startMu.Unlock()
	if startRetryStop == nil { // gwfs_stop ran
		return true
	}
	s := int32(C.esf_start())
	startStatus.Store(s)
	if s != int32(C.GWFS_OK) {
		if retryableStart(s) {
			return false
		}
		startRetryStop = nil
		return true
	}
	startRetryStop = nil
	// The work that needed the client and ran without it. The host mutes
	// go first: the walk below takes time, and until its mute a host app
	// gets its own store writes back as events.
	remuteHosts()
	// A user's layer pushed while the client was down is in memory (and
	// newer than the saved one); each other user gets the saved layer, as
	// at a usual start. layersChanged walks the running processes into the
	// tree: the client saw none of their EXEC events.
	if restoreMissingLayers() > 0 || layerPushed.Load() {
		layersChanged()
	} else {
		C.esf_seed_tree()
	}
	return true
}

// gwfs_status returns the last esf_start result (a GWFS_* code) so the app can
// poll the ES-client health over XPC — e.g. to detect that the extension is
// running but blocked on Full Disk Access, and prompt for it. The result
// changes to GWFS_OK without a restart when the user grants Full Disk Access
// (see gwfs_start).
//
//export gwfs_status
func gwfs_status() C.int {
	return C.int(startStatus.Load())
}

//export gwfs_stop
func gwfs_stop() {
	startMu.Lock()
	if startRetryStop != nil {
		close(startRetryStop)
		startRetryStop = nil
	}
	C.esf_stop()
	startMu.Unlock()
	stopAllAuthClient() // the all-programs AUTH client
}

// gwfs_mute_path mutes a path prefix at the kernel boundary. The app calls this
// for its own executable after start (was its app-group
// container, which a process-path mute never matches), so the store it writes
// for every captured event can't itself be captured and feed back in. Returns 1 on
// success, 0 if the ES client isn't running or the mute was rejected.
// The app now calls gwfs_mute_host (its process,
// by audit token, and its signed identity) instead.
//
//export gwfs_mute_path
func gwfs_mute_path(prefix *C.char) C.int {
	if prefix == nil {
		return 0
	}
	ok := C.esf_mute_path(prefix)
	if ok == 0 {
		auditBuf.Add(audit.Event{Reason: audit.ESMuteFailed, Path: C.GoString(prefix),
			Detail: "es_mute_path failed; the store's own writes may feed back as events"})
	}
	return ok
}

// gwfs_stats returns the capture counters as a JSON object the app logs and
// reports. Volume control is the load-bearing assumption of this feature ("all
// accesses, including reads"), so every drop reason is observable: if `filtered`
// dwarfs `emitted` the path filters are doing their job, and a non-zero
// `overflow` or `truncated` means the endpoint is losing events and the operator
// should know. Caller frees with gwfs_free.
//
//export gwfs_stats
func gwfs_stats() *C.char {
	pruneAuthDenyForStats(time.Now().UnixMilli())
	out := statsSnapshot(uint64(C.esf_truncated_count()),
		uint64(C.esf_auth_select_failures()), C.esf_auth_client_active() != 0)
	if out == nil {
		return nil
	}
	return C.CString(string(out))
}

// statsSnapshot renders the counters as JSON. Split from the cgo wrapper (which
// only supplies the C-side counters and converts the result) so the reported
// shape is testable.
func statsSnapshot(truncated, authSelectFailures uint64, authClientActive bool) []byte {
	s := struct {
		Seen      uint64 `json:"seen"`
		Untracked uint64 `json:"untracked"`
		Filtered  uint64 `json:"filtered"`
		Coalesced uint64 `json:"coalesced"`
		Emitted   uint64 `json:"emitted"`
		Overflow  uint64 `json:"overflow"`
		// EnforcementDropped is the subset of Overflow that carried a deny/
		// would_deny/deny_unenforceable result — see statEnforcementDropped.
		EnforcementDropped uint64 `json:"enforcement_dropped"`
		Truncated          uint64 `json:"truncated"`
		Buffered           int    `json:"buffered_bytes"`
		Tracked            int    `json:"tracked_pids"`
		Status             int32  `json:"status"`
		// BadPush counts rejected local layer pushes.
		BadPush         uint64 `json:"bad_push"`
		LayerSaveFailed uint64 `json:"layer_save_failed"`
		// AUTH-path observability: none of these should ever be nonzero in
		// steady state, and each is a "silent fail-open" indicator otherwise —
		// see g_auth_select_failures (C) and statAuthPanicRecovered (Go).
		AuthSelectFailures uint64 `json:"auth_select_failures"`
		AuthPanicRecovered uint64 `json:"auth_panic_recovered"`
		// TreeOverflow counts skipped tree inserts once len(tree) reaches
		// maxTree — see statTreeOverflow.
		TreeOverflow uint64 `json:"tree_overflow"`
		// Adopted counts pids lazily adopted on the NOTIFY fs path — see
		// statAdopted.
		Adopted uint64 `json:"adopted"`
		// ParentMismatch counts inherit/adoption attempts refused because a
		// tracked parent's incarnation didn't match — see statParentMismatch.
		ParentMismatch uint64 `json:"parent_mismatch"`
		// AuthDenyEcho counts NOTIFY echoes of already-denied ops suppressed —
		// see statAuthDenyEcho.
		AuthDenyEcho uint64 `json:"auth_deny_echo"`
		// AuthDenyEchoUnused counts deny markers dropped without an echo —
		// see statAuthDenyEchoUnused.
		AuthDenyEchoUnused uint64 `json:"auth_deny_echo_unused"`
		// StaleExec counts lifecycle messages refused for describing an older
		// incarnation than the one tracked — cross-client reordering between
		// the AUTH and primary ES clients. See statStaleExec.
		StaleExec uint64 `json:"stale_exec"`
		// FsEnforceOn is what the installed local layers want (set in
		// updateAuthClient); AuthClientActive is whether the AUTH client is
		// ACTUALLY running (g_auth_client != NULL) right now. esf_set_enforce
		// is void, so these two can diverge — es_new_client/es_invert_muting/
		// es_subscribe failing there leaves FsEnforceOn true with no client
		// up. true+false here means enforcement is silently not happening.
		FsEnforceOn      bool `json:"fs_enforce_on"`
		AuthClientActive bool `json:"auth_client_active"`
		// The all-programs AUTH client.
		AllAuthActive     bool   `json:"all_auth_active"`
		AllAuthDenied     uint64 `json:"all_auth_denied"`
		AllAuthPanic      uint64 `json:"all_auth_panic_recovered"`
		AllAuthSelectFail uint64 `json:"all_auth_select_failures"`
	}{
		Seen:      statSeen.Load(),
		Untracked: statUntracked.Load(),
		Filtered:  statFiltered.Load(),
		Coalesced: statCoalesced.Load(),
		Emitted:   statEmitted.Load(),
		Overflow:  statOverflow.Load(),

		EnforcementDropped: statEnforcementDropped.Load(),
		Truncated:          truncated,
		Status:             startStatus.Load(),

		BadPush:         statBadPush.Load(),
		LayerSaveFailed: statLayerSaveFailed.Load(),

		AuthSelectFailures: authSelectFailures,
		AuthPanicRecovered: statAuthPanicRecovered.Load(),
		TreeOverflow:       statTreeOverflow.Load(),
		Adopted:            statAdopted.Load(),
		ParentMismatch:     statParentMismatch.Load(),
		AuthDenyEcho:       statAuthDenyEcho.Load(),
		AuthDenyEchoUnused: statAuthDenyEchoUnused.Load(),
		StaleExec:          statStaleExec.Load(),

		FsEnforceOn:      fsEnforceOn.Load(),
		AuthClientActive: authClientActive,

		AllAuthActive:     allActive.Load(),
		AllAuthDenied:     statAllDenied.Load(),
		AllAuthPanic:      statAllPanic.Load(),
		AllAuthSelectFail: statAllSelFail.Load(),
	}
	bufMu.Lock()
	s.Buffered = len(buf)
	bufMu.Unlock()
	treeMu.Lock()
	s.Tracked = len(tree)
	treeMu.Unlock()
	out, err := json.Marshal(s)
	if err != nil {
		return nil
	}
	return out
}

// drainHeader is the line prepended to every drained batch (JSON, then '\n',
// then the NDJSON frames). (DrainID, Incarnation) is stable across repeated
// redeliveries of the same un-acked batch, so the app can recognize "already
// stored this one" without inspecting frame contents.
type drainHeader struct {
	DrainID     uint64 `json:"drain_id"`
	Incarnation string `json:"incarnation"`
}

// newIncarnationID returns a fresh random UUID (v4) — a wire-visible instance
// tag, not a reproducible computation, so crypto/rand is fine here (unlike a
// workflow script, this is a long-lived process's identity, not something a
// test needs to replay deterministically).
func newIncarnationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Degrades to dedup-by-drain_id-alone for this run; never worse than no
		// incarnation tag at all.
		return "unavailable"
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// drainBatch moves buf into a new pending batch, or — if the last drained
// batch hasn't been acked yet — redelivers that same pending batch unchanged.
// New frames arriving while a batch is pending accumulate in buf and are only
// folded into the NEXT batch, once the current one is acked.
func drainBatch() []byte {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	if pending == nil {
		bufMu.Lock()
		if len(buf) == 0 {
			bufMu.Unlock()
			return nil
		}
		drainCounter++
		pendingID = drainCounter
		hdr, _ := json.Marshal(drainHeader{DrainID: pendingID, Incarnation: incarnation})
		pending = append(append(append([]byte{}, hdr...), '\n'), buf...)
		buf = buf[:0]
		bufMu.Unlock()
	}
	return pending
}

// ackBatch confirms the batch identified by id was durably stored by the
// app, so the extension stops redelivering it. A stale id — a retransmitted
// ack for a batch that's already been superseded, or any id that doesn't
// match the currently pending batch — is a no-op.
func ackBatch(id uint64) {
	pendingMu.Lock()
	if pending != nil && id == pendingID {
		pending = nil
	}
	pendingMu.Unlock()
}

//export gwfs_drain_events
func gwfs_drain_events() *C.char {
	out := drainBatch()
	if out == nil {
		return nil
	}
	return C.CString(string(out))
}

// gwfs_ack_events confirms the drained batch identified by id was durably
// stored by the app — the extension stops redelivering it on the next drain.
//
//export gwfs_ack_events
func gwfs_ack_events(id C.ulonglong) {
	ackBatch(uint64(id))
}

//export gwfs_free
func gwfs_free(p *C.char) {
	C.free(unsafe.Pointer(p))
}

// esfOnExec re-evaluates a process's identity after it execs a new image: if
// a profile owns the binary, (re)establish tracking under that profile. A
// pid that (or whose parent) was already part of a tracked subtree stays
// tracked — see onExec — so a descendant execing an image no user profile
// owns (e.g. `claude-code` spawning `cat`) remains enforceable and
// attributed to the ancestor's profile, rather than silently escaping
// monitoring. Returns 1 if pid ends up tracked, 0
// otherwise, so the C side can mirror the decision onto the AUTH client's
// process selection (see auth_select in es_bridge_darwin.c) — a pid this
// returns 0 for must never receive an AUTH event, or an untracked process
// would pay enforcement latency for nothing.
//
// Wrapped in defer/recover per the spec's fail-open clause, same as
// esfAuthOpenFlags/esfAuthFsAllow below: this is now called from the AUTH
// path too (handle_auth's AUTH_EXEC case), which holds the exec open until
// this returns, so a panic here must not propagate into cgo and abort the
// extension host with the exec still held. On recover, returns 0 (untracked)
// — unlike esfAuthOpenFlags/esfAuthFsAllow, that is NOT "fail-open allow" on
// its own: the C side responds allow to AUTH_EXEC regardless (exec is never
// denied), so 0 here only means the panicking pid skips AUTH selection, same
// as any other untracked pid. Recovery is counted (statAuthPanicRecovered),
// never silent.
//
//export esfOnExec
func esfOnExec(pid, ppid C.int, execPath, signingID, teamID, cdhash *C.char, pidversion, uid, parentPidversion C.uint) (tracked C.int) {
	defer func() {
		if r := recover(); r != nil {
			statAuthPanicRecovered.Add(1)
			tracked = 0 // fail-open: see comment above — skips AUTH selection only
		}
	}()
	tracked = boolToC(onExec(int32(pid), int32(ppid), engine.Identity{
		Path:      C.GoString(execPath),
		SigningID: C.GoString(signingID),
		TeamID:    C.GoString(teamID),
		CDHash:    C.GoString(cdhash),
	}, uint32(pidversion), uint32(uid), uint32(parentPidversion)))
	return
}

// esfOnAuthExec is the AUTH_EXEC peer of esfOnExec: it decides a PROSPECTIVE
// exec (the kernel still holds it) and returns 1 if the target image would be
// tracked, so the C side can select it on the AUTH client before the new image
// runs its first instruction. Unlike esfOnExec it does not commit the identity
// transition — see onAuthExec for why an exec that can still fail or be denied
// by another ES client must not replace the running image's policy.
//
// Same defer/recover fail-open contract as esfOnExec: this runs with the exec
// held open, so a panic must not propagate into cgo. On recover it returns 0,
// which means "don't select" — the exec is allowed regardless (the C side
// responds allow unconditionally) and NOTIFY_EXEC still reconciles.
//
//export esfOnAuthExec
func esfOnAuthExec(pid, ppid C.int, execPath, signingID, teamID, cdhash *C.char, pidversion, uid, parentPidversion C.uint) (tracked C.int) {
	defer func() {
		if r := recover(); r != nil {
			statAuthPanicRecovered.Add(1)
			tracked = 0
		}
	}()
	tracked = boolToC(onAuthExec(int32(pid), int32(ppid), engine.Identity{
		Path:      C.GoString(execPath),
		SigningID: C.GoString(signingID),
		TeamID:    C.GoString(teamID),
		CDHash:    C.GoString(cdhash),
	}, uint32(pidversion), uint32(uid), uint32(parentPidversion)))
	return
}

// onExec is the cgo-free core of esfOnExec (the exported wrapper only converts
// C strings), so the tree/identity logic is unit-testable without an ES client.
// Returns whether pid is selected on the AUTH client after the call. When
// the user has no local layer the existing tree entry, if any, is left
// untouched — availability fails open — so the return value reflects
// whatever was already there.
//
// On an image no user profile owns, pid is NOT dropped from the tree if it
// (or its parent) is already tracked: a tracked program's subprocess tree
// (git, go build, shells, cat) must stay enforceable and attributed to the
// ancestor's profile, or a deny rule is trivially bypassed by spawning a
// subprocess.
//
// parentPidversion is the PARENT's incarnation (read from parent_audit_token
// under the message-version-4 guard in es_bridge_darwin.c; 0 when the
// message predates that field). It gates ONLY the ppid-inherit branch below
// — a recycled parent pid (the real tracked parent died, its EXIT was
// missed) must not let an unrelated new process inherit that parent's
// enforcement/attribution. It never applies to the already-tracked-pid
// branch just above: that pid's OWN pidversion legitimately changes on every
// exec, so there is nothing to validate it against. Zero-tolerance on both
// sides — parentPidversion == 0 (unknown: pre-v4 message) or the stored
// entry's pidversion == 0 (unknown: seeded by identity_darwin.c, which has
// no live incarnation to read) — degrades to today's pid-only behavior
// rather than refusing to track.
func onExec(pid, ppid int32, id engine.Identity, pidversion, uid, parentPidversion uint32) bool {
	if localLayers.Get(uid) == nil {
		treeMu.Lock()
		_, tracked := tree[pid]
		treeMu.Unlock()
		return tracked
	}
	treeMu.Lock()
	defer treeMu.Unlock()
	if staleExecLocked(pid, pidversion) {
		statStaleExec.Add(1)
		// Return the CURRENT tracking state, not the stale message's verdict:
		// the C bridge mirrors this onto AUTH selection, and answering with
		// the obsolete transition's result would deselect (or re-select under
		// a dead token) the live incarnation.
		pi, tracked := tree[pid]
		return tracked && pi.selected()
	}
	out, ok := evalExecLocked(pid, ppid, id, pidversion, uid, parentPidversion, true)
	if !ok {
		// Neither pid nor ppid is tracked: a genuinely unrelated process
		// execing a non-matching image. Nothing to delete — there was nothing
		// here.
		return false
	}
	tree[pid] = out.entry
	// This exec is now committed, so any prospective entry for this pid has
	// been resolved — by this transition or by an earlier one that superseded
	// it. Either way the pending copy is no longer the best answer available.
	delete(pendingExec, pid)
	return out.entry.selected()
}

// staleExecLocked reports whether a lifecycle message for pid describes an
// incarnation OLDER than the one already recorded.
//
// ES guarantees message ordering within a single client, NOT across clients.
// AUTH_EXEC rides the AUTH client and NOTIFY_EXEC the primary one, so a newer
// exec decided on the AUTH client can already have updated this pid while the
// primary client still has an older NOTIFY_EXEC queued. Applied unconditionally
// that older message restores the older image's profile and identity over the
// running one — and when the older image belonged to a profile with laxer rules,
// the live process's denied access silently becomes allowed until some later
// notification happens to reconcile it.
//
// pidversion is monotonic for a given pid (the kernel bumps it on every exec),
// so "older" is a plain comparison. Zero on either side means UNKNOWN, never
// older: esf_seed_tree's walk passes 0 for every currently-running pid because
// a bare pid off proc_listpids has no live incarnation to read, and entries it
// seeded store 0 for the same reason. Treating either as stale would refuse
// every re-seed and stop tracking real processes.
//
// Caller holds treeMu.
func staleExecLocked(pid int32, pidversion uint32) bool {
	if pidversion == 0 {
		return false
	}
	pi, ok := tree[pid]
	return ok && pi.pidversion != 0 && pidversion < pi.pidversion
}

// execOutcome is the tree entry an exec produces, separated from the act of
// storing it so a PROSPECTIVE exec (AUTH_EXEC, decided while the kernel still
// holds the exec) can be evaluated without being committed.
type execOutcome struct {
	entry procInfo
}

// evalExecLocked computes what an exec does to pid's tracking state, returning
// ok=false when the exec leaves pid untracked. commit distinguishes a real
// transition from a prospective evaluation: only a real one consumes the
// bounded tree budget and moves the counters, so a held-but-never-committed
// exec cannot inflate either. Caller holds treeMu.
func evalExecLocked(pid, ppid int32, id engine.Identity, pidversion, uid, parentPidversion uint32, commit bool) (execOutcome, bool) {
	if pi, tracked := tree[pid]; tracked {
		// Already-tracked pid execing a new image: KEEP the entry under the
		// root's identity, only refreshing the per-incarnation fields.
		// Entries prune on EXIT (see onExit).
		//
		// pidversion is only overwritten when known (nonzero): esf_seed_tree's
		// re-seed walk (a layer push re-runs it) calls esfOnExec with
		// pidversion=0 for every currently-running pid, including ones
		// ALREADY tracked with a real, live pidversion from an earlier live
		// EXEC/FORK. Zeroing that on re-seed would degrade session_id tagging
		// and — worse — disable parent-incarnation mismatch detection for
		// this pid's children (a stored 0 always zero-tolerance-passes) until
		// this pid's own next fs event happens to self-heal it (see
		// onFsEvent). uid refreshes unconditionally: unlike pidversion there
		// is no "unknown" sentinel for it worth preserving over.
		if pidversion != 0 {
			pi.pidversion = pidversion
		}
		pi.uid = uid
		// The local layer decides on the new image itself; a child of a local
		// profile's process that execs an image no user profile owns stays
		// with its parent's profile.
		return execOutcome{entry: withLocal(pi, uid, id)}, true
	}
	if pi, ok := tree[ppid]; ok {
		if !(parentPidversion == 0 || pi.pidversion == 0 || pi.pidversion == parentPidversion) {
			// tree[ppid] is a stale, since-exited incarnation of a recycled
			// pid — not the real ancestor. Nothing to self-heal here (pid
			// itself was never tracked, so there's no stale entry to delete).
			if commit {
				statParentMismatch.Add(1)
			}
			return execOutcome{}, false
		}
		// ppid-inherit: fork wasn't observed for this pid (e.g. posix_spawn
		// raced the ES subscription), but its parent is tracked. Inherit the
		// parent's profile and identity exactly like onFork does, bounded the same
		// way (see maxTree).
		if commit && len(tree) >= maxTree {
			statTreeOverflow.Add(1)
			return execOutcome{}, false
		}
		pi.pidversion = pidversion
		pi.uid = uid
		return execOutcome{entry: withLocal(pi, uid, id)}, true
	}
	// No tracked ancestor: a local profile that owns the image (the default
	// profile owns every process) wants its events.
	if lp := localProfileFor(uid, id); lp != "" {
		if commit && len(tree) >= maxTree {
			statTreeOverflow.Add(1)
			return execOutcome{}, false
		}
		return execOutcome{entry: procInfo{identity: id, pidversion: pidversion, uid: uid, local: lp, self: id, localID: id}}, true
	}
	return execOutcome{}, false
}

// onAuthExec handles AUTH_EXEC: the exec is decided here, while the kernel
// still holds it, so the new image's very first operation already sees the
// right AUTH selection. Returns whether the TARGET image would be tracked,
// which is what the C bridge selects on.
//
// It deliberately does NOT commit into tree. AUTH_EXEC describes a PROSPECTIVE
// exec: image activation can still fail, and another ES client subscribed to
// AUTH_EXEC can still deny it — Apple delivers AUTH messages to every
// subscriber and resolves them most-restrictive-wins, so running last
// guarantees nothing. A failed exec produces no NOTIFY_EXEC, so nothing would
// ever arrive to undo a premature commit, and the surviving process would keep
// running under the target image's policy: an enforced agent that merely
// ATTEMPTS to exec a laxer app's binary would have its deny rules dropped.
//
// The outcome is recorded as PENDING instead, and consulted for a pid with no
// committed entry — which is exactly the gap AUTH_EXEC exists to fill, a pid
// that was not tracked before this exec — or for an op whose live pidversion
// matches the pending one, which proves the exec landed (see procForAuth). Any
// other op by an already-committed pid keeps its committed policy until
// NOTIFY_EXEC confirms the transition, so a held exec that never lands never
// drops enforcement on the process that is still running.
func onAuthExec(pid, ppid int32, id engine.Identity, pidversion, uid, parentPidversion uint32) bool {
	if localLayers.Get(uid) == nil {
		return false
	}
	treeMu.Lock()
	defer treeMu.Unlock()
	if staleExecLocked(pid, pidversion) {
		statStaleExec.Add(1)
		pi, tracked := tree[pid]
		return tracked && pi.selected()
	}
	out, ok := evalExecLocked(pid, ppid, id, pidversion, uid, parentPidversion, false)
	if !ok {
		return false
	}
	// Bounded like the tree itself. A pending entry is only ever consumed by a
	// later commit or by the pid exiting, so the only way to accumulate them is
	// repeated execs that never complete.
	if _, exists := pendingExec[pid]; !exists && len(pendingExec) >= maxTree {
		statTreeOverflow.Add(1)
		return out.entry.selected() // still select it: coverage without bookkeeping beats neither
	}
	pendingExec[pid] = out.entry
	return out.entry.selected()
}

// healedIncarnationLocked applies the incarnation self-heal to a tracked entry
// and reports whether it changed. The caller holds treeMu and is responsible
// for storing the result.
//
// uid rides along with the pidversion refresh (and only with it): both come
// from the same live audit token, so applying one without the other would mix
// two observations of the process.
//
// The heal is FORWARD-ONLY. A message carrying an older pidversion than the one
// recorded is the same cross-client reordering staleExecLocked refuses (ES
// orders within a client, not across the AUTH and primary ones); accepting it
// would undo a newer exec's version and re-enable the parent-mismatch
// zero-tolerance path for this pid's children.
//
// Shared by the two tiers that see a live audit token for an already-tracked
// pid — onFsEvent on the NOTIFY path and procForAuth on the AUTH path — so the
// rule cannot drift between them. A pidversion of 0 means "unknown" (the
// startup walk's seed, see identity_darwin.c) and never heals anything.
func healedIncarnationLocked(pi procInfo, pidversion, uid uint32) (procInfo, bool) {
	if pidversion == 0 || pi.pidversion == pidversion {
		return pi, false
	}
	if pi.pidversion != 0 && pidversion < pi.pidversion {
		statStaleExec.Add(1)
		return pi, false
	}
	pi.pidversion = pidversion
	pi.uid = uid
	return pi, true
}

// procForAuth resolves the policy the AUTH tier judges pid under: the committed
// tree entry when there is one, otherwise a pending (held, not yet committed)
// exec. Committed wins so a prospective exec can never weaken a process that is
// still running the old image — see onAuthExec.
//
// The one exception is a pending exec whose pidversion equals the live one. The
// pending entry's pidversion came from the AUTH_EXEC target's audit token, and
// the kernel only hands an op that incarnation once the exec has landed — so
// the acting process IS the new image, and NOTIFY_EXEC (on the other client)
// simply has not committed it yet. Judging it under the committed entry would
// apply the old image's rules to the new one for that window, and healing the
// committed entry would stamp the new image's pidversion onto the old app's
// identity (the "laundering" case). Neither entry is modified here; the
// NOTIFY_EXEC commit settles the tree.
//
// pidversion is the acting process's live incarnation, read from this AUTH
// message's audit token (uid from the same token). It self-heals a committed
// entry the startup walk seeded with 0, as the NOTIFY path does, because a
// DENIED op never produces a NOTIFY event: for a
// process the startup walk seeded with 0, the AUTH tier can be the first and
// only place a live incarnation is ever observed, and every frame it emits
// (emitLocalFsDeny) tags session_id with the stored value. Without this, a
// long-lived seeded agent's deny frames carry :pid:0 and a join on
// session_id — the correlation key for file activity — silently drops them,
// so a blocked operation shows up nowhere in the UI built to surface it.
//
// A PENDING entry is deliberately not healed: its pidversion came from the
// AUTH_EXEC message that created it, describing the image the process is about
// to become, not the one acting now.
func procForAuth(pid int32, pidversion, uid uint32) (procInfo, bool) {
	treeMu.Lock()
	defer treeMu.Unlock()
	if pending, ok := pendingExec[pid]; ok && pidversion != 0 && pending.pidversion == pidversion {
		return pending, true
	}
	if pi, ok := tree[pid]; ok {
		// Heal an entry the startup walk seeded (pidversion 0), the case the
		// heal exists for; a stale (older) one is refused and counted there.
		// A live pidversion AHEAD of a known one is an
		// exec this tier holds no pending entry for — onAuthExec skips the
		// record when pendingExec is full — and NOTIFY_EXEC has not committed
		// yet: stamping it here would put the new image's incarnation on the
		// old app's identity (laundering). The old entry judges the op until
		// the commit, the same gap a full pending table already leaves.
		forward := pi.pidversion != 0 && pidversion > pi.pidversion
		if !forward {
			if healed, changed := healedIncarnationLocked(pi, pidversion, uid); changed {
				pi = healed
				tree[pid] = pi
			}
		}
		return pi, true
	}
	pi, ok := pendingExec[pid]
	return pi, ok
}

// esfOnFork adds a forked child to the tree, inheriting the parent's profile +
// identity. That inheritance persists across execs, too: a monitored
// process's child stays monitored under the ancestor's profile even after it
// execs an image no user profile owns (see onExec) — esfOnExec re-evaluates
// identity on every exec only so a descendant that a DIFFERENT user profile
// owns can re-home to it, not to drop monitoring. Returns 1 if the child ends up
// tracked (i.e. the parent was tracked), 0 otherwise — see esfOnExec's
// comment on why the C side needs this.
//
//export esfOnFork
func esfOnFork(pid, ppid C.int, pidversion, uid, parentPidversion C.uint) C.int {
	return boolToC(onFork(int32(pid), int32(ppid), uint32(pidversion), uint32(uid), uint32(parentPidversion)))
}

// parentPidversion is the forking PARENT's own incarnation, read by the C
// side straight off m->process->audit_token (for a FORK message, m->process
// IS the forking parent — no message-version dependency, unlike onExec's
// parent_audit_token read). Validated against tree[ppid]'s stored
// pidversion with the same zero-tolerance rule as onExec's ppid-inherit
// branch — see its comment.
func onFork(pid, ppid int32, pidversion, uid, parentPidversion uint32) bool {
	treeMu.Lock()
	defer treeMu.Unlock()
	p, ok := tree[ppid]
	if ok && !(parentPidversion == 0 || p.pidversion == 0 || p.pidversion == parentPidversion) {
		// tree[ppid] is a stale, since-exited incarnation of a recycled pid —
		// not the real forking parent. Fold into the same self-heal path as
		// the untracked-parent case below: this pid must not inherit
		// enforcement/attribution meant for a dead process either way.
		statParentMismatch.Add(1)
		ok = false
	}
	if !ok {
		// pid-reuse self-heal: a fork gives pid a fresh start, so any stale
		// tree[pid] entry left over from a missed EXIT (a recycled pid) must
		// not survive it — otherwise this pid, and any of ITS descendants via
		// onExec's ppid-inherit branch, would inherit enforcement/attribution
		// meant for a process that's actually dead. The C side already
		// deselects the AUTH mirror for this pid when it sees tracked=0
		// returned here, so deleting the stale Go entry keeps both sides
		// consistent. Deliberately no pidversion comparison against pid's OWN
		// prior entry: pidversion changes on every exec in this model, so
		// gating the delete on it would also untrack every legitimate
		// descendant re-exec.
		delete(tree, pid)
		return false
	}
	// Fork is the main tree-growth path (every monitored subtree grows one
	// child at a time here), so it's bounded the same way as onExec's
	// ppid-inherit branch — see maxTree.
	if _, already := tree[pid]; !already && len(tree) >= maxTree {
		statTreeOverflow.Add(1)
		return false
	}
	p.pidversion = pidversion
	// The child carries its OWN uid: a setuid child of a monitored process
	// resolves "~" against the user it actually runs as.
	p.uid = uid
	tree[pid] = p
	return p.selected()
}

//export esfOnExit
func esfOnExit(pid C.int) {
	onExit(int32(pid))
}

func onExit(pid int32) {
	treeMu.Lock()
	delete(tree, pid)
	// A held exec that never committed leaves a pending entry behind (a failed
	// exec produces no NOTIFY_EXEC to clear it). The process is gone, so this
	// is where that entry is reclaimed.
	delete(pendingExec, pid)
	treeMu.Unlock()
}

// esfOnFsEvent is the hot path: for a filesystem operation by pid, drop it
// unless the pid is in a monitored tree AND the accessed path passes the
// profile's path scope (or a rule decided it), then buffer a seq-less FsEventFrame for the app to stamp +
// stream. tsMillis is the event time (Unix ms). pidversion/uid are the
// ACTOR's own (for a lazily-adopted pid's fresh procInfo); ppid/parentPidversion
// are the actor's parent's, used only to attempt adoption when pid itself is
// untracked — see onFsEvent. Returns 1 iff this call newly ADOPTED pid (0
// otherwise, whether because it was already tracked, stayed untracked, or the
// adoption path wasn't taken) — the C side uses that, and ONLY that, to decide
// whether to auth_select the adoptee onto the AUTH client (see handle_fs);
// this Go side must never call auth_select itself.
//
//export esfOnFsEvent
func esfOnFsEvent(pid C.int, op, path, targetPath, access *C.char, isDir C.int, tsMillis C.longlong, pidversion, uid C.uint, ppid C.int, parentPidversion C.uint) C.int {
	return boolToC(onFsEvent(int32(pid), C.GoString(op), C.GoString(path), C.GoString(targetPath),
		C.GoString(access), isDir == 1, int64(tsMillis), uint32(pidversion), uint32(uid),
		int32(ppid), uint32(parentPidversion)))
}

// onFsEvent is the cgo-free core of esfOnFsEvent: scope check → path filter →
// coalesce → buffer. Split out so the filtering rules (the part that decides
// what leaves the device) are unit-testable without an ES client.
//
// Stale-pidversion self-heal: an already-tracked pid's stored pidversion can
// go stale without any FORK/EXIT ever being missed — a re-exec under one of
// the kernel-muted program prefixes (kMutePrefixes: TMPDIR-rooted toolchains
// like `go run`/npx live under /private/var/folders, plus /System, /usr/lib,
// ...) generates no NOTIFY_EXEC at all, so onExec's already-tracked-pid
// refresh branch never runs for it. Left unhealed, this pid's stored
// pidversion would be a real but STALE nonzero value forever, and every
// later ppid-inherit/onFork/adoption attempt from one of ITS children would
// be refused as a parent-incarnation mismatch (statParentMismatch) — a
// capture regression versus pre-hardening behavior, not mere observability
// noise. Every fs event already carries the actor's own CURRENT pidversion,
// so this heals it organically here instead: when pid is tracked and its
// live pidversion is known (nonzero) and differs from what's stored,
// refresh pidversion (and uid, which changes together on an exec) in
// place — exactly what the muted NOTIFY_EXEC would have done. sessionID
// (which reads pi.pidversion) then correctly follows the real incarnation
// too, not a stale one.
//
// Lazy adoption: when pid itself isn't tracked, this is normally where the
// event gets dropped (statUntracked) — but if pid's PARENT is tracked (same
// parent-incarnation rule as onExec's ppid-inherit branch/onFork; see their
// comments — a mismatch here counts statParentMismatch exactly like those),
// adopt pid now rather than lose the event. This heals one generation per
// event: a missed-fork chain (the posix_spawn race)
// adopts progressively as its processes touch files, narrowing that capture
// gap without waiting for a future exec/fork that may never come. Gated on
// a local layer for the ACTOR's own uid BEFORE
// the tree is touched: adopting a uid that has no layer would insert
// an entry that can never be scoped/enforced against and would tell the C
// side to AUTH-select a pid for no functional reason — and running the gate
// first means a gated-out event is counted once (untracked), never as both
// adopted and untracked. Also bounded by maxTree exactly like the other
// growth paths — an insert skipped by the bound is counted (statTreeOverflow)
// and the event still drops as untracked, same as if there were no parent to
// adopt from or no layer for it.
//
// Returns whether pid was adopted BY THIS CALL (not whether it ended up
// tracked) — the sole signal the C caller needs to select the adoptee onto
// the AUTH client for its FUTURE ops (see esfOnFsEvent above); the op that
// triggered adoption itself already happened and is only ever recorded, per
// this function's normal enforcement-stamping below (deny_unenforceable, not
// a false "deny").
func onFsEvent(pid int32, op, path, targetPath, access string, isDir bool, tsMillis int64, pidversion, uid uint32, ppid int32, parentPidversion uint32) (adopted bool) {
	statSeen.Add(1)

	treeMu.Lock()
	pi, tracked := tree[pid]
	if tracked {
		if healed, ok := healedIncarnationLocked(pi, pidversion, uid); ok {
			pi = healed
			tree[pid] = pi
		}
	}
	var adoptCandidate procInfo
	canAdopt, justAdopted := false, false
	if !tracked {
		if ppi, ok := tree[ppid]; ok {
			if parentPidversion == 0 || ppi.pidversion == 0 || ppi.pidversion == parentPidversion {
				adoptCandidate, canAdopt = ppi, true
			} else {
				statParentMismatch.Add(1)
			}
		}
	}
	treeMu.Unlock()

	// The layer lookup runs here, unlocked: never nested inside a treeMu
	// critical section.
	//
	// TOCTOU window: adoptCandidate is a value-type SNAPSHOT of tree[ppid]
	// taken under the lock above, and tree itself is unlocked from here until
	// the second treeMu.Lock() below — several concurrent writers can run in
	// that window and touch tree[ppid]/tree[pid]: esf_seed_tree's re-seed
	// walk (esfOnExec, e.g. after a layer push), onExit pruning an EXITed
	// pid, and — the one most likely to actually land here, since it runs on
	// a genuinely independent thread of control — AUTH_EXEC's esfOnExec,
	// which fires on the SECOND, AUTH-subscribed es_client's own serial
	// dispatch queue (a different queue than the one delivering this NOTIFY
	// fs event), so it can run truly concurrently with this call and
	// refresh/re-home tree[ppid] mid-window. The effect is bounded: at worst
	// the insert below uses a profile/identity/pidversion that's one step
	// stale versus whatever tree[ppid] settled to a moment later — the same
	// "identity frozen at the moment of inheritance" tradeoff onFork already
	// accepts by reading its parent entry under a single lock and returning.
	// It never corrupts an UNRELATED pid's entry (map keys are independent),
	// and the maxTree check under the second lock still runs against the
	// tree's actual live state at insert time, not against a stale read.
	if canAdopt && localLayers.Get(uid) == nil {
		canAdopt = false
	}
	if canAdopt {
		treeMu.Lock()
		if len(tree) >= maxTree {
			statTreeOverflow.Add(1)
		} else {
			adoptCandidate.pidversion = pidversion
			adoptCandidate.uid = uid
			tree[pid] = adoptCandidate
			pi, tracked, justAdopted = adoptCandidate, true, true
			// The C caller AUTH-selects an adoptee whose profile enforces
			// fs rules.
			adopted = adoptCandidate.selected()
		}
		treeMu.Unlock()
	}

	if !tracked {
		statUntracked.Add(1)
		return false
	}
	if justAdopted {
		statAdopted.Add(1)
	}
	if localLayers.Get(pi.uid) == nil {
		statUntracked.Add(1)
		return adopted
	}
	// The local profile's fs rules, on BOTH sides of an op that
	// carries a targetPath, exactly as authFsAllow decides. A NOTIFY for an
	// op the rules block means the AUTH tier didn't/couldn't stop it (a
	// pre-rule fd, or AUTH momentarily unsubscribed) → deny_unenforceable,
	// never a false deny: a notify means the op already happened. The one
	// NOTIFY that does NOT mean that is the kernel's echo of an op AUTH just
	// blocked, which consumeAuthDeny filters out (see markAuthDeny).
	lr := localFsRule(pi, path, targetPath, op, access)
	if lr.Block {
		lr.Result = engine.ResultDenyUnenforceable
		if consumeAuthDeny(pid, op, path, targetPath, tsMillis) {
			statAuthDenyEcho.Add(1)
			return
		}
	}
	// The local layer's own scope (reads off by default, the user's
	// exclude_paths); it considers the destination too: a rename INTO a
	// monitored subtree from outside it is an event about that subtree.
	ld := localFs(pi, path, targetPath, op, access)
	// A read of a sensitive path is always recorded locally;
	// when this client sees it (OPEN subscribed, pid tracked) it owns it,
	// and the sensitive-read client skips it.
	sensitive := isSensitiveFor(pi.uid, path) || (targetPath != "" && isSensitiveFor(pi.uid, targetPath))
	if sensitive && !ld.Matched {
		ld = profile.FsDecision{Matched: true, ProfileID: localProfileOf(pi)}
	}
	// A local rule outcome is reported even outside the local scope (what
	// the user decided, not only watched).
	if lr.Result != engine.ResultObserve && !ld.Matched {
		ld = profile.FsDecision{Matched: true, ProfileID: localProfileOf(pi)}
	}
	if !ld.Matched {
		statFiltered.Add(1)
		return // outside the profile's scope
	}
	// The rule outcome is in the coalesce key: keying on access alone would
	// let an EARLIER observe of this exact (pid, op, path) suppress a LATER
	// would_deny/deny_unenforceable for up to coalesceWindowMs after a rule
	// change lands mid-window.
	if !coalesce(pid, op, access+"|"+lr.Result, path, tsMillis) {
		statCoalesced.Add(1)
		return // a duplicate of a very recent identical access+result
	}
	frame := endpointwire.FsEventFrame{
		TS:        tsMillis,
		Kind:      endpointwire.FsEventKind,
		SessionID: sessionID(bootUUID, pid, pi.pidversion),
		Payload: endpointwire.FsEventPayload{
			Path:       path,
			Op:         op,
			Access:     access,
			TargetPath: targetPath,
			IsDir:      isDir,
			Result:     engine.ResultObserve,
		},
	}
	frame.Local = profile.Tag(ld.ProfileID, pi.identity)
	frame.Local.UID = pi.uid // the owner's host app keeps it
	frame.Local.Sensitive = sensitive
	if r := lr.Result; profile.Decided(r) {
		frame.Local.Result, frame.Local.Rule = r, lr.Ref(pi.local)
	}
	identFirstSightParent(frame.SessionID, pid, pi.pidversion, pi.uid, tsMillis, ppid, parentPidversion)
	line, err := json.Marshal(frame)
	if err != nil {
		return
	}
	appendFrame(line)
	return
}

// strongerFsResult folds two outcomes for one operation into the one that must
// be reported. A deny anywhere outranks an allow: an open whose write half is
// denied is not an "allow" because its read half was permitted, and a rename
// denied on its destination is not an "allow" because its source was fine.
func strongerFsResult(a, b string) string {
	if fsResultRank(b) > fsResultRank(a) {
		return b
	}
	return a
}

func fsResultRank(result string) int {
	switch result {
	case engine.ResultDeny:
		return 4
	case engine.ResultDenyUnenforceable:
		return 3
	case engine.ResultWouldDeny:
		return 2
	case engine.ResultAllow:
		return 1
	default: // ResultObserve and anything unknown
		return 0
	}
}

// authOpenFlags decides an AUTH_OPEN: per requested access class (read/write),
// strip the bits a Block rule matches. FAIL-OPEN: untracked pid or no rule →
// flags unchanged. Never answers DENY, but the kernel fails the open with
// EPERM as soon as any requested bit is stripped (seen on device: an O_RDWR
// open with only read stripped fails too) and still sends the NOTIFY_OPEN
// with the requested flags. That NOTIFY is the echo of this deny, so a strip
// plants the same marker authFsAllow does.
//
// The two classes are asked one by one because each bit is stripped
// independently, which a folded result could not express.
func authOpenFlags(pid int32, pidversion, uid uint32, path string, fflags uint32, tsMillis int64) uint32 {
	const fread, fwrite = 0x1, 0x2
	pi, tracked := procForAuth(pid, pidversion, uid)
	if !tracked {
		return fflags
	}
	acc := "read"
	if fflags&fwrite != 0 {
		acc = "write"
		if fflags&fread != 0 {
			acc = "readwrite"
		}
	}
	allowed := fflags
	// The local profile's fs rules. Any stripped bit fails the
	// open.
	rule, appRule := "", ""
	for _, c := range []struct {
		bit   uint32
		class string
	}{{fread, "read"}, {fwrite, "write"}} {
		if fflags&c.bit == 0 {
			continue
		}
		if d := localFsClass(pi, path, c.class); d.Block {
			allowed &^= c.bit
			if rule == "" {
				rule = d.Ref(pi.local)
			}
			if appRule == "" && d.Chain != profile.ChainAll {
				appRule = d.Ref(pi.local)
			}
		}
	}
	// Both chains' rules are reported; the all-programs chain's once
	// between the two AUTH clients (reportProfileDeny).
	if allowed != fflags {
		reportProfileDeny(pi, pid, "open", path, "", acc, appRule, allChainOpenRule(pi, path, fflags), rule,
			allCovers(path), tsMillis)
	}
	return allowed
}

// authFsAllow decides every non-open AUTH event. 1 = allow, 0 = deny.
// FAIL-OPEN on untracked/unknown. Denies when EITHER side matches for any op
// that carries a non-empty targetPath — not just rename: link (which is also
// how the C bridge normalizes clone/copyfile) can materialize a new file
// INTO a protected directory from an unprotected source (`ln /tmp/x
// ~/docs/f`), and exchangedata already arrives here normalized to op=rename.
// Checking only path would let that source-side check pass while the write
// actually lands on the protected target — a real bypass, not just a missed
// notification.
func authFsAllow(pid int32, pidversion, uid uint32, op, path, targetPath string, tsMillis int64) int32 {
	pi, tracked := procForAuth(pid, pidversion, uid)
	if !tracked {
		return 1
	}
	// The local profile's fs rules.
	d := localFsRule(pi, path, targetPath, op, "")
	if !d.Block {
		return 1
	}
	// Both chains' rules; the all-programs chain's once between the two
	// AUTH clients. The echo marker is planted last
	// (reportProfileDeny), with nothing fallible left between there and the
	// kernel being told DENY: everything before can panic, and the shim's
	// recover then fails OPEN — the op really executes and its NOTIFY is
	// genuine, so a marker planted earlier would swallow exactly the frame
	// that records it.
	reportProfileDeny(pi, pid, op, path, targetPath, "", appChainRule(pi, op, path, targetPath, ""),
		allChainRule(pi, op, path, targetPath), d.Ref(pi.local), allCovers(path, targetPath), tsMillis)
	return 0
}

// esfAuthOpenFlags is the //export shim for authOpenFlags. Wrapped in
// defer/recover per the spec's fail-open clause: a panic in the Go decision
// path must still answer AUTH_OPEN (with flags unchanged, i.e. allow)
// rather than propagate into the cgo boundary and crash the extension host.
// Recovery is counted (statAuthPanicRecovered), never silent.
//
//export esfAuthOpenFlags
func esfAuthOpenFlags(pid C.int, pidversion, uid C.uint, path *C.char, fflags C.uint, tsMillis C.longlong) (allowed C.uint) {
	defer func() {
		if r := recover(); r != nil {
			statAuthPanicRecovered.Add(1)
			allowed = fflags // fail-open: flags unchanged
		}
	}()
	allowed = C.uint(authOpenFlags(int32(pid), uint32(pidversion), uint32(uid), C.GoString(path), uint32(fflags), int64(tsMillis)))
	return
}

// esfAuthFsAllow is the //export shim for authFsAllow. Same defer/recover
// fail-open contract as esfAuthOpenFlags — see its comment.
//
//export esfAuthFsAllow
func esfAuthFsAllow(pid C.int, pidversion, uid C.uint, op, path, targetPath *C.char, tsMillis C.longlong) (allow C.int) {
	defer func() {
		if r := recover(); r != nil {
			statAuthPanicRecovered.Add(1)
			allow = 1 // fail-open: allow
		}
	}()
	allow = C.int(authFsAllow(int32(pid), uint32(pidversion), uint32(uid), C.GoString(op), C.GoString(path),
		C.GoString(targetPath), int64(tsMillis)))
	return
}

// enforcementResultMarkers are the raw JSON substrings identifying a
// non-observe/allow result field. Used only to COUNT overflow drops (see
// countEnforcementDrops) — a raw substring scan, not a parse, so it stays
// cheap enough for the overflow path, which by definition only runs under
// the heaviest load.
var enforcementResultMarkers = [][]byte{
	[]byte(`"result":"deny"`),
	[]byte(`"result":"would_deny"`),
	[]byte(`"result":"deny_unenforceable"`),
}

// countEnforcementDrops reports how many lines in a soon-to-be-discarded
// overflow range carry an enforcement outcome (deny/would_deny/
// deny_unenforceable) rather than routine observe/allow traffic. Buffer
// overflow is at-most-once by design (V0 accepts gaps under the heaviest
// load), but which frames get dropped matters: a deny frame is the ONLY
// record that a blocked op happened, so losing it silently would be worse
// than losing an observe. Preferential retention (never drop an enforcement
// frame under overflow) is DEFERRED — this is observability only, so an
// operator can tell overflow is eating signal, not just noise.
func countEnforcementDrops(dropped []byte) uint64 {
	var n uint64
	for _, marker := range enforcementResultMarkers {
		n += uint64(bytes.Count(dropped, marker))
	}
	return n
}

// appendFrame buffers one NDJSON line, dropping the oldest lines when the buffer
// exceeds maxBuffer (at-most-once under overflow; gaps are allowed in V0).
//
// Overflow reclaims a whole overflowChunk at once rather than just enough for
// the newest line. Trimming the minimum would leave the buffer full, so every
// subsequent event would memmove ~maxBuffer bytes — turning the overflow path,
// which by definition only runs under the heaviest load, into an O(buffer) cost
// per event. Reclaiming in chunks amortizes it to one copy per chunk.
func appendFrame(line []byte) {
	bufMu.Lock()
	defer bufMu.Unlock()
	buf = append(buf, line...)
	buf = append(buf, '\n')
	if len(buf) <= maxBuffer {
		statEmitted.Add(1)
		return
	}
	drop := len(buf) - maxBuffer + overflowChunk
	if drop >= len(buf) {
		statOverflow.Add(uint64(bytes.Count(buf, newline)))
		statEnforcementDropped.Add(countEnforcementDrops(buf))
		buf = buf[:0]
		statEmitted.Add(1)
		return
	}
	// Drop whole lines only: advance to the line boundary at/after the cut so a
	// partial frame never reaches the app.
	if nl := bytes.IndexByte(buf[drop:], '\n'); nl >= 0 {
		cut := drop + nl + 1
		statOverflow.Add(uint64(bytes.Count(buf[:cut], newline)))
		statEnforcementDropped.Add(countEnforcementDrops(buf[:cut]))
		buf = append(buf[:0], buf[cut:]...)
	} else {
		statOverflow.Add(uint64(bytes.Count(buf, newline)))
		statEnforcementDropped.Add(countEnforcementDrops(buf))
		buf = buf[:0]
	}
	statEmitted.Add(1)
}

func main() {} // required for buildmode=c-archive
