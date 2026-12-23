// Package audit is the capture audit log's vocabulary: why a
// flow, a request or a file operation was not captured, or not captured in
// full. Reasons are a closed list, so a counter means the same thing on every
// device and every version; a new failure class gets a new code here, with a
// test.
//
// Events carry metadata only, never bodies.
package audit

import (
	"fmt"
	"unicode/utf8"
)

// Kind groups reasons by the capture path they belong to.
type Kind string

const (
	KindNet    Kind = "net"
	KindHTTP   Kind = "http"
	KindFs     Kind = "fs"
	KindWriter Kind = "writer"
	// KindChange is not a capture failure: it is the record of the changes
	// to what Greywatch records or keeps.
	KindChange Kind = "change"
)

// Reason is one failure class.
type Reason string

// Network capture (NE / netcap).
const (
	BypassStatic            Reason = "bypass_static"              // host on the static MITM bypass list
	BypassLearned           Reason = "bypass_learned"             // host on the learned bypass list
	KeylogDropped           Reason = "keylog_dropped"             // key-log recording dropped bytes at a bound
	KeylogNoKeys            Reason = "keylog_no_keys"             // recorded flow, but its keys never reached the key log
	KeylogUnsupported       Reason = "keylog_unsupported"         // recorded flow is TLS 1.2 or an unknown cipher suite
	KeylogError             Reason = "keylog_error"               // recorded flow did not decrypt or parse (Detail says why)
	ClientAlert             Reason = "client_alert"               // client sent a TLS alert to the MITM leaf (Code = alert)
	UpstreamResetAfterHello Reason = "upstream_reset_after_hello" // upstream closed right after the ClientHello
	ClientCertRequested     Reason = "client_cert_requested"      // upstream asked for a client certificate
	CAUntrusted             Reason = "ca_untrusted"               // the client's runtime does not trust the MITM CA
	NoCA                    Reason = "no_ca"                      // bodies wanted, but MITM is off (no CA / CA not trusted)
	WSMITMRefused           Reason = "ws_mitm_refused"            // WebSocket upgrade refused under MITM
	QUICFallback            Reason = "quic_fallback"              // QUIC flow relayed without capture
	IdentityUnresolved      Reason = "identity_unresolved"        // process identity not resolved in time; flow not intercepted
	FlowLimit               Reason = "flow_limit"                 // the user's open-flow limit was reached; connections refused (Count)
	// CAEnvConflict: the session's certificate variables were not set
	// (Settings.CAEnvSession, macOS) because one holds another value
	// (Detail names it); tools that read it do not trust the MITM CA.
	CAEnvConflict Reason = "ca_env_conflict"
)

// HTTP capture (MITM'd requests).
const (
	BodyContentType Reason = "body_content_type" // body not kept: content type not captured
	BodyOverCap     Reason = "body_over_cap"     // body cut at the capture cap
	NoDissector     Reason = "no_dissector"      // AI host, but no dissector claimed the request
	DissectError    Reason = "dissect_error"     // a dissector claimed it and failed
	// PlainHTTPStopped: the plain HTTP reader of a passthrough flow stopped
	// (Detail: backlog, malformed, header_too_large, pipeline); the
	// flow is still relayed, its later requests are not recorded.
	PlainHTTPStopped Reason = "plain_http_stopped"
)

// File monitoring (ES / fanotify / BPF).
const (
	ESClientError    Reason = "es_client_error"   // the ES client did not start (Code = ES result)
	ESMuteFailed     Reason = "es_mute_failed"    // es_mute_path failed
	ESDropped        Reason = "es_dropped"        // the kernel dropped ES messages (global_seq_num gap)
	RingOverflow     Reason = "ring_overflow"     // extension buffer full, oldest frames discarded
	DrainDropped     Reason = "drain_dropped"     // host could not take a drained batch
	LateEvent        Reason = "late_event"        // event arrived after its process left the tree
	TreeOverflow     Reason = "tree_overflow"     // process tree at its bound; process not tracked
	FanotifyOverflow Reason = "fanotify_overflow" // Linux: FAN_Q_OVERFLOW
	BPFLost          Reason = "bpf_lost"          // Linux: BPF ring buffer lost events
	VerdictFailOpen  Reason = "verdict_failopen"  // an fs verdict not answered; the access was allowed
)

// Local writer and transport.
const (
	QueueFull    Reason = "queue_full"    // writer queue full, frames dropped
	WriteFailed  Reason = "write_failed"  // a store transaction failed
	SealFailed   Reason = "seal_failed"   // content could not be sealed; row not written
	AuditDropped Reason = "audit_dropped" // an extension's audit buffer overflowed
)

// Changes of the settings, the profiles, body capture, the file rules and
// the agent list through the local API (the routes that need the user's
// confirmation). Path is the route, Exe the program that
// asked (where the host knows it), Detail what the change is and how it was
// confirmed.
const (
	ChangeApplied Reason = "change_applied" // the change was confirmed and applied
	ChangeRefused Reason = "change_refused" // the user did not confirm it (or the password was wrong); nothing changed
	ChangeFailed  Reason = "change_failed"  // confirmed, but the API answered an error (Code = HTTP status)
)

// EverySample reports whether the store keeps a sample row for every event
// of the reason, not only the first of each hour: an applied change is a
// record of what was done, and each needed the user's confirmation, so
// their number is bounded by the user.
func EverySample(r Reason) bool { return r == ChangeApplied }

// reasons maps every valid reason to its kind.
var reasons = map[Reason]Kind{
	BypassStatic: KindNet, BypassLearned: KindNet, KeylogDropped: KindNet, KeylogNoKeys: KindNet, KeylogUnsupported: KindNet, KeylogError: KindNet, ClientAlert: KindNet, UpstreamResetAfterHello: KindNet,
	ClientCertRequested: KindNet, CAUntrusted: KindNet, NoCA: KindNet, WSMITMRefused: KindNet,
	QUICFallback: KindNet, IdentityUnresolved: KindNet, FlowLimit: KindNet, CAEnvConflict: KindNet,

	BodyContentType: KindHTTP, BodyOverCap: KindHTTP, NoDissector: KindHTTP, DissectError: KindHTTP,
	PlainHTTPStopped: KindHTTP,

	ESClientError: KindFs, ESMuteFailed: KindFs, ESDropped: KindFs, RingOverflow: KindFs, DrainDropped: KindFs,
	LateEvent: KindFs, TreeOverflow: KindFs, FanotifyOverflow: KindFs, BPFLost: KindFs,
	VerdictFailOpen: KindFs,

	QueueFull: KindWriter, WriteFailed: KindWriter, SealFailed: KindWriter, AuditDropped: KindWriter,

	ChangeApplied: KindChange, ChangeRefused: KindChange, ChangeFailed: KindChange,
}

// Reasons returns every valid reason.
func Reasons() []Reason {
	out := make([]Reason, 0, len(reasons))
	for r := range reasons {
		out = append(out, r)
	}
	return out
}

// KindOf returns the kind of a reason and whether the reason is valid.
func KindOf(r Reason) (Kind, bool) {
	k, ok := reasons[r]
	return k, ok
}

// Limits on one event.
const (
	MaxDetailBytes = 1024
	MaxFieldBytes  = 4096
)

// Event is one audit occurrence, or Count occurrences of the same thing
// (counter deltas from an extension).
type Event struct {
	TS      int64  `json:"ts"` // unix ms
	Reason  Reason `json:"reason"`
	Count   int64  `json:"count,omitempty"` // 0 means 1
	Profile string `json:"profile,omitempty"`
	Exe     string `json:"exe,omitempty"`
	Host    string `json:"host,omitempty"`
	Path    string `json:"path,omitempty"`
	Code    int64  `json:"code,omitempty"` // platform code: TLS alert, errno, ES result
	Detail  string `json:"detail,omitempty"`
}

// Kind is the event's kind ("" for an invalid reason).
func (e Event) Kind() Kind { return reasons[e.Reason] }

// Normalize validates the reason, defaults Count, and caps the strings.
func (e *Event) Normalize() error {
	if _, ok := reasons[e.Reason]; !ok {
		return fmt.Errorf("audit: unknown reason %q", e.Reason)
	}
	if e.Count <= 0 {
		e.Count = 1
	}
	e.Detail = capUTF8(e.Detail, MaxDetailBytes)
	for _, f := range []*string{&e.Profile, &e.Exe, &e.Host, &e.Path} {
		*f = capUTF8(*f, MaxFieldBytes)
	}
	return nil
}

// capUTF8 cuts s to at most n bytes without splitting a UTF-8 sequence.
func capUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
