// Package procinfo is the identity of one process instance:
// executable, program arguments and signature, captured once per process on
// every platform and stored per day next to the network events.
package procinfo

// Signature classes.
const (
	SigApple    = "apple"    // macOS platform binary
	SigSigned   = "signed"   // valid signature with a team id / a verified signer
	SigAdHoc    = "adhoc"    // macOS ad-hoc signature
	SigUnsigned = "unsigned" // no signature at all
	SigUnknown  = "unknown"  // could not tell (Linux, or the lookup failed)
)

// Info is one process instance. Session equals the SessionID of the net, fs
// and http frames of that process, so the store can join them.
type Info struct {
	Session   string   `json:"session"`
	TS        int64    `json:"ts"` // unix ms: exec time, else first sight
	PID       int      `json:"pid"`
	PPID      int      `json:"ppid,omitempty"`
	UID       uint32   `json:"uid"`
	Path      string   `json:"path"`           // executable path
	Args      []string `json:"args,omitempty"` // argv incl. argv[0]; raw from capture, redacted by the writer (Redact)
	SigningID string   `json:"signing_id,omitempty"`
	TeamID    string   `json:"team_id,omitempty"`
	Signature string   `json:"signature"`      // one of the Sig* constants
	Hash      string   `json:"hash,omitempty"` // cdhash (macOS) or sha256 (elsewhere)
	Exe       string   `json:"exe,omitempty"`  // the LocalTag.Exe string of this process's frames, when known
	// Cwd is the process's working folder: at exec, else at
	// first sight; "" when unknown. Absolute, as the platform reports it.
	Cwd string `json:"cwd,omitempty"`
	// Thread is the agent thread that the process runs for: the value of
	// ThreadEnv in its environment at exec, "" when it has none. An agent
	// that runs the tool commands of all its windows from one background
	// process sets it on each command, so the store can tell which
	// conversation a command belongs to.
	Thread  string `json:"thread,omitempty"`
	Started bool   `json:"started,omitempty"`
	// ParentSession is the parent's Session: pid AND incarnation (macOS
	// pidversion, elsewhere the start time), "" when unknown.
	// Capture sets it only when the parent is known to have started before
	// this process (a reused pid is never a parent).
	ParentSession string `json:"parent_session,omitempty"`
	// Ended (unix ms) marks an EXIT record: only Session, UID, PID and Ended
	// are set; every other field is empty. An exit record is never merged into
	// the identity row; the store keeps it in proc_exits.
	Ended int64 `json:"ended,omitempty"`
}

// Exit is the exit record of a session.
func Exit(session string, uid uint32, pid int, ended int64) Info {
	return Info{Session: session, UID: uid, PID: pid, Ended: ended}
}
