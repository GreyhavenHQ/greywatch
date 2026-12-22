package main

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation -lbsm
#include <stdlib.h>
#include "identity_darwin.h"
*/
import "C"

import (
	"strings"
	"unsafe"
)

// resolveProfile resolves and validates the signing identity for an audit
// token. valid is true only when SecCodeCheckValidity passed; callers must not
// trust the fields otherwise. pid is returned even when resolution fails, so
// the ancestry walk can still proceed.
func resolveProfile(token []byte) (profile appProfile, pid int, valid bool) {
	if len(token) == 0 {
		return appProfile{}, 0, false
	}

	var id C.gw_identity
	rc := C.gw_resolve_identity(
		(*C.uchar)(unsafe.Pointer(&token[0])),
		C.int(len(token)),
		&id,
	)
	defer C.gw_identity_free(&id)
	pid = int(id.pid)
	if rc != 0 {
		return appProfile{}, pid, false
	}
	return identityToProfile(&id), pid, id.valid != 0
}

type procLink struct {
	ppid           int
	uniqueID       uint64
	parentUniqueID uint64
}

func procLinkInfo(pid int) (procLink, bool) {
	var link C.gw_proc_link
	if C.gw_proc_link_info(C.int(pid), &link) != 0 {
		return procLink{}, false
	}
	return procLink{
		ppid:           int(link.ppid),
		uniqueID:       uint64(link.uniqueid),
		parentUniqueID: uint64(link.parent_uniqueid),
	}, true
}

func parentPID(pid int) int {
	if link, ok := procLinkInfo(pid); ok {
		return link.ppid
	}
	return -1
}

func identityToProfile(id *C.gw_identity) appProfile {
	p := appProfile{
		Path:      goStringPtr(id.path),
		SigningID: goStringPtr(id.signing_id),
		TeamID:    goStringPtr(id.team_id),
		Cdhash:    goStringPtr(id.cdhash),
	}
	// Interpreter-hosted tools (gemini CLI on node, aider on python, …) all share
	// the interpreter's signing identity; the tool's real identity lives in argv
	// (the script path). Capture it, but ONLY when the resolved binary is a known
	// interpreter — a KERN_PROCARGS2 sysctl per profile isn't free, and reading
	// argv for arbitrary binaries would sweep up PII we have no use for.
	if p.SigningID != nil && isKnownInterpreter(*p.SigningID) {
		if script := readScript(int(id.pid)); script != "" {
			p.Script = &script
		}
	}
	return p
}

// knownInterpreters are the code-signing identifiers of interpreters that host
// tools via a script argument. gemini→node, aider→org.python.python; python3 /
// ruby / deno / bun cover the other common interpreter-hosted CLIs. Matching by
// signing_id (not path) keeps this stable across install locations.
var knownInterpreters = map[string]struct{}{
	"node":               {},
	"org.python.python":  {}, // python.org / Homebrew framework python (e.g. aider)
	"org.python.python3": {},
	"python3":            {},
	"python":             {},
	"ruby":               {},
	"deno":               {},
	"bun":                {},
}

func isKnownInterpreter(signingID string) bool {
	_, ok := knownInterpreters[signingID]
	return ok
}

// readScript reads pid's argv via gw_read_argv and returns the interpreter's
// target script (the first non-flag argument). "" when argv is unreadable (the
// process may have exited) or carries no script.
func readScript(pid int) string {
	return boundScript(scriptFromArgv(readArgv(pid)))
}

// readArgv is pid's argv (gw_read_argv); nil when unreadable.
func readArgv(pid int) []string {
	if pid <= 0 {
		return nil
	}
	var av C.gw_argv
	if C.gw_read_argv(C.int(pid), &av) != 0 {
		return nil
	}
	defer C.gw_argv_free(&av)
	if av.argv_blob == nil || av.argv_blob_len <= 0 {
		return nil
	}
	return splitArgvBlob(C.GoBytes(unsafe.Pointer(av.argv_blob), av.argv_blob_len))
}

// maxScript bounds a script: a longer argument is not a path (PATH_MAX is
// 1024). macOS has no limit for one argument, only for argv and the
// environment together (1 MiB), so a local process could make each profile
// about 1 MB (for example `python3 -W <1 MB> app.py`: -W is skipped and
// its value taken as the script). The profile goes to the log, the 8192-record
// drain buffer and the app's queue file.
const maxScript = 4096

// boundScript is s, or "" (no script) when s is longer than maxScript.
func boundScript(s string) string {
	if len(s) > maxScript {
		return ""
	}
	return s
}

// splitArgvBlob splits the kernel's NUL-separated argv region into entries,
// dropping empties (trailing terminator / any blank argv slot).
func splitArgvBlob(blob []byte) []string {
	var argv []string
	for _, s := range strings.Split(string(blob), "\x00") {
		if s != "" {
			argv = append(argv, s)
		}
	}
	return argv
}

// scriptFromArgv returns the interpreter's target script: the first argument
// after argv[0] that isn't a flag. Covers `node /path/gemini.js` and, via the
// shebang, `python /path/aider` (both put the script at argv[1]), while skipping
// leading interpreter flags (`-m`, `-u`, …) so we don't record "-m" as a script.
//
// Inline-code invocations (`python -c '…'`, `node -e '…'`, `ruby -e '…'`,
// `--eval`) have NO script: the argument after the flag is program TEXT, not a
// path. Recording it would sweep arbitrary code (and PII) into the profile —
// exactly what the interpreter gating exists to avoid — so those resolve to "".
//
// Remaining limitation: a flag that takes a SEPARATE-WORD value (e.g. `node
// --require pre.js app.js`) is otherwise not modeled, so we'd return "pre.js"
// rather than "app.js". The wrapper invocations we target (node/python launching
// gemini/aider) put the script at argv[1] with no preceding valued flag, so this
// doesn't affect the shipped cases; it's a fidelity edge for hand-run commands.
func scriptFromArgv(argv []string) string {
	for i := 1; i < len(argv); i++ {
		if strings.HasPrefix(argv[i], "-") {
			continue
		}
		// -c/-e/--eval consume the next arg as inline code, not a script path.
		if isEvalFlag(argv[i-1]) {
			return ""
		}
		return argv[i]
	}
	return ""
}

// isEvalFlag reports whether a is an interpreter flag whose FOLLOWING argument is
// inline program text rather than a script path — python `-c`, node/ruby `-e`,
// `--eval` (node/bun), and node/bun `-p`/`--print` (evaluate-and-print, identical
// to `-e` for our purposes). The attached forms (`-cCODE`, `--eval=CODE`) are
// already flag-shaped and skipped by scriptFromArgv, so only the space-separated
// form needs this guard.
func isEvalFlag(a string) bool {
	switch a {
	case "-c", "-e", "--eval", "-p", "--print":
		return true
	}
	return false
}

func goStringPtr(c *C.char) *string {
	if c == nil {
		return nil
	}
	s := C.GoString(c)
	return &s
}
