// Package procid is the Linux Source of the process identity tap
// (greywall/internal/procid).
package procid

import (
	"errors"

	eeprocid "github.com/GreyhavenHQ/greywatch/greywall/internal/procid"
	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// New returns the Linux Tap. Identity is read from /proc only (no process
// is spawned: see childproc and the exec gate): the path is
// /proc/<pid>/exe, the arguments /proc/<pid>/cmdline, the parent
// /proc/<pid>/stat; the hash is the identity resolver's SHA-256 of the
// image and SigningID its package ("deb:curl") when package identity is on.
// Linux has no code signing: the signature is always unknown. The session
// is proc.SessionID, as on the net and fs frames. emit nil: the Tap does
// nothing. inScope (nil: all) limits it to the users that have stores.
// The fsmon exec hook calls ExecLater, the fork hook Fork and the exit hook
// Exit (greywatchd's procs.go). A row's uid is the effective uid, as on
// the frames.
func New(ident *proc.Resolver, emit func(procinfo.Info), inScope func(uint32) bool) *eeprocid.Tap {
	// The exec hook runs on fsmon's process event loop, and a cmdline
	// read can wait on the target's memory map lock: read off the loop.
	return eeprocid.New(linuxSource{ident}, emit, inScope, eeprocid.Options{ExecQueue: true})
}

type linuxSource struct{ ident *proc.Resolver }

// sameProcess reports whether pid still is the process created at start.
func sameProcess(pid int, start uint64) bool {
	st, err := proc.StatIdentity(pid)
	return err == nil && st.StartTime == start
}

func (s linuxSource) Exec(pid, ppid int, start uint64, image string) (eeprocid.Rec, bool) {
	st, err := proc.Stat(pid)
	if err != nil || (start != 0 && st.StartTime != start) {
		return eeprocid.Rec{}, false
	}
	path, _, err := proc.Exe(pid)
	path = s.ident.HostPath(pid, path) // another mount namespace's path
	if err != nil || path == "" {
		return eeprocid.Rec{}, false
	}
	args := proc.Cmdline(pid)
	cwd := proc.Cwd(pid)
	thread := procinfo.ThreadID(proc.EnvVar(pid, procinfo.ThreadEnv))
	if !sameProcess(pid, st.StartTime) {
		return eeprocid.Rec{}, false
	}
	if ppid == 0 {
		ppid = st.PPID
	}
	if image == "" {
		image = path
	}
	return eeprocid.Rec{Info: procinfo.Info{
		Session: proc.SessionID(pid, st.StartTime), PID: pid, PPID: ppid, UID: st.UID, Path: path, Args: args, Cwd: cwd,
		Thread: thread,
	}, Image: image}, true
}

func (s linuxSource) Live(pid int, start uint64) (procinfo.Info, bool) {
	st, err := proc.Stat(pid)
	if err != nil || st.StartTime != start || st.State == "Z" || st.State == "X" {
		return procinfo.Info{}, false
	}
	args := proc.Cmdline(pid)
	cwd := proc.Cwd(pid) // now, not at its start
	var info procinfo.Info
	if s.ident != nil {
		id, valid := s.ident.Resolve(pid)
		info.Path = id.Path
		if valid {
			info.Hash, info.SigningID = id.CDHash, id.SigningID
		}
	} else if p, _, err := proc.Exe(pid); err == nil {
		info.Path = p
	}
	if info.Path == "" || !sameProcess(pid, start) {
		return procinfo.Info{}, false
	}
	info.PID, info.PPID, info.UID, info.Args, info.Cwd = pid, st.PPID, st.UID, args, cwd
	info.Signature = procinfo.SigUnknown
	return info, true
}

// Image hashes the file at the gone process's path: the resolver's cache
// (by inode) still holds the hash it computed at exec unless the file
// changed since.
func (s linuxSource) Image(info *procinfo.Info, image string) {
	info.Signature = procinfo.SigUnknown
	if s.ident == nil || image == "" {
		return
	}
	if id, valid := s.ident.ResolvePath(image); valid {
		info.Hash, info.SigningID = id.CDHash, id.SigningID
	}
}

// Start is the start time of the process that has pid now.
func (linuxSource) Start(pid int) (uint64, bool) {
	st, err := proc.StatIdentity(pid)
	return st.StartTime, err == nil
}

// Session is proc.SessionID.
func (linuxSource) Session(pid int, start uint64) string { return proc.SessionID(pid, start) }

// Alive is api.Config.Alive: whether the process of session
// runs now, by /proc/<pid>/stat (a zombie has ended).
func Alive(session string) (alive, known bool) {
	return eeprocid.Alive(session, proc.BootID(), func(pid int) (uint64, bool, bool) {
		st, err := proc.StatIdentity(pid)
		switch {
		case errors.Is(err, proc.ErrGone):
			return 0, false, true
		case err != nil:
			return 0, false, false
		case st.State == "Z" || st.State == "X":
			return st.StartTime, false, true
		}
		return st.StartTime, true, true
	})
}
