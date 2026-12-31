package main

/*
#include <stdlib.h>
#include "procident_darwin.h"
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// Process identity capture. Every
// exec of a process whose user has a local layer yields one identity line
// (arguments, signing id, team id, signature class, cdhash, parent session).
// A process that was running before capture started gets one on first
// sight: the seed walk after a local layer push, its first locally tagged fs
// frame, or a row whose parent has no identity yet (ancestor fill). The end
// of an emitted session (exit, or an exec of a new image) yields an exit
// record. The lines travel in the fs drain next to the fs frames, as
// {"kind":"proc","proc":<Info>}; the host's fs ingest routes them to the
// local store.

// procLineKind marks an identity line in the fs drain.
const procLineKind = "proc"

// procLine is the drain shape of one identity.
type procLine struct {
	Kind string        `json:"kind"`
	Proc procinfo.Info `json:"proc"`
}

// Code-signing flags (xnu osfmk/kern/cs_blobs.h).
const (
	csValid          = 0x00000001
	csAdhoc          = 0x00000002
	csLinkerSigned   = 0x00020000 // ad hoc by the linker; the kernel may not set csAdhoc with it
	csPlatformBinary = 0x04000000
	csSigned         = 0x20000000
)

const (
	identMaxArgs  = C.ESF_IDENT_MAX_ARGS
	identMaxArg   = C.ESF_IDENT_MAX_ARG
	identRate     = 100   // first-sight lookups per second (SecCode is ~1 ms)
	identQueueLen = 4096  // pending first-sight lookups; more are retried later
	identPIDMax   = 65536 // bound of identByPID; cleared whole on overflow
)

// classifySignature maps code-signing state to a procinfo.Sig* class.
// flagsKnown is false when the flags could not be read.
func classifySignature(platform bool, flags uint32, flagsKnown bool, signingID, teamID string) string {
	switch {
	case platform || (flagsKnown && flags&csPlatformBinary != 0):
		return procinfo.SigApple
	case !flagsKnown:
		return procinfo.SigUnknown
	case flags&(csAdhoc|csLinkerSigned) != 0:
		return procinfo.SigAdHoc
	case teamID != "" && flags&csValid != 0:
		return procinfo.SigSigned
	case flags&csSigned == 0 && signingID == "" && teamID == "":
		return procinfo.SigUnsigned
	default:
		return procinfo.SigUnknown
	}
}

// normHash drops the all-zero cdhash ES reports for unsigned code.
func normHash(h string) string {
	if strings.Trim(h, "0") == "" {
		return ""
	}
	return h
}

// capArg cuts one argument at identMaxArg bytes, on a UTF-8 boundary.
func capArg(s string) string {
	if len(s) <= identMaxArg {
		return s
	}
	n := identMaxArg
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// splitArgs turns n NUL-terminated strings into argv (the exec path's form).
func splitArgs(b []byte, n int) []string {
	if n > identMaxArgs {
		n = identMaxArgs
	}
	out := make([]string, 0, n)
	for len(out) < n && len(b) > 0 {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			out = append(out, capArg(string(b)))
			break
		}
		out = append(out, capArg(string(b[:i])))
		b = b[i+1:]
	}
	return out
}

// parseProcArgs2 reads argv from a KERN_PROCARGS2 buffer: argc (native
// int32), the exec path, NUL padding, then argc NUL-terminated arguments
// (the environment follows and is never read).
func parseProcArgs2(b []byte) []string {
	if len(b) < 4 {
		return nil
	}
	argc := int(binary.LittleEndian.Uint32(b[:4])) // darwin is little-endian on arm64 and amd64
	b = b[4:]
	i := bytes.IndexByte(b, 0)
	if i < 0 || argc <= 0 {
		return nil
	}
	b = b[i:]
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	return splitArgs(b, argc)
}

// ownExe is the LocalTag.Exe the NE puts on this process's net frames: its
// own signing id, else its path. The fs frames of a process that inherited
// its tracking from an ancestor carry the ancestor's instead (onExec keeps
// the ancestor's identity), so the identity names the real image.
func ownExe(path, signingID string) string {
	return profile.Tag("", engine.Identity{Path: path, SigningID: signingID}).Exe
}

func emitProc(p procinfo.Info) {
	line, err := json.Marshal(procLine{Kind: procLineKind, Proc: p})
	if err != nil {
		return
	}
	appendFrame(line)
}

// --- dedupe: one identity per session ---------------------------------------

// identClaim is the session a pid's identity was emitted (or queued) for.
type identClaim struct {
	session    string
	pidversion uint32 // the incarnation in session; 0 when unknown (a seeded tree entry)
	uid        uint32 // the identity's uid, for the exit record
	emitted    bool   // the identity line went out, so its end gets an exit record
}

var (
	// identOn enables capture; set by the first local layer push, so unit
	// tests that never push stay free of identity lines and lookups.
	identOn atomic.Bool

	// identByPID holds each pid's claim. An exec or an exit ends it (identEnd).
	identMu    sync.Mutex
	identByPID = map[int32]identClaim{}

	identQ     = make(chan identReq, identQueueLen)
	identStart sync.Once
)

// identClaimLocked records c for pid and reports whether it is new. A
// claim of an older incarnation never replaces a newer one: pidversion only
// grows, and the ES clients have their own queues, so an event of the image
// before an exec can arrive after the exec's row (its exit
// record was then lost).
func identClaimLocked(pid int32, c identClaim) bool {
	if cur, ok := identByPID[pid]; ok && (cur.session == c.session ||
		(c.pidversion != 0 && cur.pidversion != 0 && c.pidversion < cur.pidversion)) {
		return false
	}
	if len(identByPID) >= identPIDMax {
		identByPID = map[int32]identClaim{} // a duplicate line is harmless (the store upserts)
	}
	identByPID[pid] = c
	return true
}

// parseSession splits "<boot>:<pid>:<pidversion>". The boot uuid has no
// colon, so the last two fields are the pid and the pidversion.
func parseSession(s string) (boot string, pid int32, pidversion uint32, ok bool) {
	j := strings.LastIndexByte(s, ':')
	if j < 0 {
		return "", 0, 0, false
	}
	i := strings.LastIndexByte(s[:j], ':')
	if i < 0 {
		return "", 0, 0, false
	}
	p, err1 := strconv.ParseInt(s[i+1:j], 10, 32)
	v, err2 := strconv.ParseUint(s[j+1:], 10, 32)
	if err1 != nil || err2 != nil {
		return "", 0, 0, false
	}
	return s[:i], int32(p), uint32(v), true
}

// identEmit sends an identity line, marks its claim emitted (so its end gets
// an exit record), and queues the parent when it has no identity yet.
func identEmit(p procinfo.Info) {
	pid := int32(p.PID)
	identMu.Lock()
	if c, ok := identByPID[pid]; ok && c.session == p.Session {
		c.emitted, c.uid = true, p.UID
		identByPID[pid] = c
	}
	identMu.Unlock()
	emitProc(p)
	identFillParent(p)
}

// identFillParent queues a first-sight lookup of p's parent when this
// capture has no claim for the parent's pid (ancestor fill): a
// subshell that forks without an exec, or an ancestor started before
// capture. The parent's own row fills its parent in turn; the uid filter
// (identLookup) and pid 1 end the walk. A claim of another incarnation of
// that pid means the parent exec'd since: that incarnation is gone.
func identFillParent(p procinfo.Info) {
	if p.ParentSession == "" || !identOn.Load() {
		return
	}
	_, ppid, ppv, ok := parseSession(p.ParentSession)
	if !ok || ppid <= 1 {
		return
	}
	identMu.Lock()
	_, known := identByPID[ppid]
	if !known {
		identClaimLocked(ppid, identClaim{session: p.ParentSession, pidversion: ppv})
	}
	identMu.Unlock()
	if !known {
		identEnqueue(identReq{session: p.ParentSession, pid: ppid, pidversion: ppv, ts: p.TS})
	}
}

// --- end: exit and exec ---------------------------------------------------------

//export esfIdentEnd
func esfIdentEnd(pid C.int, pidversion C.uint, ts C.longlong) {
	identEnd(int32(pid), uint32(pidversion), int64(ts))
}

// identEnd is called when incarnation pidversion of pid ends at ts: its exit
// (NOTIFY_EXIT) or an exec that replaced its image. It drops pid's claim
// and, when the claim is that incarnation and its identity went out, emits
// the exit record. A claim of another incarnation (a missed exit) ends
// without a record: its end time is unknown.
func identEnd(pid int32, pidversion uint32, ts int64) {
	identMu.Lock()
	c, ok := identByPID[pid]
	if ok {
		delete(identByPID, pid)
	}
	identMu.Unlock()
	if !ok || !c.emitted || (c.pidversion != 0 && c.pidversion != pidversion) {
		return
	}
	emitProc(procinfo.Exit(c.session, c.uid, int(pid), ts))
}

// --- exec ---------------------------------------------------------------------

//export esfIdentWanted
func esfIdentWanted(euid C.uint) C.int {
	return boolToC(identWanted(uint32(euid)))
}

// identWanted reports whether an exec by uid yields an identity line.
func identWanted(uid uint32) bool {
	return identOn.Load() && localLayers.Get(uid) != nil
}

//export esfOnExecIdent
func esfOnExecIdent(pid, ppid C.int, pidversion, euid C.uint, path, signingID, teamID, cdhash *C.char,
	platform C.int, csflags C.uint, args *C.char, argsLen, argc C.int, ts C.longlong,
	parentPID C.int, parentPidversion C.uint, cwd, thread *C.char,
) {
	var raw []byte
	if args != nil && argsLen > 0 {
		raw = C.GoBytes(unsafe.Pointer(args), argsLen)
	}
	p := procinfo.Info{
		Session:   sessionID(bootUUID, int32(pid), uint32(pidversion)),
		TS:        int64(ts),
		PID:       int(pid),
		PPID:      int(ppid),
		UID:       uint32(euid),
		Path:      C.GoString(path),
		Args:      splitArgs(raw, int(argc)),
		SigningID: C.GoString(signingID),
		TeamID:    C.GoString(teamID),
		Hash:      C.GoString(cdhash),
		Cwd:       C.GoString(cwd),
		Thread:    procinfo.ThreadID(C.GoString(thread)),
	}
	if parentPID > 0 && parentPidversion != 0 {
		p.ParentSession = sessionID(bootUUID, int32(parentPID), uint32(parentPidversion))
	}
	onExecIdent(p, platform != 0, uint32(csflags))
}

// onExecIdent emits the identity of an exec'd image (Started: the argv is
// the one the kernel passed). p.Session is built from the exec's own audit
// token, as the frames' (onExec stores that pidversion in the tree);
// p.ParentSession from the parent's (the C side).
func onExecIdent(p procinfo.Info, platform bool, csflags uint32) {
	if localLayers.Get(p.UID) == nil {
		return
	}
	p.Signature = classifySignature(platform, csflags, true, p.SigningID, p.TeamID)
	p.Hash = normHash(p.Hash)
	p.Exe = ownExe(p.Path, p.SigningID)
	p.Started = true
	_, _, pv, _ := parseSession(p.Session)
	identMu.Lock()
	identClaimLocked(int32(p.PID), identClaim{session: p.Session, pidversion: pv, uid: p.UID})
	identMu.Unlock()
	identEmit(p)
}

// --- first sight ----------------------------------------------------------------

// identReq is one pending first-sight lookup. session is "" for the seed
// walk (it is built from the resolved pidversion). ppid and ppidversion are
// the parent from the frame's ES message (parent_audit_token), 0 when
// unknown; then the lookup reads the live parent.
type identReq struct {
	session     string
	pid         int32
	pidversion  uint32
	uid         uint32
	ts          int64
	ppid        int32
	ppidversion uint32
}

// identFirstSight is called for every locally tagged frame: the first frame
// of a session with no identity yet queues a lookup.
func identFirstSight(session string, pid int32, pidversion, uid uint32, ts int64) {
	identFirstSightParent(session, pid, pidversion, uid, ts, 0, 0)
}

// identFirstSightParent is identFirstSight with the frame's parent (ppid and
// its pidversion from parent_audit_token; 0 when unknown).
func identFirstSightParent(session string, pid int32, pidversion, uid uint32, ts int64, ppid int32, ppidversion uint32) {
	if !identOn.Load() {
		return
	}
	identMu.Lock()
	isNew := identClaimLocked(pid, identClaim{session: session, pidversion: pidversion, uid: uid})
	identMu.Unlock()
	if isNew {
		identEnqueue(identReq{
			session: session, pid: pid, pidversion: pidversion, uid: uid, ts: ts,
			ppid: ppid, ppidversion: ppidversion,
		})
	}
}

// identSeed queues a lookup for every running process of uid that has no
// identity yet (after a local layer push).
func identSeed(uid uint32) {
	if !identOn.Load() {
		return
	}
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.uid", int(uid))
	if err != nil {
		return
	}
	now := time.Now().UnixMilli()
	for i := range procs {
		pid := procs[i].Proc.P_pid
		if pid <= 0 {
			continue
		}
		identMu.Lock()
		_, known := identByPID[pid]
		identMu.Unlock()
		if !known {
			identEnqueue(identReq{pid: pid, uid: uid, ts: now})
		}
	}
}

// identEnable turns capture on and starts the lookup worker (first local
// layer push).
func identEnable() {
	identOn.Store(true)
	identStart.Do(func() { go identWorker() })
}

func identEnqueue(r identReq) {
	select {
	case identQ <- r:
	default:
		// Full: forget the claim so a later frame retries.
		if r.session != "" {
			identMu.Lock()
			if identByPID[r.pid].session == r.session {
				delete(identByPID, r.pid)
			}
			identMu.Unlock()
		}
	}
}

func identWorker() {
	var start time.Time
	n := 0
	for r := range identQ {
		if now := time.Now(); now.Sub(start) >= time.Second {
			start, n = now, 0
		} else if n >= identRate {
			time.Sleep(start.Add(time.Second).Sub(now))
			start, n = time.Now(), 0
		}
		n++
		if p, ok := identLookup(r, identResolve); ok {
			identEmit(p)
		}
	}
}

// runningProc is what a first-sight lookup reads from a running process.
type runningProc struct {
	pidversion uint32
	euid       uint32
	ppid       int32
	csflags    uint32
	csOK       bool
	path       string
	signingID  string
	teamID     string
	cdhash     string
	args       []string
	cwd        string // the working folder now

	// The parent's pidversion, valid when parentOK: the parent started
	// at or before this process (esf_parent_incarnation).
	ppidversion uint32
	parentOK    bool
}

// identResolve reads a running process's identity (SecCode, csops,
// proc_pidpath, KERN_PROCARGS2). ok is false when it is gone or exec'd.
func identResolve(pid int32) (runningProc, bool) {
	var o C.esf_proc_id
	if C.esf_proc_identity(C.pid_t(pid), &o) == 0 {
		return runningProc{}, false
	}
	defer C.esf_proc_id_free(&o)
	rp := runningProc{
		pidversion: uint32(o.pidversion),
		euid:       uint32(o.euid),
		ppid:       int32(o.ppid),
		csflags:    uint32(o.csflags),
		csOK:       o.cs_ok != 0,
		cdhash:     C.GoString(&o.cdhash[0]),

		ppidversion: uint32(o.ppidversion),
		parentOK:    o.parent_ok != 0,
	}
	if o.path != nil {
		rp.path = C.GoString(o.path)
	}
	if o.signing_id != nil {
		rp.signingID = C.GoString(o.signing_id)
	}
	if o.team_id != nil {
		rp.teamID = C.GoString(o.team_id)
	}
	if o.cwd != nil {
		rp.cwd = C.GoString(o.cwd)
	}
	if b, err := unix.SysctlRaw("kern.procargs2", int(pid)); err == nil {
		rp.args = parseProcArgs2(b)
	}
	return rp, true
}

// identLookup turns one request into an Info, or ok=false when the process
// is gone, is another incarnation than the frame's, or has no local layer.
func identLookup(r identReq, resolve func(int32) (runningProc, bool)) (procinfo.Info, bool) {
	rp, ok := resolve(r.pid)
	if !ok {
		return procinfo.Info{}, false
	}
	// 0 = the frame's pidversion was unknown (a seeded tree entry): accept
	// the live process. A different one is a later exec (which emitted its
	// own line) or a reused pid.
	if r.pidversion != 0 && rp.pidversion != r.pidversion {
		return procinfo.Info{}, false
	}
	uid := r.uid
	if uid == 0 {
		uid = rp.euid
	}
	if localLayers.Get(uid) == nil {
		return procinfo.Info{}, false
	}
	session := r.session
	if session == "" {
		session = sessionID(bootUUID, r.pid, rp.pidversion)
		identMu.Lock()
		isNew := identClaimLocked(r.pid, identClaim{session: session, pidversion: rp.pidversion, uid: uid})
		identMu.Unlock()
		if !isNew {
			return procinfo.Info{}, false
		}
	}
	p := procinfo.Info{
		Session:   session,
		TS:        r.ts,
		PID:       int(r.pid),
		PPID:      int(rp.ppid),
		UID:       uid,
		Path:      rp.path,
		Args:      rp.args,
		SigningID: rp.signingID,
		TeamID:    rp.teamID,
		Signature: classifySignature(false, rp.csflags, rp.csOK, rp.signingID, rp.teamID),
		Hash:      normHash(rp.cdhash),
		Exe:       ownExe(rp.path, rp.signingID),
		Cwd:       rp.cwd,
	}
	// The parent: the frame's parent_audit_token is exact;
	// else the live parent, if it started before this process.
	switch {
	case r.ppid > 0 && r.ppidversion != 0:
		p.PPID = int(r.ppid)
		p.ParentSession = sessionID(bootUUID, r.ppid, r.ppidversion)
	case rp.parentOK && rp.ppid > 0:
		p.ParentSession = sessionID(bootUUID, rp.ppid, rp.ppidversion)
	}
	return p, true
}
