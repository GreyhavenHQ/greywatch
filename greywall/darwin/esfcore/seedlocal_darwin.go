package main

/*
#include "es_bridge_darwin.h"
*/
import "C"

import (
	"sort"
	"sync"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// A user profile added or
// changed while its program runs reaches the program's running children.
// The seed walk (identity_darwin.c) decides each process with no parent
// (its order is arbitrary), so a child that was running under the default
// profile kept it. The walk now notes each process's real parent; after
// it, seedInherit applies, parent first, what a fork would have given.

// seedRow is one process of a seed walk. pidversion is its incarnation
// when the walk saw it (0: unknown): the pid can be another
// process by the time seedInherit runs.
type seedRow struct {
	pid, ppid  int32
	uid        uint32
	pidversion uint32
	id         engine.Identity
}

var (
	seedMu   sync.Mutex
	seedRows []seedRow
)

// esfSeedExec is esfOnExec for the seed walk, which also notes the
// process's real parent for esfSeedDone. The decision itself still has no
// parent (ppid 0, as before: the walk order is arbitrary).
//
//export esfSeedExec
func esfSeedExec(pid, ppid C.int, execPath, signingID, teamID, cdhash *C.char, uid, pidversion C.uint) C.int {
	seedMu.Lock()
	seedRows = append(seedRows, seedRow{
		pid: int32(pid), ppid: int32(ppid), uid: uint32(uid), pidversion: uint32(pidversion),
		id: engine.Identity{Path: C.GoString(execPath), SigningID: C.GoString(signingID), TeamID: C.GoString(teamID), CDHash: C.GoString(cdhash)},
	})
	seedMu.Unlock()
	return esfOnExec(pid, 0, execPath, signingID, teamID, cdhash, 0, uid, 0)
}

// esfSeedDone ends a seed walk: the noted processes inherit, parent first,
// a user profile of their parent, and each changed one is selected again
// on the AUTH client. A panic leaves the tree as the walk made it.
//
//export esfSeedDone
func esfSeedDone() {
	defer func() {
		if r := recover(); r != nil {
			statAuthPanicRecovered.Add(1)
		}
	}()
	seedMu.Lock()
	rows := seedRows
	seedRows = nil
	seedMu.Unlock()
	for pid, sel := range seedInherit(rows) {
		C.esf_seed_auth(C.pid_t(pid), boolToC(sel))
	}
}

// parentFirst orders the rows so a process comes after its parent (when
// the parent is a row too); a parent-pid loop is cut.
func parentFirst(rows []seedRow) []seedRow {
	byPID := make(map[int32]int, len(rows))
	for i, r := range rows {
		byPID[r.pid] = i
	}
	depth := make([]int, len(rows))
	for i := range depth {
		depth[i] = -1
	}
	var walk func(i, n int) int
	walk = func(i, n int) int {
		if depth[i] >= 0 {
			return depth[i]
		}
		d := 0
		if j, ok := byPID[rows[i].ppid]; ok && j != i && n < 64 {
			d = walk(j, n+1) + 1
		}
		depth[i] = d
		return d
	}
	idx := make([]int, len(rows))
	for i := range rows {
		walk(i, 0)
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return depth[idx[a]] < depth[idx[b]] })
	out := make([]seedRow, len(rows))
	for k, i := range idx {
		out[k] = rows[i]
	}
	return out
}

// seedInherit gives each running process whose parent has a user profile
// (same user) what a fork and exec under that parent would have: the
// parent's profile while it owns the process's image or the identity it
// came from (Layer.ChildProfile). A process the default profile (or none)
// tracked moves; an untracked one (default profile off) is tracked as the
// parent's child. A process never moves to the default profile here. It
// returns the pids whose entry changed, with their AUTH selection.
// An entry whose incarnation is not the walked one (a pid reused,
// or an exec since: a live event decided it) is left alone; 0 is unknown
// on either side (entries the walk itself made have 0).
func seedInherit(rows []seedRow) map[int32]bool {
	changed := map[int32]bool{}
	if len(rows) == 0 {
		return changed
	}
	walked := make(map[int32]uint32, len(rows))
	for _, r := range rows {
		walked[r.pid] = r.pidversion
	}
	treeMu.Lock()
	defer treeMu.Unlock()
	for _, r := range parentFirst(rows) {
		if r.ppid <= 1 || r.ppid == r.pid {
			continue
		}
		p, ok := tree[r.ppid]
		if !ok || p.uid != r.uid || p.local == "" || p.local == profile.DefaultID ||
			!samePidversion(p.pidversion, walked[r.ppid]) {
			continue
		}
		l := localLayers.Get(r.uid)
		if l == nil {
			continue
		}
		e, tracked := tree[r.pid]
		if tracked && !samePidversion(e.pidversion, r.pidversion) {
			continue
		}
		if tracked {
			lp, owner := l.ChildProfile(p.local, p.localID, selfOf(e))
			if lp == e.local || lp == "" || lp == profile.DefaultID {
				continue
			}
			e.local, e.localID = lp, owner
		} else {
			if len(tree) >= maxTree {
				statTreeOverflow.Add(1)
				continue
			}
			e = p // as the ppid-inherit of evalExecLocked
			e.pidversion, e.uid = r.pidversion, r.uid
			e = withLocal(e, r.uid, r.id)
		}
		tree[r.pid] = e
		changed[r.pid] = e.selected()
	}
	return changed
}

// samePidversion reports whether two incarnations of a pid can be the same
// process: equal, or one of them unknown (0).
func samePidversion(a, b uint32) bool { return a == 0 || b == 0 || a == b }
