package main

import (
	"encoding/json"
	"sync/atomic"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// Process identity lines. The ES extension
// sends {"kind":"proc","proc":<Info>} in the fs drain next to the fs frames;
// ingestFsEvents hands them here. They go to the local store only.

// procLineKind is the "kind" of an identity line in the fs drain.
const procLineKind = "proc"

// procSink stores one identity (a variable so tests can observe it).
var procSink = func(p procinfo.Info) {
	w := writerOrCount()
	if w == nil {
		return
	}
	w.Proc(p)
}

var otherUserProcs atomic.Int64

// toLocalProcLine routes one identity line: this user's processes only (an
// identity always carries its uid, so unlike ownFrame there is no legacy
// uid-less case).
func toLocalProcLine(line []byte) {
	var pl struct {
		Proc *procinfo.Info `json:"proc"`
	}
	if err := json.Unmarshal(line, &pl); err != nil || pl.Proc == nil || pl.Proc.Session == "" {
		endpointLogf("fs ingest: skipping bad process identity line")
		return
	}
	if pl.Proc.UID != selfUID {
		if n := otherUserProcs.Add(1); n == 1 || n%1000 == 0 {
			endpointLogf("local store: dropped %d process identity line(s) of other users (uid %d)", n, pl.Proc.UID)
		}
		return
	}
	procSink(*pl.Proc)
}
