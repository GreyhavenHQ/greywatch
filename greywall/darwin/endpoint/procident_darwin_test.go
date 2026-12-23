package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// captureProcs replaces procSink for the test and returns what it got.
func captureProcs(t *testing.T) func() []procinfo.Info {
	t.Helper()
	var mu sync.Mutex
	var got []procinfo.Info
	orig := procSink
	procSink = func(p procinfo.Info) {
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
	}
	t.Cleanup(func() { procSink = orig })
	return func() []procinfo.Info {
		mu.Lock()
		defer mu.Unlock()
		return append([]procinfo.Info(nil), got...)
	}
}

// procLineFor is the line the ES extension drains for one identity.
func procLineFor(p procinfo.Info) []byte {
	b, _ := json.Marshal(map[string]any{"kind": "proc", "proc": p})
	return append(b, '\n')
}

func ownFsFrame(path string) []byte {
	fr := endpointwire.FsEventFrame{
		TS: time.Now().UnixMilli(), Kind: endpointwire.FsEventKind, SessionID: "boot:42:7",
		Payload: endpointwire.FsEventPayload{Path: path, Op: "write", Result: "observe"},
		Local:   &endpointwire.LocalTag{Profile: "default", UID: selfUID},
	}
	b, _ := json.Marshal(fr)
	return append(b, '\n')
}

// Identity lines of this user reach the writer, other users'
// and malformed ones are dropped, and the fs frames around them are stored
// as before.
func TestFsIngestRoutesProcLines(t *testing.T) {
	localOnly(t)
	procs := captureProcs(t)
	dir := startTestLocal(t)

	mine := procinfo.Info{
		Session: "boot:42:7", TS: 1, PID: 42, UID: selfUID, Path: "/usr/bin/git",
		Args: []string{"git", "status"}, Signature: procinfo.SigApple, Started: true,
		ParentSession: "boot:41:3",
	}
	other := mine
	other.Session, other.UID = "boot:43:1", selfUID+1
	var batch []byte
	batch = append(batch, ownFsFrame("/Users/dev/a.txt")...)
	batch = append(batch, procLineFor(mine)...)
	batch = append(batch, procLineFor(other)...)
	// Exit records take the same route, unchanged.
	batch = append(batch, procLineFor(procinfo.Exit(mine.Session, selfUID, 42, 99))...)
	batch = append(batch, procLineFor(procinfo.Exit(other.Session, selfUID+1, 43, 99))...)
	batch = append(batch, `{"kind":"proc","proc":"not an object"}`+"\n"...)
	batch = append(batch, `{"kind":"proc"}`+"\n"...)
	batch = append(batch, ownFsFrame("/Users/dev/b.txt")...)
	if err := ingestFsEvents(withDrainHeader(1, batch)); err != nil {
		t.Fatal(err)
	}
	got := procs()
	if len(got) != 2 || got[0].Session != mine.Session || got[0].Path != mine.Path ||
		strings.Join(got[0].Args, " ") != "git status" || !got[0].Started || got[0].ParentSession != mine.ParentSession ||
		!reflect.DeepEqual(got[1], procinfo.Exit(mine.Session, selfUID, 42, 99)) {
		t.Fatalf("procs = %+v", got)
	}
	st := readLocal(t, dir)
	evs, _, _ := st.Fs(store.Query{})
	if len(evs) != 2 {
		t.Fatalf("fs rows = %d, want 2", len(evs))
	}
}

// Without the writer's Proc method (before the store change) or with it,
// the default sink does not panic.
func TestDefaultProcSink(t *testing.T) {
	startTestLocal(t)
	procSink(procinfo.Info{Session: "boot:1:1", UID: selfUID, Signature: procinfo.SigUnknown})
}
