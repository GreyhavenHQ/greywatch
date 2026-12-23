package main

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

// The retry calls try until it reports done, then stops.
func TestRetryStart_StopsWhenDone(t *testing.T) {
	calls := make(chan int, 8)
	n := 0
	finished := make(chan struct{})
	go func() {
		retryStart(func() bool {
			n++
			calls <- n
			return n == 3
		}, time.Millisecond, make(chan struct{}))
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("retry did not end after try reported done")
	}
	if got := len(calls); got != 3 {
		t.Fatalf("try ran %d times, want 3", got)
	}
}

// A closed stop channel ends the retry with no more tries.
func TestRetryStart_StopsOnStop(t *testing.T) {
	stop := make(chan struct{})
	close(stop)
	finished := make(chan struct{})
	go func() {
		retryStart(func() bool {
			t.Error("try ran after stop")
			return true
		}, time.Hour, stop)
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("retry did not end on stop")
	}
}

// Tokens kept for the late start: no duplicates, bounded, taken one time.
func TestHostTokens(t *testing.T) {
	takeHostTokens()
	noteHostToken([]byte{1})
	noteHostToken([]byte{1})
	if got := takeHostTokens(); len(got) != 1 {
		t.Fatalf("kept %d tokens, want 1 (no duplicates)", len(got))
	}
	if got := takeHostTokens(); len(got) != 0 {
		t.Fatalf("second take returned %d tokens, want 0", len(got))
	}
	for i := 0; i < maxHostTokens+2; i++ {
		noteHostToken([]byte{byte(i)})
	}
	got := takeHostTokens()
	if len(got) != maxHostTokens {
		t.Fatalf("kept %d tokens, want the bound %d", len(got), maxHostTokens)
	}
	if got[0][0] != 2 {
		t.Fatalf("oldest kept token is %d, want 2 (the oldest go first)", got[0][0])
	}
}

// At the late start a user's pushed layer stays, and each other user gets
// the kept layer (with its built-in rule).
func TestRestoreMissingLayers(t *testing.T) {
	dir := t.TempDir()
	old := layerStoreDir
	layerStoreDir = func() string { return dir }
	t.Cleanup(func() {
		layerStoreDir = old
		localLayers.Set(4711, nil)
		localLayers.Set(4712, nil)
	})
	for _, uid := range []uint32{4711, 4712} {
		push, err := json.Marshal(profile.Push{
			UID: uid, Home: "/Users/u", LayerDir: "/Users/u/Library/Group Containers/group.co.greywatch/data",
			HostApp: []engine.MatchRule{{TeamID: "T", SigningID: "co.greywatch.app"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := saveLayer(uid, push); err != nil {
			t.Fatal(err)
		}
	}
	pushed := &profile.Layer{} // 4711 pushed while the client was down
	localLayers.Set(4711, pushed)
	localLayers.Set(4712, nil)
	if n := restoreMissingLayers(); n != 1 {
		t.Fatalf("restored %d, want 1", n)
	}
	if localLayers.Get(4711) != pushed {
		t.Fatal("the kept layer replaced the pushed one")
	}
	if l := localLayers.Get(4712); l == nil || !l.AllFsEnforcing() {
		t.Fatalf("layer %v: the other user's built-in rule is not in force", l)
	}
	if n := restoreMissingLayers(); n != 0 {
		t.Fatalf("second restore applied %d, want 0", n)
	}
}
