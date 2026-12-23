package writer

import (
	"fmt"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func readFrame(session, exe, path string, i int, tag func(*endpointwire.LocalTag)) endpointwire.FsEventFrame {
	t := &endpointwire.LocalTag{Profile: "default", Exe: exe}
	if tag != nil {
		tag(t)
	}
	return endpointwire.FsEventFrame{
		TS: t0.UnixMilli() + int64(i), Kind: "fs", SessionID: session,
		Payload: endpointwire.FsEventPayload{Path: path, Op: "open", Access: "read", Result: "observe"}, Local: t,
	}
}

func TestReadLogTiers(t *testing.T) {
	st, w := setup(t, Options{NoDissect: true})
	stop := run(w)
	// git scans 30 files in one folder: one burst row.
	for i := 0; i < 30; i++ {
		w.Fs(readFrame("s-git", "git", fmt.Sprintf("/Users/me/repo/src/f%02d.go", i), i, nil))
	}
	// Ten short-lived rg processes read the same two files: index rows.
	for p := 0; p < 10; p++ {
		for _, f := range []string{"/Users/me/repo/go.mod", "/Users/me/repo/README.md"} {
			w.Fs(readFrame(fmt.Sprintf("s-rg-%d", p), "rg", f, 100+p, nil))
		}
	}
	// A sensitive read stays an event.
	w.Fs(readFrame("s-curl", "curl", "/Users/me/.ssh/id_ed25519", 200, func(t *endpointwire.LocalTag) { t.Sensitive = true }))
	stop() // Close forces every pending entry out

	hits, err := st.WhoRead("/Users/me/repo/src/f07.go", store.Query{})
	if err != nil || len(hits) != 1 || hits[0].Tier != "burst" || hits[0].Exe != "git" {
		t.Fatalf("burst hit = %+v, %v", hits, err)
	}
	hits, _ = st.WhoRead("/Users/me/repo/go.mod", store.Query{})
	if len(hits) != 1 || hits[0].Tier != "index" || hits[0].Count != 10 || hits[0].Exe != "rg" {
		t.Fatalf("index hit = %+v", hits)
	}
	hits, _ = st.WhoRead("/Users/me/.ssh/id_ed25519", store.Query{})
	if len(hits) != 1 || !hits[0].Sensitive || hits[0].Tier != "event" {
		t.Fatalf("sensitive = %+v", hits)
	}
	evs, _, _ := st.Fs(store.Query{Limit: 100})
	if len(evs) != 1 { // the sensitive read only; the 50 compacted reads are not events
		t.Fatalf("fs events = %d", len(evs))
	}
}

// M10: a read the rule denied (or would deny) keeps its own event row with
// its result; only plain reads go to the compact log.
func TestDecidedReadsAreNotCompacted(t *testing.T) {
	st, w := setup(t, Options{NoDissect: true})
	stop := run(w)
	deny := readFrame("s-a", "cat", "/Users/me/secret/a.txt", 1, nil)
	deny.Payload.Result = "deny"
	w.Fs(deny)
	wouldDeny := readFrame("s-a", "cat", "/Users/me/secret/b.txt", 2, nil)
	wouldDeny.Payload.Result = "would_deny"
	w.Fs(wouldDeny)
	// The local layer's own outcome counts too.
	local := readFrame("s-a", "cat", "/Users/me/secret/c.txt", 3, func(t *endpointwire.LocalTag) { t.Result = "would_deny" })
	w.Fs(local)
	w.Fs(readFrame("s-a", "cat", "/Users/me/secret/d.txt", 4, nil)) // plain read: compacted
	stop()

	evs, _, _ := st.Fs(store.Query{Limit: 100})
	got := map[string]string{}
	for _, e := range evs {
		got[e.Path] = e.Result
	}
	want := map[string]string{
		"/Users/me/secret/a.txt": "deny",
		"/Users/me/secret/b.txt": "would_deny",
		"/Users/me/secret/c.txt": "would_deny",
	}
	if len(got) != len(want) {
		t.Fatalf("fs events = %v", got)
	}
	for p, r := range want {
		if got[p] != r {
			t.Fatalf("%s: result %q, want %q (all: %v)", p, got[p], r, got)
		}
	}
	if hits, _ := st.WhoRead("/Users/me/secret/d.txt", store.Query{}); len(hits) != 1 || hits[0].Tier != "index" {
		t.Fatalf("plain read = %+v", hits)
	}
}
