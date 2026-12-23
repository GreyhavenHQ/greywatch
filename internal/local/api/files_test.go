package api

import (
	"encoding/json"
	"net/url"
	"runtime"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/filecat"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func TestFilesRoutes(t *testing.T) {
	e := newAIEnv(t)
	now := e.now.UnixMilli()
	hour := now / 3_600_000
	if err := e.st.Write(&store.Batch{
		Fs: []store.FsRow{
			{TS: now - 3000, Session: "b:41:1", Op: "open", Access: "read", Path: "/Users/u/.ssh/id_rsa", Result: "observe", Sensitive: true, Origin: store.Origin{Exe: "ssh"}},
			{TS: now - 2000, Session: "b:42:1", Op: "write", Path: "/Users/u/.zshrc", Result: "observe", Origin: store.Origin{Exe: "vim"}},
			{TS: now - 1000, Session: "b:43:1", Op: "write", Path: "/Users/u/src/main.go", Result: "observe", Origin: store.Origin{Exe: "vim"}},
		},
		Reads: []store.ReadRow{{Exe: "rg", Path: "/Users/u/src/a.go", Hour: hour, First: now - 500, Last: now - 400, N: 2, Procs: 1, Session: "b:7:1"}},
	}); err != nil {
		t.Fatal(err)
	}
	get := func(path string, v any) {
		t.Helper()
		r := e.call("GET", path, nil, nil)
		if r.code != 200 {
			t.Fatalf("%s: %d %s", path, r.code, r.body)
		}
		if err := json.Unmarshal([]byte(r.body), v); err != nil {
			t.Fatal(err)
		}
	}

	var p FilesPage
	get("/v1/files/sensitive", &p)
	if p.Total != 2 || len(p.Items) != 2 || p.Items[0].Category != filecat.Persistence || p.Items[1].PID != 41 || p.Next != "" {
		t.Fatalf("sensitive: %+v", p)
	}
	if len(p.Categories) != len(filecat.Categories) {
		t.Fatalf("categories %+v", p.Categories)
	}
	for _, c := range p.Categories {
		// SSH keys are read-kept on every OS; shell history nowhere.
		if (c.ID == filecat.SSH && !c.ReadsKept) || (c.ID == filecat.History && c.ReadsKept) {
			t.Errorf("reads_kept %+v (%s)", c, runtime.GOOS)
		}
	}
	get("/v1/files/sensitive?category=ssh&q=SSH", &p)
	if p.Total != 1 || len(p.Items) != 1 || p.Items[0].Exe != "ssh" {
		t.Fatalf("category + q: %+v", p)
	}
	get("/v1/files/sensitive?limit=1", &p)
	if len(p.Items) != 1 || p.Next == "" {
		t.Fatalf("limit 1: %+v", p)
	}
	get("/v1/files/sensitive?limit=1&after="+url.QueryEscape(p.Next), &p)
	if len(p.Items) != 1 || p.Items[0].Category != filecat.SSH {
		t.Fatalf("page 2: %+v", p)
	}
	if r := e.call("GET", "/v1/files/sensitive?category=nope", nil, nil); r.code != 400 {
		t.Fatalf("bad category: %d", r.code)
	}

	// Changes tab: q and changes=1 on /v1/events/fs.
	var fs Page[store.FsEvent]
	get("/v1/events/fs?q=VIM&changes=1", &fs)
	if len(fs.Items) != 2 {
		t.Fatalf("events/fs q: %+v", fs.Items)
	}
	get("/v1/events/fs?q=ssh&changes=1", &fs)
	if len(fs.Items) != 0 {
		t.Fatalf("events/fs changes: %+v", fs.Items)
	}

	var rl ReadLogPage
	get("/v1/files/reads?q=a.go", &rl)
	if len(rl.Items) != 1 || rl.Items[0].Path != "/Users/u/src/a.go" || rl.Items[0].PID != 7 || rl.Next != "" {
		t.Fatalf("reads: %+v", rl)
	}
	get("/v1/files/reads?q=nothing", &rl)
	if len(rl.Items) != 0 {
		t.Fatalf("reads q: %+v", rl)
	}

	// The summary carries the Files total once the day is warm (the
	// worker warms it; the first summary has none).
	var sum Summary
	for i := 0; i < 2; i++ {
		sum = Summary{}
		get("/v1/summary", &sum)
		if sum.Files != nil {
			break
		}
		e.st.WaitBackground()
	}
	if sum.Files == nil || *sum.Files != 2 {
		t.Fatalf("summary files %v", sum.Files)
	}
	// A later page has no counts.
	get("/v1/files/sensitive?limit=1", &p)
	var p2 FilesPage
	get("/v1/files/sensitive?limit=1&after="+url.QueryEscape(p.Next), &p2)
	if p2.Categories != nil || len(p2.Items) != 1 {
		t.Fatalf("later page: %+v", p2)
	}
	// The read log pages with its cursor; a bad cursor is refused.
	if err := e.st.Write(&store.Batch{Reads: []store.ReadRow{{Exe: "cat", Path: "/Users/u/src/b.go", Hour: hour, First: now - 300, Last: now - 200, N: 1, Procs: 1}}}); err != nil {
		t.Fatal(err)
	}
	get("/v1/files/reads?limit=1", &rl)
	if len(rl.Items) != 1 || rl.Next == "" {
		t.Fatalf("reads page 1: %+v", rl)
	}
	after := rl.Next
	rl = ReadLogPage{}
	get("/v1/files/reads?limit=1&after="+url.QueryEscape(after), &rl)
	if len(rl.Items) != 1 || rl.Items[0].Exe != "rg" || rl.Next != "" {
		t.Fatalf("reads page 2: %+v", rl)
	}
	if r := e.call("GET", "/v1/files/reads?after=1000000000", nil, nil); r.code != 400 {
		t.Fatalf("offset after: %d", r.code)
	}

	// AI requests: metadata, allowed while AI access is on.
	for _, p := range []string{"/v1/files/sensitive", "/v1/files/reads"} {
		if r := e.call("GET", p, nil, aiHdr); r.code != 403 || r.errCode() != "ai_off" {
			t.Fatalf("AI off %s: %d %s", p, r.code, r.body)
		}
	}
	e.setAI(t, true, false, 0)
	for _, p := range []string{"/v1/files/sensitive?q=x", "/v1/files/reads"} {
		if r := e.call("GET", p, nil, aiHdr); r.code != 200 {
			t.Fatalf("AI %s: %d %s", p, r.code, r.body)
		}
	}
}
