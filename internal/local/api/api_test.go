package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

var t0 = time.Date(2026, 11, 23, 10, 0, 0, 0, time.Local)

type env struct {
	srv     *Server
	st      *store.Store
	client  *http.Client
	layer   string
	dir     string // the store's folder
	changed atomic.Int32
}

// newEnv starts a server on a short socket path (macOS limits it to 104
// bytes, which t.TempDir often exceeds).
func newEnv(t *testing.T, tune func(*Config)) *env {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gwapi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	k, _ := seal.LoadOrCreateFileKey(filepath.Join(dir, "k"))
	st, err := store.Open(filepath.Join(dir, "store"), store.Options{Keys: seal.NewKeyring(k)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &env{st: st, layer: filepath.Join(dir, "local-layer.json"), dir: filepath.Join(dir, "store")}
	cfg := Config{
		Socket: filepath.Join(dir, "api.sock"), Store: st, UID: uint32(os.Getuid()),
		LayerFile: e.layer, OnLayerChanged: func() { e.changed.Add(1) },
		Now: func() time.Time { return t0.Add(time.Hour) },
	}
	if tune != nil {
		tune(&cfg)
	}
	srv, err := Listen(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	e.srv = srv
	e.client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", cfg.Socket)
		},
	}}
	return e
}

func (e *env) do(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, "http://local"+path, r)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func TestRefusesOtherUID(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.UID = uint32(os.Getuid()) + 1 })
	req, _ := http.NewRequest("GET", "http://local/v1/status", nil)
	if resp, err := e.client.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("other uid got a response: %d", resp.StatusCode)
	}
}

// PeerCheck stands in for the macOS code-signature check: a client that
// fails it is refused before any request is read.
func TestRefusesFailedPeerCheck(t *testing.T) {
	e := newEnv(t, func(c *Config) {
		c.PeerCheck = func(*net.UnixConn) error { return errors.New("not signed by our team") }
	})
	req, _ := http.NewRequest("GET", "http://local/v1/status", nil)
	if resp, err := e.client.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("unsigned client got a response")
	}
}

func TestSocketIsPrivate(t *testing.T) {
	e := newEnv(t, nil)
	fi, err := os.Stat(e.srv.cfg.Socket)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v, %v", fi.Mode().Perm(), err)
	}
}

func TestEventsPagingAndHits(t *testing.T) {
	e := newEnv(t, nil)
	var b store.Batch
	for i := 0; i < 25; i++ {
		res := "observe"
		if i%10 == 0 {
			res = "deny"
		}
		b.Fs = append(b.Fs, store.FsRow{
			TS: ms(t0) + int64(i), Session: "s", Op: "write",
			Path: fmt.Sprintf("/Users/me/f%d", i), Result: res, Origin: store.Origin{Profile: "default", Exe: "vim"},
		})
	}
	if err := e.st.Write(&b); err != nil {
		t.Fatal(err)
	}
	var all []store.FsEvent
	next := ""
	for {
		code, body := e.do(t, "GET", "/v1/events/fs?limit=10&after="+next, nil)
		if code != 200 {
			t.Fatalf("%d %s", code, body)
		}
		var p Page[store.FsEvent]
		if err := json.Unmarshal(body, &p); err != nil {
			t.Fatal(err)
		}
		all = append(all, p.Items...)
		if p.Next == "" {
			break
		}
		next = p.Next
	}
	if len(all) != 25 || all[0].Path != "/Users/me/f24" || all[0].Exe != "vim" || all[0].Profile != "default" {
		t.Fatalf("paged %d, first %+v", len(all), all[0])
	}
	_, body := e.do(t, "GET", "/v1/events/fs?hits=1", nil)
	var hits Page[store.FsEvent]
	_ = json.Unmarshal(body, &hits)
	if len(hits.Items) != 3 {
		t.Fatalf("rule hits = %d, want 3", len(hits.Items))
	}
	if code, _ := e.do(t, "GET", "/v1/events/fs?from=abc", nil); code != 400 {
		t.Fatalf("bad param: %d", code)
	}
}

// match=contains: the search boxes narrow by text in the app; without it
// the filter is exact.
func TestEventsContains(t *testing.T) {
	e := newEnv(t, nil)
	b := store.Batch{Net: []store.NetRow{
		{TS: ms(t0), Session: "s", Domain: "api.claude.example", Protocol: "tcp", Result: "observe", Phase: "close"},
		{TS: ms(t0) + 1, Session: "s", Domain: "codex.example", Protocol: "tcp", Result: "observe", Phase: "close"},
	}}
	if err := e.st.Write(&b); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{"domain=claude&match=contains": 1, "domain=C&match=contains": 2, "domain=claude": 0, "domain=codex.example": 1} {
		_, body := e.do(t, "GET", "/v1/events/net?"+q, nil)
		var p Page[store.NetEvent]
		if err := json.Unmarshal(body, &p); err != nil || len(p.Items) != want {
			t.Fatalf("%s: %d rows, want %d (%s)", q, len(p.Items), want, body)
		}
	}
}

func TestContentNeedsUnlock(t *testing.T) {
	locked := atomic.Bool{}
	locked.Store(true)
	e := newEnv(t, func(c *Config) {
		c.Unlock = func(context.Context) error {
			if locked.Load() {
				return errors.New("user did not confirm")
			}
			return nil
		}
	})
	if err := e.st.Write(&store.Batch{HTTP: []store.HTTPRow{{
		TS: ms(t0), Session: "s", Method: "GET",
		Host: "h", URI: "/", Content: &store.HTTPContent{ResponseBody: []byte("secret")},
	}}}); err != nil {
		t.Fatal(err)
	}
	_, body := e.do(t, "GET", "/v1/events/http", nil)
	var p Page[store.HTTPEvent]
	_ = json.Unmarshal(body, &p)
	path := fmt.Sprintf("/v1/http/%s/%d/content", p.Items[0].Day, p.Items[0].ID)
	if code, body := e.do(t, "GET", path, nil); code != 403 || !strings.Contains(string(body), "locked") {
		t.Fatalf("locked: %d %s", code, body)
	}
	locked.Store(false)
	code, body := e.do(t, "GET", path, nil)
	var c store.HTTPContent
	_ = json.Unmarshal(body, &c)
	if code != 200 || string(c.ResponseBody) != "secret" {
		t.Fatalf("unlocked: %d %s", code, body)
	}
	if code, _ := e.do(t, "GET", "/v1/http/2026-11-23/999/content", nil); code != 404 {
		t.Fatalf("missing: %d", code)
	}
}

func TestSettingsAndProfiles(t *testing.T) {
	e := newEnv(t, nil)
	st := e.st.Settings()
	st.ConversationSearch = true
	if code, body := e.do(t, "PUT", "/v1/settings", st); code != 200 {
		t.Fatalf("put settings: %d %s", code, body)
	}
	if !e.st.Settings().ConversationSearch {
		t.Fatal("settings not stored")
	}
	if code, _ := e.do(t, "PUT", "/v1/settings", map[string]any{"bogus": 1}); code != 400 {
		t.Fatal("unknown setting accepted")
	}
	// A body without a field keeps its value (a client from before the
	// folder check does not turn it off).
	if code, body := e.do(t, "PUT", "/v1/settings", map[string]any{"disk_cap_bytes": 5 << 30}); code != 200 {
		t.Fatalf("partial put: %d %s", code, body)
	}
	if got := e.st.Settings(); got.DiskCapBytes != 5<<30 || !got.ScopeCheck || len(got.ScopeAllowed) == 0 || !got.ConversationSearch || got.RetentionDays[store.KindFs] != 14 {
		t.Fatalf("partial put changed other settings: %+v", got)
	}
	if code, _ := e.do(t, "PUT", "/v1/settings", map[string]any{"retention_days": map[string]int{"fs": -1}}); code != 400 {
		t.Fatal("negative retention accepted")
	}
	// The agent folder check: a pattern that allows
	// everything is refused; the list is stored trimmed.
	badScope := e.st.Settings()
	badScope.ScopeAllowed = []string{"*"}
	if code, _ := e.do(t, "PUT", "/v1/settings", badScope); code != 400 {
		t.Fatal(`scope_allowed "*" accepted`)
	}
	goodScope := e.st.Settings()
	goodScope.ScopeAllowed = []string{" */.bashrc ", ""}
	if code, body := e.do(t, "PUT", "/v1/settings", goodScope); code != 200 || !reflect.DeepEqual(e.st.Settings().ScopeAllowed, []string{"*/.bashrc"}) {
		t.Fatalf("scope_allowed: %d %s %q", code, body, e.st.Settings().ScopeAllowed)
	}

	_, body := e.do(t, "GET", "/v1/profiles", nil)
	if strings.TrimSpace(string(body)) != `{"file":null}` {
		t.Fatalf("empty profiles = %s", body)
	}
	bad := map[string]any{"file": map[string]any{"version": 1, "profiles": []any{map[string]any{"id": "x"}}}}
	if code, _ := e.do(t, "PUT", "/v1/profiles", bad); code != 422 || e.changed.Load() != 0 {
		t.Fatalf("invalid profiles accepted (%d)", code)
	}
	good := map[string]any{"file": map[string]any{"version": 1, "default_profile": map[string]any{"fs_reads": true}}}
	if code, body := e.do(t, "PUT", "/v1/profiles", good); code != 200 || e.changed.Load() != 1 {
		t.Fatalf("put profiles: %d %s", code, body)
	}
	if b, _ := os.ReadFile(e.layer); !strings.Contains(string(b), "fs_reads") {
		t.Fatalf("layer file = %s", b)
	}
}

func TestStatusAuditAndExport(t *testing.T) {
	e := newEnv(t, nil)
	if err := e.st.WriteAudit([]audit.Event{
		{TS: ms(t0), Reason: audit.NoCA, Host: "api.anthropic.com"},
		{TS: ms(t0), Reason: audit.ESDropped, Count: 7},
	}); err != nil {
		t.Fatal(err)
	}
	code, body := e.do(t, "GET", "/v1/status", nil)
	var s Status
	_ = json.Unmarshal(body, &s)
	if code != 200 || s.Version != Version || s.Mode != "local" || len(s.Audit24h) != 2 || s.StoreBytes == 0 {
		t.Fatalf("status %d %s", code, body)
	}
	_, body = e.do(t, "GET", "/v1/audit/samples?reason=no_ca", nil)
	var p Page[store.AuditSample]
	_ = json.Unmarshal(body, &p)
	if len(p.Items) != 1 || p.Items[0].Host != "api.anthropic.com" {
		t.Fatalf("samples %s", body)
	}
	if code, _ := e.do(t, "GET", "/v1/audit/samples?reason=bogus", nil); code != 400 {
		t.Fatal("unknown reason accepted")
	}
	code, body = e.do(t, "GET", "/v1/audit/export?day="+t0.Format("2006-01-02"), nil)
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if code != 200 || len(lines) != 4 { // 2 counts + 2 samples
		t.Fatalf("export %d: %s", code, body)
	}
}

func TestSearchOffAndReads(t *testing.T) {
	e := newEnv(t, nil)
	if code, body := e.do(t, "GET", "/v1/search?q=x", nil); code != 409 || !strings.Contains(string(body), "search_off") {
		t.Fatalf("search off: %d %s", code, body)
	}
	if code, _ := e.do(t, "GET", "/v1/reads?path=relative", nil); code != 400 {
		t.Fatal("relative path accepted")
	}
	if err := e.st.Write(&store.Batch{Fs: []store.FsRow{{
		TS: ms(t0), Session: "s", Op: "open", Access: "read",
		Path: "/Users/me/.ssh/id_ed25519", Result: "observe", Sensitive: true, Origin: store.Origin{Exe: "curl"},
	}}}); err != nil {
		t.Fatal(err)
	}
	_, body := e.do(t, "GET", "/v1/reads?path=/Users/me/.ssh/id_ed25519", nil)
	var p Page[store.ReadHit]
	_ = json.Unmarshal(body, &p)
	if len(p.Items) != 1 || !p.Items[0].Sensitive || p.Items[0].Exe != "curl" {
		t.Fatalf("reads %s", body)
	}
}

func TestStream(t *testing.T) {
	e := newEnv(t, nil)
	req, _ := http.NewRequest("GET", "http://local/v1/events/stream", nil)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("content type %q", resp.Header.Get("Content-Type"))
	}
	// Notify until the subscription is registered and one change arrives;
	// each time after a new agent session, which the change carries (a
	// change sent before the subscription took its count).
	got := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "data: ") {
				got <- sc.Text()
				return
			}
		}
	}()
	deadline := time.After(3 * time.Second)
	for i := 1; ; i++ {
		if err := e.st.Write(&store.Batch{Procs: []store.ProcRow{{
			Session: fmt.Sprintf("b:%d:1", i), TS: t0.UnixMilli(), PID: i, UID: 501,
			Path: "/usr/local/bin/claude", Args: []string{"claude"}, Started: true,
		}}}); err != nil {
			t.Fatal(err)
		}
		e.srv.Notify(42)
		select {
		case line := <-got:
			if !strings.Contains(line, `"rows":42`) || !strings.Contains(line, `"sessions":1`) {
				t.Fatalf("event %q", line)
			}
			return
		case <-deadline:
			t.Fatal("no change event")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func TestLockStateAndLock(t *testing.T) {
	var locked atomic.Bool
	e := newEnv(t, func(c *Config) {
		c.Locked = locked.Load
		c.Lock = func() { locked.Store(true) }
	})
	status := func() Status {
		_, body := e.do(t, "GET", "/v1/status", nil)
		var st Status
		if err := json.Unmarshal(body, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if status().Locked {
		t.Fatal("locked before lock")
	}
	if code, _ := e.do(t, "POST", "/v1/lock", nil); code != 204 {
		t.Fatalf("lock: %d", code)
	}
	if !status().Locked {
		t.Fatal("not locked after lock")
	}
}

// open.post asks for the unlock and nothing else.
func TestOpen(t *testing.T) {
	var locked atomic.Bool
	locked.Store(true)
	refuse := atomic.Bool{}
	e := newEnv(t, func(c *Config) {
		c.Locked = locked.Load
		c.Unlock = func(context.Context) error {
			if refuse.Load() {
				return errors.New("canceled")
			}
			locked.Store(false)
			return nil
		}
	})
	refuse.Store(true)
	if code, body := e.do(t, "POST", "/v1/open", nil); code != 403 || !strings.Contains(string(body), `"locked"`) {
		t.Fatalf("refused unlock: %d %s", code, body)
	}
	refuse.Store(false)
	if code, _ := e.do(t, "POST", "/v1/open", nil); code != 204 || locked.Load() {
		t.Fatalf("open: %d locked=%v", code, locked.Load())
	}
	// Without an unlock step (no lock state): nothing to do.
	e2 := newEnv(t, nil)
	if code, _ := e2.do(t, "POST", "/v1/open", nil); code != 204 {
		t.Fatalf("no unlock step: %d", code)
	}
}

// A notice reaches the stream as event "notice"; the settings
// hook sees before and after; the learned bypass is listed newest first.
func TestNoticeSettingsHookAndBypass(t *testing.T) {
	var before, after store.Settings
	e := newEnv(t, func(c *Config) {
		c.OnSettingsChanged = func(b, a store.Settings) { before, after = b, a }
		c.Learned = func() []bypass.Entry {
			return []bypass.Entry{{Exe: "a", Host: "x.test", Since: 1}, {Exe: "com.anthropic.claudefordesktop", Host: "claude.ai", Since: 2}}
		}
	})
	req, _ := http.NewRequest("GET", "http://local/v1/events/stream", nil)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got := make(chan string, 4)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		ev := ""
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "event: ") {
				ev = sc.Text()
			}
			if strings.HasPrefix(sc.Text(), "data: ") && ev == "event: notice" {
				got <- sc.Text()
				return
			}
		}
	}()
	deadline := time.After(3 * time.Second)
wait:
	for {
		e.srv.PostNotice(Notice{Kind: "bypass_learned", Exe: "com.anthropic.claudefordesktop", Host: "claude.ai"})
		select {
		case line := <-got:
			if !strings.Contains(line, `"kind":"bypass_learned"`) || !strings.Contains(line, `"host":"claude.ai"`) {
				t.Fatalf("notice %q", line)
			}
			break wait
		case <-deadline:
			t.Fatal("no notice")
		case <-time.After(50 * time.Millisecond):
		}
	}

	st := e.st.Settings()
	st.KeylogCapture = true
	if code, body := e.do(t, "PUT", "/v1/settings", st); code != 200 {
		t.Fatalf("put: %d %s", code, body)
	}
	if before.KeylogCapture || !after.KeylogCapture {
		t.Fatalf("hook: %+v -> %+v", before.KeylogCapture, after.KeylogCapture)
	}
	// The certificate-variables switch: off by
	// default, and status shows what the host did with it.
	if st.CAEnvSession {
		t.Fatal("ca_env_session is on by default")
	}
	st.CAEnvSession = true
	if code, body := e.do(t, "PUT", "/v1/settings", st); code != 200 {
		t.Fatalf("put: %d %s", code, body)
	}
	if before.CAEnvSession || !after.CAEnvSession {
		t.Fatalf("hook: %+v -> %+v", before.CAEnvSession, after.CAEnvSession)
	}
	_, body := e.do(t, "GET", "/v1/bypass", nil)
	var p Page[bypass.Entry]
	_ = json.Unmarshal(body, &p)
	if len(p.Items) != 2 || p.Items[0].Host != "claude.ai" {
		t.Fatalf("bypass %+v", p.Items)
	}
}

// A refused connection is reported, at most once a minute per reason.
func TestRefusedReported(t *testing.T) {
	got := make(chan string, 10)
	e := newEnv(t, func(c *Config) {
		c.PeerCheck = func(*net.UnixConn) error { return errors.New("not signed") }
		c.OnRefused = func(err error) { got <- err.Error() }
	})
	for i := 0; i < 3; i++ {
		_, _ = e.client.Get("http://local/v1/status")
	}
	select {
	case r := <-got:
		if r != "not signed" {
			t.Fatalf("reported %q", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("refusal not reported")
	}
	select {
	case r := <-got:
		t.Fatalf("reported twice within a minute: %q", r)
	case <-time.After(200 * time.Millisecond):
	}
}

// An empty editor saves "defaults only": the file goes, the layer re-pushes.
func TestProfilesNullMeansDefaults(t *testing.T) {
	e := newEnv(t, nil)
	if code, body := e.do(t, "PUT", "/v1/profiles", map[string]any{"file": map[string]any{"version": 1}}); code != 200 {
		t.Fatalf("put file: %d %s", code, body)
	}
	if _, err := os.Stat(e.layer); err != nil {
		t.Fatalf("file not written: %v", err)
	}
	if code, body := e.do(t, "PUT", "/v1/profiles", map[string]any{"file": nil}); code != 200 {
		t.Fatalf("put null: %d %s", code, body)
	}
	if _, err := os.Stat(e.layer); !os.IsNotExist(err) {
		t.Fatalf("file not removed: %v", err)
	}
	if n := e.changed.Load(); n != 2 {
		t.Fatalf("pushed %d times, want 2", n)
	}
	_, body := e.do(t, "GET", "/v1/profiles", nil)
	if !strings.Contains(string(body), `"file":null`) {
		t.Fatalf("get: %s", body)
	}
	// No "file" key is an error, and the file stays.
	if code, body := e.do(t, "PUT", "/v1/profiles", map[string]any{"version": 1}); code != 400 {
		t.Fatalf("put without file: %d %s", code, body)
	}
	// A missing file removed again is still fine.
	if code, _ := e.do(t, "PUT", "/v1/profiles", map[string]any{"file": nil}); code != 200 {
		t.Fatalf("put null twice: %d", code)
	}
}

// H1: {day} is a path segment the mux unescapes, so %2F makes it "../..";
// a "?" would reach the SQLite DSN. Both must be refused before the store
// opens any file.
func TestContentDayIsValidated(t *testing.T) {
	e := newEnv(t, nil)
	// The store is <dir>/store; plant <dir>/evil/http.db, which
	// days/../../evil names.
	evil := filepath.Join(filepath.Dir(e.srv.cfg.Socket), "evil")
	if err := os.MkdirAll(evil, 0o700); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(evil, "http.db")
	if err := os.WriteFile(planted, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, day := range []string{
		"..%2F..%2Fevil",
		"2026-11-23%3F_pragma=journal_mode(DELETE)",
		"2026-11-23%2F..%2F..%2F..%2Fevil",
		"2026-13-45",
		"x",
	} {
		code, body := e.do(t, "GET", "/v1/http/"+day+"/1/content", nil)
		if code != 400 {
			t.Errorf("day %q: %d %s", day, code, body)
		}
	}
	if fi, err := os.Stat(planted); err != nil || fi.Size() != 0 {
		t.Fatalf("planted file opened: %v size %d", err, fi.Size())
	}
	if _, err := os.Stat(planted + "-wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("planted file got a WAL: %v", err)
	}
}

// H5: the FTS index holds sealed words in clear. Turning it on and
// querying it need the same unlock as bodies; turning it off does not.
func TestSearchNeedsUnlock(t *testing.T) {
	locked := atomic.Bool{}
	locked.Store(true)
	var asked atomic.Int32
	e := newEnv(t, func(c *Config) {
		c.Unlock = func(context.Context) error {
			asked.Add(1)
			if locked.Load() {
				return errors.New("user did not confirm")
			}
			return nil
		}
	})
	on := e.st.Settings()
	on.ConversationSearch = true
	if code, body := e.do(t, "PUT", "/v1/settings", on); code != 403 || !strings.Contains(string(body), "locked") {
		t.Fatalf("search on while locked: %d %s", code, body)
	}
	if e.st.Settings().ConversationSearch {
		t.Fatal("search turned on without unlock")
	}
	// Search off: 409 without a prompt.
	asked.Store(0)
	if code, _ := e.do(t, "GET", "/v1/search?q=x", nil); code != 409 || asked.Load() != 0 {
		t.Fatalf("search off: %d, asked %d", code, asked.Load())
	}
	// Other settings change without a prompt while search stays off.
	other := e.st.Settings()
	other.DiskCapBytes = 1 << 30
	if code, body := e.do(t, "PUT", "/v1/settings", other); code != 200 || asked.Load() != 0 {
		t.Fatalf("other settings: %d %s, asked %d", code, body, asked.Load())
	}

	locked.Store(false)
	if code, body := e.do(t, "PUT", "/v1/settings", on); code != 200 || !e.st.Settings().ConversationSearch {
		t.Fatalf("search on after unlock: %d %s", code, body)
	}
	locked.Store(true)
	if code, body := e.do(t, "GET", "/v1/search?q=x", nil); code != 403 || !strings.Contains(string(body), "locked") {
		t.Fatalf("query while locked: %d %s", code, body)
	}
	// Saving other settings while search stays on needs no new unlock.
	on.DiskCapBytes = 2 << 30
	asked.Store(0)
	if code, body := e.do(t, "PUT", "/v1/settings", on); code != 200 || asked.Load() != 0 {
		t.Fatalf("keep search on: %d %s, asked %d", code, body, asked.Load())
	}
	// Turning it off needs no unlock.
	off := e.st.Settings()
	off.ConversationSearch = false
	if code, body := e.do(t, "PUT", "/v1/settings", off); code != 200 || e.st.Settings().ConversationSearch {
		t.Fatalf("search off while locked: %d %s", code, body)
	}
	locked.Store(false)
	on.ConversationSearch = true
	if code, _ := e.do(t, "PUT", "/v1/settings", on); code != 200 {
		t.Fatal("search on again")
	}
	if code, body := e.do(t, "GET", "/v1/search?q=x", nil); code != 200 {
		t.Fatalf("query unlocked: %d %s", code, body)
	}
}
