package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// TestRulesPreviewPerf times the rules preview on a copy of a real store.
// Off by default:
//
//	GW_PERF_STORE=<a copy> GW_PERF_HOME=/Users/me go test ./internal/local/api -run TestRulesPreviewPerf -v
//
// The copy is opened read-write (the store may add indexes): never point
// it at a live store.
func TestRulesPreviewPerf(t *testing.T) {
	dir, home := os.Getenv("GW_PERF_STORE"), os.Getenv("GW_PERF_HOME")
	if dir == "" || home == "" {
		t.Skip("set GW_PERF_STORE and GW_PERF_HOME")
	}
	k, err := seal.LoadOrCreateFileKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir, store.Options{Keys: seal.NewKeyring(k)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	last, err := st.LastEventTS()
	if err != nil {
		t.Fatal(err)
	}
	layer := filepath.Join(t.TempDir(), "layer.json")
	src := `{"version":1,"profiles":[{"id":"claude","name":"Claude Code","rules":[{"signing_id":"com.anthropic.claude-code"}]}]}`
	if err := os.WriteFile(layer, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{Store: st, LayerFile: layer, Home: home, Now: func() time.Time { return time.UnixMilli(last + 1) }})
	if err != nil {
		t.Fatal(err)
	}
	// The program's process trees alone.
	{
		f, _ := profile.Parse([]byte(src))
		start := time.Now()
		mem, seeds, err := srv.members(context.Background(), f, targetOf(f.Profiles[0]), last-24*3600*1000, last+1)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("members (24h): %d processes, %d own, %v", len(mem), len(seeds), time.Since(start).Round(time.Millisecond))
	}
	all4 := profile.RuleCardPut{Mode: "block", Presets: []string{"secrets", "persistence", "env_history", "deletes"}, PresetFolders: []string{"~/src"}}
	cases := []struct {
		name   string
		target string
		card   profile.RuleCardPut
		days   int
	}{
		{"claude, 4 presets, 24h", `"claude"`, all4, 1},
		{"claude, 4 presets, 7d", `"claude"`, all4, 7},
		{"claude, 3 presets, 7d", `"claude"`, profile.RuleCardPut{Mode: "block", Presets: []string{"secrets", "persistence", "env_history"}}, 7},
		{"all, 4 presets, 24h", `"all"`, all4, 1},
		{"all, 4 presets, 7d", `"all"`, all4, 7},
		{"all, secrets, 7d", `"all"`, profile.RuleCardPut{Mode: "block", Presets: []string{"secrets"}}, 7},
		{"all, custom *.pem, 7d", `"all"`, profile.RuleCardPut{Mode: "watch", Rules: []profile.FsRule{{Action: engine.ActionDeny, Paths: []string{"/**/*.pem"}, Ops: []string{"read", "write"}}}}, 7},
	}
	only := os.Getenv("GW_PERF_CASE")
	for _, c := range cases {
		if only != "" && !strings.Contains(c.name, only) {
			continue
		}
		q := RulesPreview{Target: json.RawMessage(c.target), Card: c.card, From: last - int64(c.days)*24*3600*1000, To: last + 1, BudgetMs: 60000}
		b, _ := json.Marshal(q)
		var ds []time.Duration
		var res RulesPreviewResult
		for i := 0; i < 3; i++ {
			w := httptest.NewRecorder()
			r := httptest.NewRequest("POST", "/v1/rules/preview", strings.NewReader(string(b)))
			start := time.Now()
			srv.Handler().ServeHTTP(w, r)
			ds = append(ds, time.Since(start))
			t.Logf("  %s run %d: %v", c.name, i+1, ds[i].Round(time.Millisecond))
			if w.Code != 200 {
				t.Fatalf("%s: %d %s", c.name, w.Code, w.Body.String())
			}
			if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
				t.Fatal(err)
			}
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		t.Logf("%-26s median %6v (min %v) partial %v: checked %d, would block %d, allow %d, programs %d, rules hit %d",
			c.name, ds[1].Round(time.Millisecond), ds[0].Round(time.Millisecond), res.Partial, res.TotalOpsChecked, res.WouldBlock, res.WouldAllowByRule, res.Programs, len(res.ByRule))
	}
}
