// Command devapi serves the local API from a test store, for working on the
// desktop app without the signed host. Not shipped.
//
//	go run ./internal/local/api/cmd/devapi -dir /tmp/gw-dev -seed
//	GREYWATCH_API_SOCKET=/tmp/gw-dev/api.sock npm --prefix app run tauri dev
//
// The store key's private half is a file in -dir (dev only). Unlock waits
// two seconds, like a Touch ID prompt, then opens for -unlock-ttl.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/api"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
	"github.com/GreyhavenHQ/greywatch/internal/local/seal"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
	"github.com/GreyhavenHQ/greywatch/internal/local/writer"
)

func main() {
	dir := flag.String("dir", filepath.Join(os.TempDir(), "greywatch-devapi"), "store directory")
	seed := flag.Bool("seed", false, "write sample rows first")
	ttl := flag.Duration("unlock-ttl", 5*time.Minute, "how long one unlock lasts")
	tick := flag.Duration("tick", 5*time.Second, "write one live row this often (0 = off)")
	blockAll := flag.Bool("block-all", false, "file rules: Block for all programs blocks on this OS")
	blockPrograms := flag.Bool("block-programs", true, "file rules: Block for a program blocks on this OS")
	flag.Parse()
	if err := run(*dir, *seed, *ttl, *tick, *blockPrograms, *blockAll); err != nil {
		log.Fatal(err)
	}
}

func run(dir string, seed bool, ttl, tick time.Duration, blockPrograms, blockAll bool) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	priv, key, err := devKey(filepath.Join(dir, "dev-private.key"))
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(dir, "store"), store.Options{Keys: seal.NewKeyring(key)})
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if seed {
		if err := seedStore(st, time.Now()); err != nil {
			return err
		}
		if err := seedLayer(filepath.Join(dir, "local-layer.json")); err != nil {
			return err
		}
	}
	var srvp atomic.Pointer[api.Server] // set after Listen; the writer may flush before
	w, err := writer.New(st, writer.Options{OnFlush: func(n int) {
		if s := srvp.Load(); s != nil {
			s.Notify(n)
		}
	}})
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go w.Run(ctx)
	srv, err := api.Listen(api.Config{
		Socket: filepath.Join(dir, "api.sock"), Store: st, Writer: w, UID: uint32(os.Getuid()),
		LayerFile: filepath.Join(dir, "local-layer.json"),
		// The seeded paths are under /Users/dev (file rules: "~", preview).
		Home:    devHome,
		FsBlock: func() (bool, bool) { return blockPrograms, blockAll },
		Unlock: func(context.Context) error {
			if key.Unlocked() {
				return nil
			}
			time.Sleep(2 * time.Second) // the prompt
			return key.Unlock(priv, ttl)
		},
		Locked: func() bool { return !key.Unlocked() },
		Lock:   key.Lock,
		Mode:   func() string { return "local" },
		// The seeded Claude Code session runs; other sessions have ended.
		Alive: func(session string) (bool, bool) { return session == "uuid:1:0", true },
		Learned: func() []bypass.Entry {
			return []bypass.Entry{{Exe: "com.anthropic.claudefordesktop", Host: "claude.ai", Since: time.Now().Add(-time.Hour).UnixMilli(), Reason: "client_alert"}}
		},
	})
	if err != nil {
		return err
	}
	srvp.Store(srv)
	defer func() { _ = srv.Close() }()
	log.Printf("local API on %s", filepath.Join(dir, "api.sock"))
	go func() { // one MITM-failure notice, as the host sends on a learned bypass
		time.Sleep(5 * time.Second)
		srv.PostNotice(api.Notice{Kind: "bypass_learned", Exe: "com.anthropic.claudefordesktop", Host: "claude.ai", Reason: "client_alert"})
	}()
	if tick > 0 {
		go func() {
			t := time.NewTicker(tick)
			defer t.Stop()
			for i := 0; ; i++ {
				select {
				case <-ctx.Done():
					return
				case now := <-t.C:
					_ = st.Write(&store.Batch{Net: []store.NetRow{netRow(now, i, "api.anthropic.com")}})
					srv.Notify(1)
				}
			}
		}()
	}
	<-ctx.Done()
	w.Close()
	return nil
}

func devKey(path string) ([]byte, *seal.BoxKey, error) {
	priv, err := os.ReadFile(path) //nolint:gosec // dev key in the dev dir
	if os.IsNotExist(err) {
		if priv, _, err = seal.GenerateBox(); err != nil {
			return nil, nil, err
		}
		err = os.WriteFile(path, priv, 0o600)
	}
	if err != nil {
		return nil, nil, err
	}
	pub, err := seal.PublicOf(priv)
	if err != nil {
		return nil, nil, err
	}
	key, err := seal.NewBoxKey(pub)
	return priv, key, err
}

func netRow(t time.Time, i int, domain string) store.NetRow {
	return store.NetRow{
		TS: t.UnixMilli(), Seq: int64(i), Session: "uuid:1:0", ConnID: fmt.Sprint(i),
		DestIP: "160.79.104.10", DestPort: 443, Domain: domain, Protocol: "tcp",
		BytesIn: int64(2000 + i*13), BytesOut: int64(800 + i*7), DurationMs: 120, Result: "observe", Phase: "close",
		Origin: store.Origin{Profile: "default", Exe: "com.anthropic.claude-code"},
	}
}

// seedProcesses adds process identities and a few more processes with
// flows (Processes and Destinations pages).
func seedProcesses(b *store.Batch, now time.Time) {
	ts := now.Add(-20 * time.Hour).UnixMilli()
	b.Procs = append(b.Procs,
		store.ProcRow{
			Session: "uuid:1:0", TS: ts, PID: 1, PPID: 812, UID: uint32(os.Getuid()), Path: "/opt/homebrew/bin/node",
			Args: procinfo.Redact([]string{"node", "/opt/homebrew/bin/claude", "--model", "opus"}), SigningID: "node",
			TeamID: "HX7739G8FX", Signature: procinfo.SigSigned, Hash: "4f1c0a9e", Exe: "com.anthropic.claude-code", Started: true,
		},
		store.ProcRow{
			Session: "uuid:9:0", ParentSession: "uuid:1:0", TS: ts + 60000, PID: 9, PPID: 1, UID: uint32(os.Getuid()), Path: "/usr/bin/python3",
			Args:      procinfo.Redact([]string{"python3", "sync.py", "--token", "ghp_0123456789abcdefghijklmnopqrstuvwxyz"}),
			SigningID: "com.apple.python3", Signature: procinfo.SigApple, Started: true,
		},
		store.ProcRow{
			Session: "uuid:12:0", ParentSession: "uuid:1:0", TS: ts + 120000, PID: 12, PPID: 1, UID: uint32(os.Getuid()), Path: "/usr/bin/curl",
			Args:      procinfo.Redact([]string{"curl", "-H", "Authorization: Bearer abcdefgh12345678", "https://pastebin.com/api"}),
			SigningID: "com.apple.curl", Signature: procinfo.SigApple, Started: true,
		},
		store.ProcRow{
			Session: "uuid:13:0", TS: ts, PID: 13, UID: uint32(os.Getuid()), Path: "/Users/dev/bin/agent-helper",
			Signature: procinfo.SigUnsigned,
		},
		// An agent session that ended: codex and two commands.
		store.ProcRow{
			Session: "uuid:20:0", TS: now.Add(-3 * time.Hour).UnixMilli(), PID: 20, UID: uint32(os.Getuid()),
			Path: "/opt/homebrew/bin/codex", Args: []string{"codex", "exec", "fix the tests"}, Signature: procinfo.SigUnsigned, Started: true,
		},
		store.ProcRow{
			Session: "uuid:21:0", ParentSession: "uuid:20:0", TS: now.Add(-3*time.Hour + time.Minute).UnixMilli(), PID: 21, PPID: 20,
			UID: uint32(os.Getuid()), Path: "/bin/zsh", Args: []string{"zsh", "-c", "go test ./..."}, Signature: procinfo.SigApple, Started: true,
		},
		store.ProcRow{
			Session: "uuid:22:0", ParentSession: "uuid:21:0", TS: now.Add(-3*time.Hour + 2*time.Minute).UnixMilli(), PID: 22, PPID: 21,
			UID: uint32(os.Getuid()), Path: "/opt/homebrew/bin/go", Args: []string{"go", "test", "./..."}, Signature: procinfo.SigSigned, Started: true,
		},
		procinfo.Exit("uuid:22:0", uint32(os.Getuid()), 22, now.Add(-3*time.Hour+5*time.Minute).UnixMilli()),
		procinfo.Exit("uuid:21:0", uint32(os.Getuid()), 21, now.Add(-3*time.Hour+5*time.Minute).UnixMilli()),
		procinfo.Exit("uuid:20:0", uint32(os.Getuid()), 20, now.Add(-2*time.Hour).UnixMilli()),
	)
	for i := 0; i < 20; i++ {
		t := now.Add(-time.Duration(i) * 11 * time.Minute)
		r := netRow(t, 1000+i, "pastebin.com")
		r.Session, r.ConnID, r.Exe = "uuid:12:0", fmt.Sprint("p", i), "/usr/bin/curl"
		b.Net = append(b.Net, r)
		r = netRow(t, 2000+i, "")
		r.Session, r.ConnID, r.Exe, r.DestIP = "uuid:13:0", fmt.Sprint("u", i), "/Users/dev/bin/agent-helper", fmt.Sprintf("203.0.113.%d", i%4)
		b.Net = append(b.Net, r)
	}
}

func seedStore(st *store.Store, now time.Time) error {
	var b store.Batch
	domains := []string{"api.anthropic.com", "github.com", "registry.npmjs.org", "chatgpt.com", "pypi.org"}
	for i := 0; i < 300; i++ {
		t := now.Add(-time.Duration(i) * 3 * time.Minute)
		r := netRow(t, i, domains[i%len(domains)])
		if i%37 == 0 {
			r.Result, r.Rule = "deny", `{"label":"block pastebin"}`
			r.Domain = "pastebin.com"
		}
		b.Net = append(b.Net, r)
		op, path := "write", fmt.Sprintf("/Users/dev/project/src/file%d.go", i%40)
		if i%5 == 0 {
			op, path = "create", fmt.Sprintf("/Users/dev/project/build/out%d.o", i)
		}
		b.Fs = append(b.Fs, store.FsRow{
			TS: t.UnixMilli(), Seq: int64(i), Session: "uuid:1:0", Op: op, Path: path,
			Result: "allow", Origin: store.Origin{Profile: "default", Exe: "/usr/local/bin/node"},
		})
	}
	b.Fs = append(b.Fs, store.FsRow{
		TS: now.Add(-10 * time.Minute).UnixMilli(), Session: "uuid:9:0", Op: "open",
		Path: "/Users/dev/.ssh/id_ed25519", Access: "read", Result: "allow", Sensitive: true,
		Origin: store.Origin{Profile: "default", Exe: "/usr/bin/python3"},
	})
	turns, _ := json.Marshal([]map[string]any{
		{"role": "user", "text": "Why does the test fail on CI only?"},
		{
			"role": "assistant", "thinking": "Probably a timezone dependency.", "text": "The test uses time.Local. CI runs in UTC.",
			"tools": []map[string]any{{"name": "Bash", "input": "go test ./...", "result": "FAIL TestDay"}},
		},
	})
	for i := 0; i < 6; i++ {
		t := now.Add(-time.Duration(i) * 7 * time.Minute)
		b.HTTP = append(b.HTTP, store.HTTPRow{
			TS: t.UnixMilli(), Seq: int64(i), Session: "uuid:1:0", RequestID: fmt.Sprint(i),
			Method: "POST", Host: "api.anthropic.com", URI: "/v1/messages?beta=true", Proto: "HTTP/2.0", Status: 200,
			DurationMs: 2400, DestIP: "160.79.104.10", DestPort: 443, ReqBodyLen: 5300, RespBodyLen: 1800,
			Content: &store.HTTPContent{
				RequestHeaders:  map[string][]string{"Content-Type": {"application/json"}, "X-Api-Key": {"[redacted:108]"}},
				ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
				RequestBody:     []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"Why does the test fail on CI only?"}]}`),
				ResponseBody:    []byte(`{"content":[{"type":"text","text":"The test uses time.Local. CI runs in UTC."}]}`),
			},
			Dissected: &store.DissectedRow{
				Provider: "anthropic", ConversationID: fmt.Sprintf("conv-%d", i/3), Model: "claude-opus-5-5",
				MessageCount: 2, InputTokens: 5300, OutputTokens: 420, ToolNames: []string{"Bash"},
				SystemText: "You are Claude Code.", Turns: turns, SearchText: "test fail CI timezone",
			},
			Origin: store.Origin{Profile: "default", Exe: "com.anthropic.claude-code"},
		})
	}
	seedProcesses(&b, now)
	seedRulesRows(&b, now)
	if err := st.Write(&b); err != nil {
		return err
	}
	if err := st.NoteHosts(&b); err != nil {
		return err
	}
	return st.WriteAudit([]audit.Event{
		{TS: now.Add(-time.Hour).UnixMilli(), Reason: audit.BypassLearned, Host: "pinned.example.com", Exe: "/Applications/Pinned.app", Count: 3},
		{TS: now.Add(-30 * time.Minute).UnixMilli(), Reason: audit.ESDropped, Count: 12, Detail: "seq gap 12"},
	})
}
