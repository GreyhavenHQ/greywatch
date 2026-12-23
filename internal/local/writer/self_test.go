package writer

import (
	"runtime"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

func TestIsSelf(t *testing.T) {
	const team = "ABCDE12345"
	SetSelfTeam(team)
	t.Cleanup(func() { SetSelfTeam("") })
	const host = "/Applications/Greywatch.app/Contents/MacOS/Greywatch"
	const ui = "/Applications/Greywatch.app/Contents/Helpers/GreywatchUI.app/Contents/MacOS/"
	for _, c := range []struct {
		goos, exe, path, team string
		want                  bool
	}{
		// Installed programs (the one macOS app; the packages).
		{"darwin", "co.greywatch.app", host, team, true},
		{"darwin", "co.greywatch.desktop", ui + "greywatch-app", team, true},
		{"darwin", "greywatch-ai", ui + "greywatch-ai", team, true},
		{"linux", "/usr/bin/greywatch-ai", "/usr/bin/greywatch-ai", "", true},
		{"linux", "/usr/bin/greywatch-app", "", "", true},
		// A name or a signing id alone is not ours.
		{"linux", "/home/u/.cache/x/greywatch", "/home/u/.cache/x/greywatch", "", false},
		{"linux", "/tmp/greywatch-ai", "/tmp/greywatch-ai", "", false},
		{"linux", "/home/u/usr/bin/greywatch-ai", "", "", false},
		{"darwin", "co.greywatch.app", "/tmp/agent", team, false}, // ad-hoc: codesign -s - -i co.greywatch.app
		{"darwin", "co.greywatch.app", "", team, false},           // a signing id with no path
		{"darwin", "greywatch-ai", "/Users/u/bin/greywatch-ai", team, false},
		// The path alone is not enough.
		{"darwin", "co.greywatch.app", host, "", false},           // no verified team (unsigned, ad-hoc, or invalid signature)
		{"darwin", "co.greywatch.app", host, "TEAM00000X", false}, // another team at our path
		{"linux", "/usr/bin/greywatch-app (not the installed file)", "/usr/bin/greywatch-app (not the installed file)", "", false},
		// Other layouts are not installed: an admin-group user could
		// create them in /Applications.
		{"darwin", "co.greywatch.app", "/Applications/Greywatch Host.app/Contents/MacOS/Greywatch", team, false},
		{"darwin", "co.greywatch.desktop", "/Applications/Greywatch.app/Contents/MacOS/greywatch-app", team, false},
		// Not ours, as before.
		{"darwin", "com.anthropic.claude-code", "/Users/u/.local/share/claude/versions/2.1.332", team, false},
		{"darwin", "/Users/u/src/greywatch-local/app/src-tauri/target/debug/deps/greywatch_app-4eb7", "", "", false},
		{"linux", "/usr/bin/greywatch-ctl", "", "", false},
		{"linux", "", "", "", false},
		// Another OS's path does not count.
		{"linux", "", host, "", false},
		{"darwin", "", "/usr/bin/greywatch-ai", team, false},
	} {
		if got := isSelfOn(c.goos, c.exe, c.path, c.team); got != c.want {
			t.Errorf("isSelfOn(%s, %q, %q, %q) = %v", c.goos, c.exe, c.path, c.team, got)
		}
	}
	// macOS: no team set (an unsigned host app).
	SetSelfTeam("")
	if isSelfOn("darwin", "co.greywatch.app", host, "") {
		t.Error("darwin: matched with no team set")
	}
}

func TestSelfDropped(t *testing.T) {
	const team = "ABCDE12345"
	SetSelfTeam(team)
	t.Cleanup(func() { SetSelfTeam("") })
	st, w := setup(t, Options{})
	stop := run(w)
	// The installed paths of this OS (the frames carry the real path).
	var hostApp, desktopApp string
	for p := range selfPaths[runtime.GOOS] {
		if strings.Contains(p, "greywatch-app") {
			desktopApp = p
		} else if hostApp == "" || strings.HasSuffix(p, "/Contents/MacOS/Greywatch") {
			hostApp = p
		}
	}
	own := netFrame(1)
	own.Local = &endpointwire.LocalTag{Profile: "default", Exe: "co.greywatch.app", ExePath: hostApp, TeamID: team}
	w.Net(own)
	other := netFrame(2)
	other.Local = &endpointwire.LocalTag{Profile: "default", Exe: "com.anthropic.claude-code"}
	w.Net(other)
	// An agent named like a Greywatch program, or
	// claiming its signing id, is recorded.
	named := netFrame(3)
	named.Local = &endpointwire.LocalTag{Profile: "default", Exe: "/home/u/.cache/x/greywatch", ExePath: "/home/u/.cache/x/greywatch"}
	w.Net(named)
	spoofed := netFrame(4)
	spoofed.Local = &endpointwire.LocalTag{Profile: "default", Exe: "co.greywatch.app", ExePath: "/tmp/agent"}
	w.Net(spoofed)
	w.Fs(endpointwire.FsEventFrame{
		TS: t0.UnixMilli(), SessionID: "b:9:1", Local: &endpointwire.LocalTag{Exe: "co.greywatch.desktop", ExePath: desktopApp, TeamID: team},
		Payload: endpointwire.FsEventPayload{Op: "open", Path: "/Users/u/Library/Keychains/login.keychain-db", Result: "observe"},
	})
	w.Proc(procinfo.Info{Session: "b:9:1", TS: t0.UnixMilli(), PID: 9, UID: 501, Path: hostApp, SigningID: "co.greywatch.app", TeamID: team})
	stop()
	if got := w.Stats().Self; got != 3 {
		t.Fatalf("Stats.Self = %d, want 3 (net, fs, proc)", got)
	}
	evs, _, err := st.Net(store.Query{})
	if err != nil || len(evs) != 3 {
		t.Fatalf("net %+v %v", evs, err)
	}
	// Stored: the other app, the agent named greywatch and the spoofed
	// signing id; not the installed host app.
	got := map[string]int{}
	for _, e := range evs {
		got[e.Exe]++
	}
	if got["com.anthropic.claude-code"] != 1 || got["/home/u/.cache/x/greywatch"] != 1 || got["co.greywatch.app"] != 1 {
		t.Fatalf("stored exes %v", got)
	}
	fs, _, err := st.Fs(store.Query{})
	if err != nil || len(fs) != 0 {
		t.Fatalf("fs %+v %v", fs, err)
	}
	rows, _, err := st.Processes(store.ListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Session == "b:9:1" {
			t.Fatalf("own process listed %+v", r)
		}
	}
}
