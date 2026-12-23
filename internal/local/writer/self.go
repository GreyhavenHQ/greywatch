package writer

import (
	"runtime"
	"sync/atomic"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
)

// Greywatch's own programs are not recorded: the host app
// (its store writes, the Security framework's keychain opens), the desktop
// app and the AI helper would otherwise fill Processes with one row per
// launch. The frames are accepted, counted (Stats.Self) and dropped before
// the queue.
//
// A program is ours only by where it is installed, which only an
// administrator (root on Linux) can write, and on macOS by its verified
// code-signing team. Before, the check matched the file name (greywatch,
// greywatch-ai, greywatch-app, greywatchee) or the bare signing id, so any
// process could hide all its network, file, HTTP and process rows from the
// local record by its name, for example an agent that copies its
// interpreter to ~/.cache/x/greywatch, or an ad-hoc signature with
// `codesign -s - -i co.greywatch.app`. Rule
// enforcement was not affected.
//
// The path alone is not enough:
//   - macOS: /Applications is writable by the admin group without a
//     password, so the team (set by the host app, SetSelfTeam) must match
//     too. An unsigned build has none: its programs are recorded.
//   - Linux: a process in another mount namespace reports its own
//     namespace's paths; the identity resolver marks a Greywatch path whose
//     running file is not the installed one (proc.Resolver.Installed).
//
// A development build run from its build folder is recorded.

// selfPaths are the installed executables (macOS, Linux; exact paths). The
// macOS layout is one app that holds the host and the desktop app.
var selfPaths = map[string]map[string]bool{
	"darwin": {
		"/Applications/Greywatch.app/Contents/MacOS/GreywatchEE":                                    true, // the host app
		"/Applications/Greywatch.app/Contents/Helpers/GreywatchUI.app/Contents/MacOS/greywatch-app": true, // the desktop app
		"/Applications/Greywatch.app/Contents/Helpers/GreywatchUI.app/Contents/MacOS/greywatch-ai":  true, // the AI helper
	},
	"linux": {
		"/usr/bin/greywatch-app": true,
		"/usr/bin/greywatch-ai":  true,
	},
}

// InstalledPaths returns this OS's installed Greywatch programs (macOS,
// Linux; nil elsewhere). The Linux identity resolver checks that a process
// at one of these paths runs the installed file.
func InstalledPaths(goos string) map[string]bool {
	out := map[string]bool{}
	for p := range selfPaths[goos] {
		out[p] = true
	}
	return out
}

var selfTeam atomic.Pointer[string]

// SetSelfTeam sets the code-signing team of Greywatch's macOS programs (the
// host app's own, read from its signature). Until it is set, or when it is
// empty (an unsigned build), no macOS program counts as ours.
func SetSelfTeam(team string) { selfTeam.Store(&team) }

func teamOK(team string) bool {
	t := selfTeam.Load()
	return t != nil && *t != "" && team == *t
}

// IsSelf reports whether a process is one of Greywatch's installed
// programs. path is its executable path; exe is the frame's Exe (a signing
// id, or the path when the program is unsigned), used when path is empty;
// team is its verified code-signing team (macOS).
func IsSelf(exe, path, team string) bool {
	return isSelfOn(runtime.GOOS, exe, path, team)
}

func isSelfOn(goos, exe, path, team string) bool {
	if path == "" {
		path = exe // unsigned: Exe is the path; a signing id matches no path
	}
	if path == "" {
		return false
	}
	switch goos {
	case "darwin":
		return selfPaths[goos][path] && teamOK(team)
	}
	return selfPaths[goos][path]
}

func selfFrame(l *endpointwire.LocalTag) bool {
	return l != nil && IsSelf(l.Exe, l.ExePath, l.TeamID)
}
