//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/keylogctl"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/logx"
	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/childproc"
	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/netcap"
	linprocid "github.com/GreyhavenHQ/greywatch/greywall/linux/internal/procid"
	"github.com/GreyhavenHQ/greywatch/internal/local/api"
	"github.com/GreyhavenHQ/greywatch/internal/local/host"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// The local API for every
// user on one socket. The peer's uid (SO_PEERCRED) picks that user's store;
// sealed content opens after the polkit check for the peer process.

const (
	// localAPISocket is where the desktop app connects (app/src-tauri api.rs).
	localAPISocket = "/run/greywatch/local-api.sock"
	// unlockAction is the polkit action that guards sealed content
	// (packaging/co.greywatch.local.policy: auth_self_keep).
	unlockAction = "co.greywatch.local.unlock"
	// changeAction is the polkit action that guards a change of what is
	// recorded or kept (auth_self, no keep: every change
	// asks).
	changeAction = "co.greywatch.local.change"
	// unlockFor is how long an unlock lasts, as on macOS.
	unlockFor = 5 * time.Minute
)

type localAPI struct {
	users   *host.Users
	layers  *host.Layers
	keylogs *keylogctl.Controller
	mode    func() string

	mu      sync.Mutex
	servers map[uint32]*api.Server
	multi   *api.Multi
	// fsBlock reports whether the kernel enforces local file rules (the fs
	// monitor's, set once it exists).
	fsBlock atomic.Pointer[func() bool]
	// capture is the network capture's state (set once it exists), for the
	// status the desktop app and its tray show.
	capture atomic.Pointer[func() netcap.State]
}

// SetCapture installs the network capture's state.
func (a *localAPI) SetCapture(fn func() netcap.State) { a.capture.Store(&fn) }

// SetFsBlock installs the check of local file rule enforcement.
func (a *localAPI) SetFsBlock(fn func() bool) { a.fsBlock.Store(&fn) }

func startLocalAPI(users *host.Users, layers *host.Layers, kl *keylogctl.Controller, mode func() string) (*localAPI, error) {
	a := &localAPI{users: users, layers: layers, keylogs: kl, mode: mode, servers: map[uint32]*api.Server{}}
	m, err := api.ListenMulti(api.MultiConfig{
		Socket:    localAPISocket,
		ForUID:    a.server,
		OnRefused: func(err error) { logx.Logf(logx.Core, "local API: refused a connection: %v", err) },
		Program:   peerProgram,
	})
	if err != nil {
		return nil, err
	}
	a.multi = m
	logx.Logf(logx.Core, "local API on %s", localAPISocket)
	return a, nil
}

// server returns uid's API, creating it with the uid's store (nil when the
// uid has no store: out of scope, or it does not open). The store opens
// outside a.mu: notify (the writers' OnFlush) must not wait for it.
func (a *localAPI) server(uid uint32) *api.Server {
	a.mu.Lock()
	s := a.servers[uid]
	a.mu.Unlock()
	if s != nil {
		return s
	}
	u := a.users.Get(uid)
	if u == nil {
		return nil
	}
	// The rules page's "~", checks and preview need the
	// user's home, as the layer has it (passwdHome). Without it the API
	// fell back to the daemon's own uid and used /root.
	home := ""
	if a.layers.Home != nil {
		if h, err := a.layers.Home(uid); err == nil {
			home = h
		}
	}
	s, err := api.NewServer(api.Config{
		Store: u.Store, Writer: u.Writer, UID: uid, Home: home,
		Unlock: polkitUnlock(u),
		// Every change of the profiles, file rules, body
		// capture or settings asks for the user's password.
		Confirm: polkitConfirm(uid),
		Locked:  func() bool { return !u.Key.Unlocked() },
		Lock:    u.Key.Lock,
		Mode:    a.mode,
		Capture: func() (bool, string, bool) {
			if fn := a.capture.Load(); fn != nil {
				return (*fn)().Recording()
			}
			return netcap.State{}.Recording() // before the capture exists: starting
		},
		// The user's profiles, in their store folder; a save
		// recompiles the layer.
		LayerFile:      a.layers.LayerPath(uid),
		OnLayerChanged: func() { a.layers.Reload(uid) },
		// bypass.list
		Learned: u.LearnedEntries,
		// A session without an exit record is running while
		// its pid has its start time.
		Alive: linprocid.Alive,
		// "Linux enforcement": Block is enforced while the
		// kernel's local file rule program runs (BPF LSM, Linux 6.12+);
		// else it runs as deny_unenforceable for a program, as Watch for
		// all programs.
		FsBlock: func() (programs, all bool) {
			if fn := a.fsBlock.Load(); fn != nil && (*fn)() {
				return true, true
			}
			return false, false
		},
		// The key-log switch takes effect at once.
		OnSettingsChanged: func(before, after store.Settings) {
			if before.KeylogCapture != after.KeylogCapture && a.keylogs != nil {
				go a.keylogs.Apply(uid)
			}
		},
	})
	if err != nil {
		logx.Logf(logx.Core, "local API uid %d: %v", uid, err)
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if old := a.servers[uid]; old != nil { // another connection made it first
		_ = s.Close()
		return old
	}
	a.servers[uid] = s
	return s
}

// notify feeds uid's live stream (the writer stored rows).
func (a *localAPI) notify(uid uint32, rows int) {
	if a == nil {
		return
	}
	a.mu.Lock()
	s := a.servers[uid]
	a.mu.Unlock()
	if s != nil {
		s.Notify(rows)
	}
}

// notice sends uid's app a notice (dropped when the app is not connected).
func (a *localAPI) notice(uid uint32, n api.Notice) {
	if a == nil {
		return
	}
	a.mu.Lock()
	s := a.servers[uid]
	a.mu.Unlock()
	if s != nil {
		s.PostNotice(n)
	}
}

func (a *localAPI) Close() {
	_ = a.multi.Close()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range a.servers {
		_ = s.Close()
	}
}

// polkitUnlock asks polkit whether the peer process may unlock this user's
// sealed content: the session's agent asks for the user's own
// password (auth_self_keep). Then the private box key is loaded for
// unlockFor. One prompt at a time per user.
func polkitUnlock(u *host.User) func(ctx context.Context) error {
	var mu sync.Mutex
	return func(ctx context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		if u.Key.Unlocked() {
			return nil
		}
		if err := pkcheckPeer(ctx, unlockAction, u.UID); err != nil {
			return fmt.Errorf("unlock: %w", err)
		}
		priv, err := u.PrivateKey()
		if err != nil {
			return fmt.Errorf("unlock: %w", err)
		}
		return u.Key.Unlock(priv, unlockFor)
	}
}

// polkitConfirm asks polkit whether the peer process may make one change:
// the session's agent asks for the user's own password
// every time (auth_self), and its message names the requesting program and
// the change (details "program" and "change"). One prompt
// at a time per user; a request whose client has gone is not asked.
func polkitConfirm(uid uint32) func(context.Context, api.ConfirmCall) error {
	var mu sync.Mutex
	return func(ctx context.Context, c api.ConfirmCall) error {
		mu.Lock()
		defer mu.Unlock()
		if ctx.Err() != nil {
			return errors.New("the request was cancelled")
		}
		return pkcheckPeer(ctx, changeAction, uid, "change", promptChange(c))
	}
}

// promptChange is the change in the prompt's words ("A program asks Greywatch to
// …"). Every program of the user reaches this API, so a confirmation that also
// counts for later changes (api grace.go) says it: the program that asked gets
// them.
func promptChange(c api.ConfirmCall) string {
	if !c.Grace {
		return c.Text()
	}
	const note = ", and to accept its other settings changes for 5 minutes"
	// promptSafe cuts the end: shorten the change, never the note.
	return cutUTF8(promptSafe(c.Text()), maxPromptDetail-len(note)) + note
}

// pkcheckPeer asks polkit about action for the process on the other end of
// the request's connection (pid and start time, so a reused pid does not
// count), letting the session's agent ask the user. detail is key, value
// pairs for the action's message ($(key)); "program" (the peer's
// executable) is added when there are any.
func pkcheckPeer(ctx context.Context, action string, uid uint32, detail ...string) error {
	c := api.ConnFrom(ctx)
	if c == nil {
		return errors.New("no peer connection")
	}
	pid, err := peerPID(c)
	if err != nil {
		return fmt.Errorf("peer: %w", err)
	}
	start, err := procStartTime(pid)
	if err != nil {
		return fmt.Errorf("peer: %w", err)
	}
	args := []string{"--action-id", action, "--process", fmt.Sprintf("%d,%d,%d", pid, start, uid), "--allow-user-interaction"}
	if len(detail) > 0 {
		prog, err := promptProgram(pid, api.ConnProgram(ctx), procExe(pid))
		if err != nil {
			return err
		}
		detail = append(detail, "program", prog)
		for i := 0; i+1 < len(detail); i += 2 {
			args = append(args, "--detail", detail[i], promptSafe(detail[i+1]))
		}
	}
	out, err := childproc.CombinedOutput(ctx, "pkcheck", args...)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("refused: %s", msg)
	}
	return nil
}

// peerProgram is the peer's executable when its connection is accepted
// (MultiConfig.Program); "" when it cannot be read.
func peerProgram(c *net.UnixConn) string {
	pid, err := peerPID(c)
	if err != nil {
		return ""
	}
	return procExe(pid)
}

// procExe is /proc/<pid>/exe without the " (deleted)" mark a replaced
// binary gets (an upgrade between accept and prompt is not an exec); ""
// when it cannot be read.
func procExe(pid int32) string {
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(exe, " (deleted)")
}

// promptProgram is the program a change prompt names. pid, start time and
// uid stay the same across exec, so polkit accepts a process that ran
// another binary since it sent its request; a prompt reading the program
// only then would name that binary, not the one that asked. So the program is the one read at accept, and a
// different one now refuses the request. Unknown at accept: the pid only.
//
// The name is a hint, not a verified identity: an exec between connect and
// accept is not seen, and a local process can widen that window (other
// connections in the accept queue; in a test, an exec'd program was read
// at accept in most such tries). The kernel keeps only
// the pid at connect (SO_PEERCRED; a pidfd stays the same across exec), so
// the daemon cannot close it. The polkit message says the name is not
// verified; the user still confirms with their password.
func promptProgram(pid int32, atAccept, now string) (string, error) {
	if atAccept == "" {
		return fmt.Sprintf("process %d", pid), nil
	}
	if now != atAccept {
		return "", fmt.Errorf("refused: process %d ran another program after it connected (%s, now %s)", pid, atAccept, orUnknown(now))
	}
	return atAccept, nil
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// peerPID is the connecting process (SO_PEERCRED).
func peerPID(c *net.UnixConn) (int32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid int32
	var serr error
	if err := raw.Control(func(fd uintptr) {
		var cred *unix.Ucred
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if serr == nil {
			pid = cred.Pid
		}
	}); err != nil {
		return 0, err
	}
	return pid, serr
}

// procStartTime is field 22 of /proc/<pid>/stat (start time in clock
// ticks), which polkit uses with the pid to name a process.
func procStartTime(pid int32) (uint64, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	return parseStartTime(string(b))
}

func parseStartTime(stat string) (uint64, error) {
	// The command name (field 2) is in parentheses and may contain spaces.
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, errors.New("bad /proc stat")
	}
	f := strings.Fields(stat[i+1:]) // field 3 onward
	const startTime = 22 - 3
	if len(f) <= startTime {
		return 0, errors.New("short /proc stat")
	}
	return strconv.ParseUint(f[startTime], 10, 64)
}

// maxPromptDetail bounds a detail of the prompt's message, in bytes.
const maxPromptDetail = 200

// promptSafe keeps a detail to one printable line of at most maxPromptDetail
// bytes.
func promptSafe(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, v)
	return cutUTF8(v, maxPromptDetail)
}

// cutUTF8 is v, cut to at most n bytes at the end of a character.
func cutUTF8(v string, n int) string {
	if len(v) <= n {
		return v
	}
	for v = v[:n]; len(v) > 0 && !utf8.ValidString(v); {
		v = v[:len(v)-1]
	}
	return v
}
