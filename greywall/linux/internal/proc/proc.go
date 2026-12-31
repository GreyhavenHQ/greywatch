// Package proc resolves process identity from /proc — the Linux counterpart of
// the macOS audit-token → SecCode path (darwin/core/identity_darwin.*) and
// the ES exec/fork/exit identity in esfcore.
//
// A Linux binary carries no code signature, so identity is what the kernel can
// vouch for: the executable image the process is running (/proc/<pid>/exe,
// which follows the inode even if the path was since replaced), its content
// hash, and — advisory — the distro package that owns the path. The mapping
// onto engine.Identity is:
//
//	Path      realpath of /proc/<pid>/exe (without the " (deleted)" marker)
//	CDHash    lowercase hex SHA-256 of the executable image
//	SigningID package identity when known ("deb:curl", "rpm:curl",
//	          "snap:firefox", "flatpak:org.mozilla.firefox", "nix:curl")
//	TeamID    "" (no vendor identity on Linux)
//	Script    the interpreter's target script, for known interpreters only
package proc

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Root is the procfs mount; overridable for tests.
var Root = "/proc"

// Info is the reuse-safe process handle: a pid plus the kernel's start time
// (clock ticks since boot, /proc/<pid>/stat field 22). Two processes never
// share (pid, starttime) within a boot, which is what the macOS pidversion
// provides.
type Info struct {
	PID       int
	State     string
	PPID      int
	StartTime uint64
	UID       uint32 // effective uid
}

// ErrGone is returned when the process no longer exists.
var ErrGone = errors.New("proc: process gone")

// Stat reads process incarnation and effective uid.
func Stat(pid int) (Info, error) {
	info, err := StatIdentity(pid)
	if err != nil {
		return Info{}, err
	}
	if uid, err := effectiveUID(pid); err == nil {
		info.UID = uid
	}
	return info, nil
}

// StatIdentity reads only /proc/<pid>/stat, for cheap incarnation checks.
func StatIdentity(pid int) (Info, error) {
	data, err := os.ReadFile(filepath.Join(Root, strconv.Itoa(pid), "stat")) //nolint:gosec // procfs path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Info{}, ErrGone
		}
		return Info{}, err
	}
	info, err := ParseStat(data)
	info.PID = pid
	return info, err
}

// ParseStat parses the /proc/<pid>/stat format: "pid (comm) state ppid ..."
// where comm may itself contain spaces and parentheses, so fields are located
// relative to the LAST ')'. Field numbering follows proc(5): ppid is field 4,
// starttime field 22.
func ParseStat(data []byte) (Info, error) {
	end := bytes.LastIndexByte(data, ')')
	if end < 0 {
		return Info{}, fmt.Errorf("proc: malformed stat")
	}
	rest := strings.Fields(string(data[end+1:]))
	// rest[0]=state(3) rest[1]=ppid(4) ... rest[19]=starttime(22)
	if len(rest) < 20 {
		return Info{}, fmt.Errorf("proc: short stat (%d fields after comm)", len(rest))
	}
	ppid, err := strconv.Atoi(rest[1])
	if err != nil {
		return Info{}, fmt.Errorf("proc: ppid: %w", err)
	}
	start, err := strconv.ParseUint(rest[19], 10, 64)
	if err != nil {
		return Info{}, fmt.Errorf("proc: starttime: %w", err)
	}
	return Info{PPID: ppid, StartTime: start, State: rest[0]}, nil
}

// effectiveUID reads the second value of the "Uid:" line in /proc/<pid>/status.
func effectiveUID(pid int) (uint32, error) {
	data, err := os.ReadFile(filepath.Join(Root, strconv.Itoa(pid), "status")) //nolint:gosec // procfs path
	if err != nil {
		return 0, err
	}
	return ParseStatusUID(data)
}

// ParseStatusUID extracts the effective uid from a /proc/<pid>/status body.
func ParseStatusUID(data []byte) (uint32, error) {
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		f := strings.Fields(line[4:])
		if len(f) < 2 {
			break
		}
		u, err := strconv.ParseUint(f[1], 10, 32)
		if err != nil {
			return 0, err
		}
		return uint32(u), nil
	}
	return 0, fmt.Errorf("proc: no Uid line")
}

// Exe returns the executable path of pid and whether the image has since been
// unlinked/replaced (the kernel appends " (deleted)" to the link target).
func Exe(pid int) (path string, deleted bool, err error) {
	target, err := os.Readlink(filepath.Join(Root, strconv.Itoa(pid), "exe"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, ErrGone
		}
		return "", false, err
	}
	return SplitDeleted(target)
}

// SplitDeleted strips the kernel's " (deleted)" suffix from a link target.
func SplitDeleted(target string) (path string, deleted bool, err error) {
	if strings.HasSuffix(target, " (deleted)") {
		return strings.TrimSuffix(target, " (deleted)"), true, nil
	}
	return target, false, nil
}

// Cwd returns pid's working folder (/proc/<pid>/cwd), "" when it cannot be
// read, is not absolute, or was deleted.
func Cwd(pid int) string {
	target, err := os.Readlink(filepath.Join(Root, strconv.Itoa(pid), "cwd"))
	if err != nil || !filepath.IsAbs(target) || strings.HasSuffix(target, " (deleted)") {
		return ""
	}
	return target
}

// environMax bounds how much of /proc/<pid>/environ EnvVar reads.
const environMax = 1 << 20

// EnvVar returns the value of variable name in pid's environment at its
// exec (/proc/<pid>/environ), "" when it has none or cannot be read.
func EnvVar(pid int, name string) string {
	f, err := os.Open(filepath.Join(Root, strconv.Itoa(pid), "environ")) //nolint:gosec // procfs path
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, environMax))
	if err != nil {
		return ""
	}
	for _, e := range strings.Split(string(data), "\x00") {
		if v, ok := strings.CutPrefix(e, name+"="); ok {
			return v
		}
	}
	return ""
}

// Cmdline returns argv of pid (NUL-separated in /proc).
func Cmdline(pid int) []string {
	data, err := os.ReadFile(filepath.Join(Root, strconv.Itoa(pid), "cmdline")) //nolint:gosec // procfs path
	if err != nil {
		return nil
	}
	return SplitArgv(data)
}

// SplitArgv preserves empty argument values and drops the terminating NUL.
func SplitArgv(blob []byte) []string {
	if len(blob) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(blob), "\x00"), "\x00")
}

// BootID returns /proc/sys/kernel/random/boot_id, the per-boot UUID that
// prefixes every session_id (the analogue of kern.bootsessionuuid). Cached.
var BootID = sync.OnceValue(func() string {
	b, err := os.ReadFile(filepath.Join(Root, "sys/kernel/random/boot_id"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
})

// SessionID renders the wire contract's boot:pid:pidversion process tag with
// starttime standing in for pidversion. Readers treat it as opaque.
func SessionID(pid int, start uint64) string {
	return fmt.Sprintf("%s:%d:%d", BootID(), pid, start)
}

// ListPIDs enumerates the numeric entries of /proc.
func ListPIDs() []int {
	entries, err := os.ReadDir(Root)
	if err != nil {
		return nil
	}
	pids := make([]int, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}
