//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/childproc"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/keylogctl"
)

// The key-log tier on
// Linux: the platform side of keylogctl. Per user whose switch is on: the
// key file ~/.greywatch/keylog.txt (0600, the user's) and the session
// variables (SSLKEYLOGFILE, NODE_OPTIONS --tls-keylog) in
// ~/.config/environment.d; keylogctl runs the collector that decrypts the
// flows netcap records into the user's store.
//
// The daemon is root and works in a folder the user controls, so every file
// under the home is opened with openat2 (no symlinks, nothing outside the
// home), checked (regular, one link, the user's) and changed through the
// open descriptor: a planted link must not make root read, empty or write
// another file.

const (
	keylogDirName  = ".greywatch"
	keylogFileName = "keylog.txt"
	keylogEnvDir   = ".config/environment.d"
	keylogEnvFile  = "90-greywatch-keylog.conf"
)

// account is what the key log needs of a user.
type account struct {
	uid, gid uint32
	name     string
	home     string
}

func lookupAccount(uid uint32) (account, error) {
	id := strconv.FormatUint(uint64(uid), 10)
	name, gidStr, home := "", "", ""
	if u, err := user.LookupId(id); err == nil {
		name, gidStr, home = u.Username, u.Gid, u.HomeDir
	} else {
		// The static build's os/user reads only /etc/passwd: find a
		// directory-service user (sssd, LDAP, systemd-homed) through NSS.
		var gerr error
		if name, gidStr, home, gerr = getentAccount(id); gerr != nil {
			return account{}, fmt.Errorf("%w; %w", err, gerr)
		}
	}
	gid, err := strconv.ParseUint(gidStr, 10, 32)
	if err != nil {
		return account{}, fmt.Errorf("gid %q: %w", gidStr, err)
	}
	if !filepath.IsAbs(home) {
		return account{}, fmt.Errorf("home %q is not absolute", home)
	}
	return account{uid: uid, gid: uint32(gid), name: name, home: home}, nil
}

// getentAccount reads the user name, gid and home of uid id from NSS
// (getentEntry). The name goes into `systemctl -M <name>@`, so it must not
// hold '@', '/' or spaces.
func getentAccount(id string) (name, gid, home string, err error) {
	f, err := getentEntry(id)
	if err != nil {
		return "", "", "", err
	}
	if f[0] == "" || strings.ContainsAny(f[0], "/@ \t\n") {
		return "", "", "", errors.New("getent passwd " + id + ": unexpected user name")
	}
	return f[0], f[3], f[5], nil
}

// keylogFiles is the Linux key file and session variables
// (keylogctl.Files).
type keylogFiles struct{}

var _ keylogctl.Files = keylogFiles{}

func (keylogFiles) Ensure(uid uint32) (string, error) {
	a, err := lookupAccount(uid)
	if err != nil {
		return "", err
	}
	return ensureKeyFile(a)
}

func (keylogFiles) Open(uid uint32) (*os.File, error) {
	a, err := lookupAccount(uid)
	if err != nil {
		return nil, err
	}
	return openKeyFile(a)
}

func (keylogFiles) Remove(uid uint32) error {
	a, err := lookupAccount(uid)
	if err != nil {
		return err
	}
	return removeKeyFile(a)
}

// SetEnv and ClearEnv report a change every time: nothing on Linux needs
// to know (systemctl set-environment reaches the user's manager directly).
func (keylogFiles) SetEnv(uid uint32, path string) (bool, error) {
	a, err := lookupAccount(uid)
	if err != nil {
		return false, err
	}
	return true, writeKeylogEnv(a, path)
}

func (keylogFiles) ClearEnv(uid uint32) (bool, error) {
	a, err := lookupAccount(uid)
	if err != nil {
		return false, err
	}
	return true, removeKeylogEnv(a)
}

// removeAllKeylogs removes the key file and session variables of every user
// with a store folder (uninstall).
func removeAllKeylogs(base string) error {
	entries, err := os.ReadDir(base)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var first error
	for _, e := range entries {
		uid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil || !e.IsDir() {
			continue
		}
		a, err := lookupAccount(uint32(uid))
		if err != nil {
			continue // the user is gone, and their home with them
		}
		for _, err := range []error{removeKeylogEnv(a), removeKeyFile(a)} {
			if err != nil && first == nil {
				first = fmt.Errorf("uid %d: %w", uid, err)
			}
		}
	}
	return first
}

// --- files under the user's home --------------------------------------------

const beneath = unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_BENEATH

func openBeneath(dirfd int, rel string, flags int, mode uint32) (int, error) {
	return unix.Openat2(dirfd, rel, &unix.OpenHow{
		Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW), Mode: uint64(mode), Resolve: beneath, //nolint:gosec // flag bits
	})
}

// openHome opens the user's home folder, which must be the user's.
func openHome(a account) (int, error) {
	fd, err := unix.Open(a.home, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("home %s: %w", a.home, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != a.uid {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("home %s is not owned by uid %d", a.home, a.uid)
	}
	return fd, nil
}

// userDir opens (creating as needed) the folder rel under the home, each
// part the user's (a part the daemon just created is given to the user).
func userDir(a account, rel string, mode uint32) (int, error) {
	fd, err := openHome(a)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(rel, "/") {
		err := unix.Mkdirat(fd, part, mode)
		if err != nil && !errors.Is(err, unix.EEXIST) {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("mkdir %s: %w", part, err)
		}
		created := err == nil
		next, err := openBeneath(fd, part, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, fmt.Errorf("open %s: %w", part, err)
		}
		fd = next
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("%s is not a folder", part)
		}
		// Chown only what this call made: a root-owned folder the user
		// moved here must not become theirs.
		switch {
		case st.Uid == a.uid:
		case created && st.Uid == 0:
			if err := unix.Fchown(fd, int(a.uid), int(a.gid)); err != nil {
				_ = unix.Close(fd)
				return -1, err
			}
		default:
			_ = unix.Close(fd)
			return -1, fmt.Errorf("%s is owned by uid %d", part, st.Uid)
		}
	}
	return fd, nil
}

// userFile opens (creating if create) name in dirfd read-write for the
// user: a regular file with one link, the user's (one the daemon just
// created is given to the user, with mode).
func userFile(a account, dirfd int, name string, create bool, mode uint32) (*os.File, error) {
	flags := unix.O_RDWR | unix.O_NONBLOCK
	fd, created := -1, false
	if create {
		// Create exclusively, so "root-owned" below means "ours": a file
		// the user moved here is never given to them. openat2
		// takes a mode only with O_CREAT.
		var err error
		fd, err = openBeneath(dirfd, name, flags|unix.O_CREAT|unix.O_EXCL, mode)
		switch {
		case err == nil:
			created = true
		case !errors.Is(err, unix.EEXIST):
			return nil, err
		}
	}
	if fd < 0 {
		var err error
		if fd, err = openBeneath(dirfd, name, flags, 0); err != nil {
			return nil, err
		}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%s is not a plain file", name)
	}
	switch {
	case st.Uid == a.uid:
	case st.Uid == 0 && created:
		if err := unix.Fchown(fd, int(a.uid), int(a.gid)); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
	default:
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%s is owned by uid %d", name, st.Uid)
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// ensureKeyFile creates ~/.greywatch/keylog.txt (0600, the user's) and
// returns its path.
func ensureKeyFile(a account) (string, error) {
	dfd, err := userDir(a, keylogDirName, 0o700)
	if err != nil {
		return "", err
	}
	defer func() { _ = unix.Close(dfd) }()
	if err := unix.Fchmod(dfd, 0o700); err != nil {
		return "", err
	}
	f, err := userFile(a, dfd, keylogFileName, true, 0o600)
	if err != nil {
		return "", err
	}
	_ = f.Close()
	return filepath.Join(a.home, keylogDirName, keylogFileName), nil
}

// openKeyFile opens the existing key file for the collector.
func openKeyFile(a account) (*os.File, error) {
	hfd, err := openHome(a)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(hfd) }()
	return userFile(a, hfd, keylogDirName+"/"+keylogFileName, false, 0o600)
}

// unlinkBeneath removes rel under the home without following links; a
// missing file is not an error.
func unlinkBeneath(a account, dir, name string) error {
	hfd, err := openHome(a)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(hfd) }()
	dfd, err := openBeneath(hfd, dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dfd) }()
	if err := unix.Unlinkat(dfd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

func removeKeyFile(a account) error { return unlinkBeneath(a, keylogDirName, keylogFileName) }

// --- session variables -------------------------------------------------------

// nodeOptions is our NODE_OPTIONS value; "" when the path has whitespace
// (Node splits NODE_OPTIONS on it).
func nodeOptions(path string) string {
	if strings.ContainsFunc(path, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' }) {
		return ""
	}
	return "--tls-keylog=" + path
}

// keylogEnv is the environment.d file: SSLKEYLOGFILE, and --tls-keylog
// added to any NODE_OPTIONS the user already sets.
func keylogEnv(path string) string {
	s := "# Greywatch key log (Settings). Removed when it is turned off.\nSSLKEYLOGFILE=" + path + "\n"
	if o := nodeOptions(path); o != "" {
		s += "NODE_OPTIONS=${NODE_OPTIONS:+$NODE_OPTIONS }" + o + "\n"
	}
	return s
}

// writeKeylogEnv sets the session variables: the environment.d file (new
// logins) and the user's running systemd manager (services and apps it
// starts from now on). Open terminals and running apps keep their old
// environment until the next login.
func writeKeylogEnv(a account, path string) error {
	dfd, err := userDir(a, keylogEnvDir, 0o755)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dfd) }()
	f, err := userFile(a, dfd, keylogEnvFile, true, 0o644)
	if err != nil {
		return err
	}
	content := keylogEnv(path)
	if err := f.Truncate(0); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.WriteAt([]byte(content), 0); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	vars := []string{"SSLKEYLOGFILE=" + path}
	if o := nodeOptions(path); o != "" {
		if cur, ok := managerEnv(a)["NODE_OPTIONS"]; !ok || cur == o {
			vars = append(vars, "NODE_OPTIONS="+o)
		}
	}
	return userSystemctl(a, append([]string{"set-environment"}, vars...)...)
}

// removeKeylogEnv removes the environment.d file and unsets the variables
// in the user's running manager when they hold exactly our values.
func removeKeylogEnv(a account) error {
	err := unlinkBeneath(a, keylogEnvDir, keylogEnvFile)
	path := filepath.Join(a.home, keylogDirName, keylogFileName)
	env := managerEnv(a)
	var names []string
	if env["SSLKEYLOGFILE"] == path {
		names = append(names, "SSLKEYLOGFILE")
	}
	if o := nodeOptions(path); o != "" && env["NODE_OPTIONS"] == o {
		names = append(names, "NODE_OPTIONS")
	}
	if len(names) > 0 {
		if uerr := userSystemctl(a, append([]string{"unset-environment"}, names...)...); err == nil {
			err = uerr
		}
	}
	return err
}

// userSystemctl runs systemctl against the user's manager; a user with no
// running manager (not logged in) is not an error.
func userSystemctl(a account, args ...string) error {
	if !managerRunning(a) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := childproc.CombinedOutput(ctx, "systemctl", append([]string{"--user", "-M", a.name + "@"}, args...)...) // user name from passwd
	if err != nil {
		return fmt.Errorf("systemctl --user %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

// managerRunning: the user's systemd manager has its runtime folder.
func managerRunning(a account) bool {
	_, err := os.Stat(fmt.Sprintf("/run/user/%d/systemd/private", a.uid))
	return err == nil
}

// managerEnv is the user's running manager's environment (empty when none).
func managerEnv(a account) map[string]string {
	env := map[string]string{}
	if !managerRunning(a) {
		return env
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := childproc.Output(ctx, "systemctl", "--user", "-M", a.name+"@", "show-environment") // user name from passwd
	if err != nil {
		return env
	}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			env[k] = v
		}
	}
	return env
}
