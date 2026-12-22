//go:build unix

package catrust

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/childproc"
)

const (
	cmdTimeout     = 60 * time.Second
	userCmdTimeout = 3 * time.Second
)

func execRun(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	res, err := childproc.Run(ctx, childproc.Cmd{Path: args[0], Args: args[1:], Combined: true})
	if err != nil {
		return &cmdError{args: args, err: err, out: strings.TrimSpace(string(res.Stdout))}
	}
	return nil
}

type cmdError struct {
	args []string
	err  error
	out  string
}

func (e *cmdError) Error() string {
	return strings.Join(e.args, " ") + ": " + e.err.Error() + ": " + e.out
}

func certutilPath() string {
	if p, err := exec.LookPath("certutil"); err == nil {
		return p
	}
	return ""
}

// nssHomes lists home directories whose NSS db should carry the CA: every
// passwd user with a real home (uid >= 1000 or root).
func nssHomes() []struct {
	home     string
	uid, gid int
} {
	var out []struct {
		home     string
		uid, gid int
	}
	data := passwdEntries()
	seen := map[int]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, uidErr := strconv.Atoi(f[2])
		gid, gidErr := strconv.Atoi(f[3])
		if uidErr != nil || gidErr != nil || uid < 0 || gid < 0 || seen[uid] {
			continue
		}
		home := f[5]
		if (uid != 0 && uid < 1000) || home == "" || home == "/" || strings.HasPrefix(home, "/nonexistent") {
			continue
		}
		if strings.HasSuffix(f[6], "/nologin") || strings.HasSuffix(f[6], "/false") {
			continue
		}
		st, err := os.Stat(p(home))
		if err != nil || !st.IsDir() {
			continue
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || int(owner.Uid) != uid || st.Mode().Perm()&0o200 == 0 {
			continue
		}
		if !filesystemWritable(p(home)) {
			continue
		}
		seen[uid] = true
		out = append(out, struct {
			home     string
			uid, gid int
		}{home, uid, gid})
	}
	return out
}

// installNSS adds the CA to each user's ~/.pki/nssdb (creating the db when
// missing, owned by the user), returning the databases updated.
func installNSS(certPEM []byte, fail func(string, error)) []string {
	return installNSSUsers(certPEM, nil, fail)
}

func installNSSUsers(certPEM []byte, only []int, fail func(string, error)) []string {
	certutil := certutilPath()
	if certutil == "" {
		return nil
	}
	tmp, err := os.CreateTemp("", "greywatch-ca-*.pem")
	if err != nil {
		return nil
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, _ = tmp.Write(certPEM)
	_ = tmp.Close()
	_ = os.Chmod(tmp.Name(), 0o644) //nolint:gosec // public certificate, read by certutil running as each user
	mods, cleanup, err := nssModuleDir()
	if err != nil {
		fail("nss", err)
		return nil
	}
	defer cleanup()

	var done []string
	for _, h := range nssHomes() {
		if only != nil && !slices.Contains(only, h.uid) {
			continue
		}
		if err := safeNSSFiles(p(h.home)); err != nil {
			fail("nss "+h.home, err)
			continue
		}
		db := filepath.Join(p(h.home), ".pki", "nssdb")
		if _, err := os.Stat(db); err != nil {
			// Home paths are user-controlled. Create directories with that user's
			// credentials too; root mkdir/chown would follow .pki symlinks.
			if err := runAs(h.uid, h.gid, p(h.home), "/bin/mkdir", "-p", "-m", "0700", "--", db); err != nil {
				fail("nss "+db, err)
				continue
			}
			if err := runAs(h.uid, h.gid, p(h.home), nssArgs(certutil, mods, db, "-N", "--empty-password")...); err != nil {
				fail("nss init "+db, err)
				continue
			}
		}
		_ = runAs(h.uid, h.gid, p(h.home), nssArgs(certutil, mods, db, "-D", "-n", NSSNickname)...) // drop stale
		if err := runAs(h.uid, h.gid, p(h.home), nssArgs(certutil, mods, db, "-A", "-n", NSSNickname, "-t", "C,,", "-i", tmp.Name())...); err != nil {
			fail("nss "+db, err)
			continue
		}
		done = append(done, db)
	}
	return done
}

func removeNSS() {
	certutil := certutilPath()
	if certutil == "" {
		return
	}
	mods, cleanup, err := nssModuleDir()
	if err != nil {
		return
	}
	defer cleanup()
	for _, h := range nssHomes() {
		if safeNSSFiles(p(h.home)) != nil {
			continue
		}
		db := filepath.Join(p(h.home), ".pki", "nssdb")
		if _, err := os.Stat(db); err == nil {
			_ = runAs(h.uid, h.gid, p(h.home), nssArgs(certutil, mods, db, "-D", "-n", NSSNickname)...)
		}
	}
}

// nssDatabasesWith lists user NSS dbs that currently hold the CA.
func nssDatabasesWith(cert *x509.Certificate) []string {
	certutil := certutilPath()
	if certutil == "" {
		return nil
	}
	mods, cleanup, err := nssModuleDir()
	if err != nil {
		return nil
	}
	defer cleanup()
	var out []string
	for _, h := range nssHomes() {
		if safeNSSFiles(p(h.home)) != nil {
			continue
		}
		db := filepath.Join(p(h.home), ".pki", "nssdb")
		if _, err := os.Stat(db); err != nil {
			continue
		}
		b, err := outputAs(h.uid, h.gid, p(h.home), nssArgs(certutil, mods, db, "-L", "-n", NSSNickname, "-a")...)
		if err != nil {
			continue
		}
		if c, perr := ParseCert(b); perr == nil && string(c.Raw) == string(cert.Raw) {
			out = append(out, db)
		}
	}
	return out
}

// runAs executes a command as uid/gid (so the NSS db stays user-owned).
func runAs(uid, gid int, home string, args ...string) error {
	_, err := outputAs(uid, gid, home, args...)
	return err
}

func outputAs(uid, gid int, home string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), userCmdTimeout)
	defer cancel()
	c := childproc.Cmd{Path: args[0], Args: args[1:], EnvSet: true,
		Env: []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + home, "LC_ALL=C"}}
	if os.Geteuid() == 0 && uid != 0 {
		c.Credential = &childproc.Credential{UID: uint32(uid), GID: uint32(gid)} //nolint:gosec // ids fit
	}
	res, err := childproc.Run(ctx, c)
	if err != nil {
		return nil, &cmdError{args: args, err: errors.Join(err, ctx.Err()), out: strings.TrimSpace(string(res.Stderr))}
	}
	return res.Stdout, nil
}

// NSS may disable full directory enumeration. Include active logind users via
// individual NSS lookups as well. Test roots never consult host accounts.
func passwdEntries() []byte {
	data, _ := os.ReadFile(p("/etc/passwd"))
	if rootFS != "/" {
		return data
	}
	lookup := func(args ...string) {
		ctx, cancel := context.WithTimeout(context.Background(), userCmdTimeout)
		defer cancel()
		res, err := childproc.Run(ctx, childproc.Cmd{Path: "getent", Args: args, EnvSet: true,
			Env: []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}})
		if out := res.Stdout; err == nil {
			data = append(data, '\n')
			data = append(data, out...)
		}
	}
	lookup("passwd")
	users, _ := os.ReadDir("/run/systemd/users")
	for _, user := range users {
		if _, err := strconv.ParseUint(user.Name(), 10, 32); err == nil {
			lookup("passwd", user.Name())
		}
	}
	return data
}

func safeNSSFiles(home string) error {
	for _, name := range []string{"cert9.db", "key4.db", "pkcs11.txt"} {
		file := filepath.Join(home, ".pki", "nssdb", name)
		st, err := os.Lstat(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("NSS file must be regular: %s", file)
		}
	}
	return nil
}

// certutil runs as
// the user but is started by the daemon, so it is an agent helper that
// enforcement does not cover. It must not load the PKCS #11 modules the
// user's pkcs11.txt names (or p11-kit's per-user modules through them).
// NSS reads pkcs11.txt from the -d folder and opens the databases at
// <-d>/<-P prefix>cert9.db and key4.db, so certutil gets -d = a root-owned
// folder with an empty pkcs11.txt (only NSS's internal module) and a -P
// prefix that leads from there to the user's database. The user's
// pkcs11.txt is never read, so no check of it can be raced.

// nssModuleDir makes the root-owned folder with the empty module list.
func nssModuleDir() (string, func(), error) {
	dir, err := os.MkdirTemp("", "greywatch-nss-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	real, err := filepath.EvalSymlinks(dir)
	if err == nil {
		err = os.WriteFile(filepath.Join(real, "pkcs11.txt"), nil, 0o444)
	}
	if err == nil {
		err = os.Chmod(real, 0o755) //nolint:gosec // certutil runs as each user and reads it
	}
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("NSS module folder: %w", err)
	}
	return real, cleanup, nil
}

// nssArgs is a certutil command on the database in db, with the module list
// of mods (nssModuleDir).
func nssArgs(certutil, mods, db string, args ...string) []string {
	prefix := strings.Repeat("../", strings.Count(mods, "/")) + strings.TrimPrefix(db, "/") + "/"
	return append([]string{certutil, args[0], "-d", "sql:" + mods, "-P", prefix}, args[1:]...)
}
