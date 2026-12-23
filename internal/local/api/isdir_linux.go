package api

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// callerReach returns, when this process is root and the caller
// (Config.UID) is not, isDir as the caller would see it: p is a folder the
// caller can reach. nil when no check is needed.
func (s *Server) callerReach() func(string) bool {
	if os.Geteuid() != 0 || s.cfg.UID == 0 {
		return nil
	}
	c := callerCreds(s.cfg.UID)
	return c.reachDir
}

// creds are the caller's uid and groups; gids nil when they are not known.
type creds struct {
	uid  uint32
	gids map[uint32]bool
}

// callerCreds looks up uid's groups. The daemon is built without cgo, so
// os/user reads only /etc/passwd and /etc/group: a user from a directory
// service (LDAP, SSSD) is not found, and its groups stay unknown (nil).
func callerCreds(uid uint32) creds {
	c := creds{uid: uid}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return c
	}
	ids, err := u.GroupIds()
	if err != nil {
		return c
	}
	gids := map[uint32]bool{}
	for _, g := range append(ids, u.Gid) {
		n, err := strconv.ParseUint(g, 10, 32)
		if err != nil {
			return c
		}
		gids[uint32(n)] = true
	}
	c.gids = gids
	return c
}

// maxLinks bounds the links followed in one path (the kernel's limit).
const maxLinks = 40

// reachDir reports whether p is a folder the caller can reach. It resolves
// p one name at a time, as the kernel does: the caller must be able to
// search a folder before the next name is looked up in it, and a link is
// followed from the folder it sits in. Resolving the whole path first and
// checking the folders above the result skipped the private folder a link
// sits in: a link in bob's 0700 home to a shared folder answered "folder"
// to alice, an absent name "not a folder".
func (c creds) reachDir(p string) bool {
	if !filepath.IsAbs(p) {
		return false
	}
	rest := pathNames(p)
	cur, links := "/", 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		if !c.search(cur) {
			return false
		}
		switch name {
		case ".":
			continue
		case "..":
			cur = filepath.Dir(cur) // cur is resolved: its parent is the real one
			continue
		}
		next := filepath.Join(cur, name)
		fi, err := os.Lstat(next)
		if err != nil {
			return false
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if links++; links > maxLinks {
				return false
			}
			t, err := os.Readlink(next)
			if err != nil || t == "" {
				return false
			}
			if filepath.IsAbs(t) {
				cur = "/"
			}
			rest = append(pathNames(t), rest...)
			continue
		}
		if !fi.IsDir() {
			return false // a file is no folder, and has nothing below it
		}
		cur = next
	}
	return true
}

// pathNames are p's names, without empty ones.
func pathNames(p string) []string {
	var out []string
	for _, n := range strings.Split(p, "/") {
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

// search reports whether the caller may search folder d, by its mode
// bits. Where the bits cannot tell, the answer is no (no warning, nothing
// told):
//   - a POSIX ACL can deny a named user or group what the bits allow (the
//     group bits are then its mask), so a folder with one is closed to
//     anyone but its owner;
//   - with the groups unknown, a folder of another owner is open only
//     when its group and other bits both allow it.
func (c creds) search(d string) bool {
	var st syscall.Stat_t
	if err := syscall.Stat(d, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return false
	}
	if st.Uid == c.uid {
		return st.Mode&0o100 != 0 // the owner's bits; an ACL does not change them
	}
	if hasACL(d) {
		return false
	}
	g, o := st.Mode&0o010 != 0, st.Mode&0o001 != 0
	switch {
	case c.gids == nil:
		return g && o
	case c.gids[st.Gid]:
		return g
	}
	return o
}

// hasACL reports whether folder d has an access ACL (any error but "none"
// counts as one).
func hasACL(d string) bool {
	n, err := syscall.Getxattr(d, "system.posix_acl_access", nil)
	if err != nil {
		return !errors.Is(err, syscall.ENODATA) && !errors.Is(err, syscall.EOPNOTSUPP)
	}
	return n > 0
}
