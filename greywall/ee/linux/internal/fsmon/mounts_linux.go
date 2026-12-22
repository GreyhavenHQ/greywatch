package fsmon

import (
	"bufio"
	"os"
	"strings"
)

// pseudoFS are filesystem types that never hold user files.
var pseudoFS = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "mqueue": true, "debugfs": true,
	"tracefs": true, "securityfs": true, "pstore": true, "bpf": true, "autofs": true, "binfmt_misc": true,
	"configfs": true, "fusectl": true, "hugetlbfs": true, "rpc_pipefs": true, "nsfs": true, "efivarfs": true,
	"cgroup": true, "cgroup2": true, "selinuxfs": true, "squashfs": true, "iso9660": true, "ramfs": false,
}

// skipPrefixes are mount points under which nothing is watched.
var skipPrefixes = []string{"/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/var/lib/containers"}

// discoverRoots returns one mount point per real filesystem (superblock), so
// each FAN_MARK_FILESYSTEM mark covers a distinct fs and bind mounts are not
// double-marked. Reads /proc/self/mountinfo.
func discoverRoots() []string {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return []string{"/"}
	}
	defer func() { _ = f.Close() }()
	seen := map[string]bool{} // major:minor
	var roots []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		// id parent major:minor root mountpoint options ... - fstype source superopts
		if len(fields) < 10 {
			continue
		}
		sep := -1
		for i, fld := range fields {
			if fld == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+1 >= len(fields) {
			continue
		}
		devID, mountPoint, fstype := fields[2], unescape(fields[4]), fields[sep+1]
		if pseudoFS[fstype] {
			continue
		}
		if skip(mountPoint) || seen[devID] {
			continue
		}
		seen[devID] = true
		roots = append(roots, mountPoint)
	}
	if len(roots) == 0 {
		roots = []string{"/"}
	}
	return roots
}

func skip(mp string) bool {
	for _, p := range skipPrefixes {
		if mp == p || strings.HasPrefix(mp, p+"/") {
			return true
		}
	}
	return false
}

// unescape decodes the \ooo escapes mountinfo uses for spaces etc.
func unescape(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			var v byte
			for j := 1; j <= 3; j++ {
				v = v*8 + (s[i+j] - '0')
			}
			b.WriteByte(v)
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
