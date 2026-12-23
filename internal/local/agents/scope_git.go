package agents

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// GitFolders are the git folders outside start that git writes when it
// works in start: the repository's .git folder when start
// is below the repository's top folder, and for a linked worktree (.git is
// a file) the folder it names and the repository's common folder. Each
// commit writes the index and refs there. nil when start is in no
// repository, or its .git is inside start.
//
// It reads the file system (Lstat of each parent's .git, then at most two
// small regular files), not following symlinks to them; the gitdir and
// commondir paths have their symlinks resolved (they name folders, not
// files to read). A gitdir or commondir that git would not write (not
// under a .git folder's worktrees or modules) is ignored: the session can
// write its own .git file. A start folder on a network mount that hangs
// blocks it like any stat would (the store caches the answer per start
// folder for a minute).
func GitFolders(start string) []string {
	return gitFolders(start)
}

func gitFolders(start string) []string {
	if start == "" || !filepath.IsAbs(start) {
		return nil
	}
	dir := filepath.Clean(start)
	for range 128 {
		g := filepath.Join(dir, ".git")
		fi, err := os.Lstat(g)
		if err == nil {
			switch {
			case fi.IsDir():
				if dir == filepath.Clean(start) {
					return nil // inside the start folder
				}
				return []string{g}
			case fi.Mode().IsRegular():
				line, ok := readSmall(g, "gitdir:")
				if !ok {
					return nil
				}
				gitdir := realPath(relTo(dir, line))
				if !linkedGitDir(gitdir) || under(start, gitdir) {
					return nil
				}
				out := []string{gitdir}
				if c, ok := readSmall(filepath.Join(gitdir, "commondir"), ""); ok {
					if common := realPath(relTo(gitdir, c)); commonGitDir(common, gitdir) && !under(start, common) {
						out = append(out, common)
					}
				}
				return out
			}
			return nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
	return nil
}

// linkedGitDir reports whether a .git file's gitdir has the form git
// writes: a linked worktree's "<repo>/.git/worktrees/<name>", or a
// submodule's "<super>/.git/modules/<name>…". The .git file is in the
// start folder, so the session itself can write it: any other gitdir
// ("/", a home folder) would put that folder in the scope and hide every
// change below it.
func linkedGitDir(gitdir string) bool {
	seg := strings.Split(filepath.ToSlash(gitdir), "/")
	n := len(seg)
	if n >= 3 && strings.EqualFold(seg[n-3], ".git") && strings.EqualFold(seg[n-2], "worktrees") && seg[n-1] != "" {
		return true
	}
	return inModules(seg)
}

// commonGitDir reports whether a linked gitdir's commondir is a git
// folder that holds it: "<repo>/.git", or a submodule's
// "<super>/.git/modules/<name>…".
func commonGitDir(common, gitdir string) bool {
	if common == gitdir || !under(gitdir, common) {
		return false
	}
	seg := strings.Split(filepath.ToSlash(common), "/")
	return strings.EqualFold(seg[len(seg)-1], ".git") || inModules(seg)
}

// inModules reports whether seg (a path's parts) has ".git/modules/<name>".
func inModules(seg []string) bool {
	for i := 0; i+2 < len(seg); i++ {
		if strings.EqualFold(seg[i], ".git") && strings.EqualFold(seg[i+1], "modules") && seg[i+2] != "" {
			return true
		}
	}
	return false
}

// under reports whether p is dir or below it (both clean and absolute).
func under(p, dir string) bool {
	r, err := filepath.Rel(dir, filepath.Clean(p))
	return err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))
}

// realPath is p with its symlinks resolved, as the file events name the
// files git writes there (p as is when it cannot be resolved). The forms
// are checked on the result, so a symlink cannot turn a worktree path into
// a wide folder.
func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

// relTo is p cleaned, relative to dir when not absolute.
func relTo(dir, p string) string {
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	return filepath.Clean(p)
}

// readSmall reads the first line of a small regular file (not a symlink, a
// FIFO or a device) and returns what follows prefix, trimmed.
func readSmall(name, prefix string) (string, bool) {
	fi, err := os.Lstat(name)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return "", false
	}
	// O_NONBLOCK: a FIFO swapped in after the Lstat does not block the open.
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return "", false
	}
	line, _, _ := strings.Cut(string(b), "\n")
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	v, ok := strings.CutPrefix(line, prefix)
	v = strings.TrimSpace(v)
	return v, ok && v != ""
}
