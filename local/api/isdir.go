package api

import "os"

// isDir reports whether p is a folder (the checks warn on a delete or
// rename deny over one), as far as the caller may know.
//
// The rules checks ask it about the literal paths of the caller's rules,
// in the API's own process. On Linux that is greywatchd, root for every
// user: a stat there told a user whether a folder exists in another
// user's home, through the "subtree_changes" warning of a preview or save.
// So when the process is more privileged than the
// caller, the path is resolved as the caller would resolve it, one name at
// a time, and counts only when the caller may search every folder on the
// way, links included (callerReach). Where the mode bits cannot tell (a
// POSIX ACL, groups that cannot be looked up) the answer is "not a
// folder": no warning, nothing told. Other ways to deny access (NFSv4 or
// SELinux rules) are not read.
// macOS runs the API in the user's own host app.
func (s *Server) isDir(p string) bool {
	if reach := s.callerReach(); reach != nil {
		return reach(p)
	}
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}
