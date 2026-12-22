//go:build !linux

package api

// callerReach: only the Linux daemon serves other users as root (macOS
// runs the API as the user).
func (s *Server) callerReach() func(string) bool { return nil }
