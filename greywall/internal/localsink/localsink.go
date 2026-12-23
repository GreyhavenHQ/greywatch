// Package localsink is the capture sink of a host service that keeps a local
// store per user (greywatchd on Linux). Every frame tagged with an owner goes to that user's store.
package localsink

import (
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/host"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

func (s *Sink) owner(t *endpointwire.LocalTag) *host.User {
	if t == nil || t.UID == 0 || s.Users == nil {
		return nil
	}
	return s.Users.Get(t.UID)
}

// Proc stores a process identity for its owner, by Info.UID
// as the frames' LocalTag.UID (root and users out of scope: no store).
func (s *Sink) Proc(p procinfo.Info) {
	if p.UID == 0 || s.Users == nil {
		return
	}
	if u := s.Users.Get(p.UID); u != nil {
		u.Writer.Proc(p)
	}
}
