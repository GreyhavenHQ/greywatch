package localsink

import (
	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/host"
)

// Sink stores each frame for its owner.
type Sink struct {
	Users *host.Users
}

// NetEvent stores the frame for its owner.
func (s *Sink) NetEvent(f endpointwire.NetEventFrame) {
	if u := s.owner(f.Local); u != nil {
		u.Writer.Net(f)
	}
}

// HTTPTxn stores the frame for its owner.
func (s *Sink) HTTPTxn(f endpointwire.HTTPTxnFrame) {
	if u := s.owner(f.Local); u != nil {
		u.Writer.HTTP(f)
	}
}

// FsEvent stores the frame for its owner.
func (s *Sink) FsEvent(f endpointwire.FsEventFrame) {
	if u := s.owner(f.Local); u != nil {
		u.Writer.Fs(f)
	}
}
