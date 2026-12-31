package agents

import (
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// Agent services: some agents run their work in a shared background
// process, and the program the user starts is only its screen. Codex's
// plain `codex` talks on a Unix socket to `codex app-server
// --managed-daemon`, which makes the model requests for every open CLI. The
// service is not in the CLI's process tree, so the store links the
// service's conversations to the CLI process by time (store: clientLink).

// IsService reports whether p, a process of agent id, is the agent's shared
// background service: one of its arguments matches a service pattern.
func (s *Set) IsService(id string, p procinfo.Info) bool {
	d := s.def(id)
	if d == nil || len(d.service) == 0 || len(p.Args) < 2 {
		return false
	}
	for _, a := range p.Args[1:] {
		for _, pat := range d.service {
			if glob(pat, a) {
				return true
			}
		}
	}
	return false
}

// HasService reports whether agent id has a background service.
func (s *Set) HasService(id string) bool {
	d := s.def(id)
	return d != nil && len(d.service) > 0
}

// ThreadTime returns the creation time (unix ms) in a conversation id that
// is a UUID version 7 (RFC 9562: its first 48 bits are the time). ok is
// false for any other id. Codex's thread id, which is its conversation id,
// is such a UUID.
func ThreadTime(id string) (ms int64, ok bool) {
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return 0, false
	}
	if id[14] != '7' || !strings.ContainsRune("89abAB", rune(id[19])) {
		return 0, false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
		case c >= '0' && c <= '9':
			if i < 13 {
				ms = ms<<4 | int64(c-'0')
			}
		case c >= 'a' && c <= 'f':
			if i < 13 {
				ms = ms<<4 | int64(c-'a'+10)
			}
		case c >= 'A' && c <= 'F':
			if i < 13 {
				ms = ms<<4 | int64(c-'A'+10)
			}
		default:
			return 0, false
		}
	}
	return ms, ms > 0
}
