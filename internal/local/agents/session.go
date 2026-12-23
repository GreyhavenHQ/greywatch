package agents

import (
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// What a session counts: the commands the agent ran for the
// user, and the files it changed outside its own state.

// IsCommand reports whether p, a process of agent id's tree, is a command
// the agent ran for the user. byAgent: p's parent is the agent process.
func (s *Set) IsCommand(id string, p procinfo.Info, byAgent bool) bool {
	d := s.def(id)
	if d != nil && len(d.Commands) > 0 {
		for _, a := range p.Args {
			for _, pat := range d.Commands {
				if glob(pat, a) {
					return true
				}
			}
		}
		return false
	}
	return byAgent && shellCommand(p)
}

// HasCommands reports whether agent id has its own command patterns (else
// only shells the agent process started can be commands).
func (s *Set) HasCommands(id string) bool {
	d := s.def(id)
	return d != nil && len(d.Commands) > 0
}

// shellCommand: a shell run with a command string (sh -c, bash -lc and the
// other shells' forms).
func shellCommand(p procinfo.Info) bool {
	name := strings.ToLower(base(p.Path))
	if name == "" && len(p.Args) > 0 {
		name = strings.ToLower(base(p.Args[0]))
	}
	if len(p.Args) < 2 {
		return false
	}
	switch name {
	case "sh", "bash", "zsh", "dash", "ksh", "fish":
		for _, a := range p.Args[1:] {
			if len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.Contains(a, "c") {
				return true
			}
		}
	case "pwsh":
		for _, a := range p.Args[1:] {
			if strings.EqualFold(a, "-command") || strings.EqualFold(a, "-c") {
				return true
			}
		}
	}
	return false
}

// IsOwnPath reports whether path is agent id's own state.
func (s *Set) IsOwnPath(id, path string) bool {
	if s == nil {
		return false
	}
	o, ok := s.own[id]
	if !ok {
		return false
	}
	x := path
	return matchAny(o.posix, x)
}

// IgnoredChange reports a change that is no change to the user's files:
// devices (/dev/null, terminals).
func IgnoredChange(path string) bool {
	return strings.HasPrefix(path, "/dev/")
}

func (s *Set) def(id string) *Def {
	if s == nil {
		return nil
	}
	for i := range s.defs {
		if s.defs[i].ID == id {
			return &s.defs[i]
		}
	}
	return nil
}
