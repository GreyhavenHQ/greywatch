package profile

import "github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"

// KernelChain is one file rule chain in the form a kernel matcher takes
// (the Linux BPF LSM): the rules in chain order, with home
// expanded (and lowercased with FoldCase), each rule's exceptions, and
// whether each rule's deny blocks (Block) or is reported only (Watch).
// A rule index is the RuleIndex of FsClassFor's decision, so a kernel
// decision has the same rule ref (FsRuleRef).
type KernelChain struct {
	Rules  []engine.FsAccessRule
	Except [][]engine.MatchRule
	Block  []bool
}

// KernelChains returns the profiles' chains in force (Watch or Block), by
// profile id, and the all-programs chain (nil: none). They decide as
// FsClassFor does: the profile's chain for a process of that profile, the
// all-programs chain for every process, the stronger of the two.
func (l *Layer) KernelChains() (map[string]KernelChain, *KernelChain) {
	out := map[string]KernelChain{}
	for id, p := range l.profiles {
		if !p.fsRules || p.fs == nil || len(p.fs.rules) == 0 {
			continue
		}
		out[id] = kernelChain(p.fs, func(int) bool { return p.fsEnforce })
	}
	if l.all == nil || len(l.all.rules) == 0 {
		return out, nil
	}
	all := kernelChain(l.all, func(i int) bool { return l.all.enforce[i] })
	return out, &all
}

func kernelChain(c *fsChain, block func(int) bool) KernelChain {
	k := KernelChain{
		Rules:  make([]engine.FsAccessRule, len(c.rules)),
		Except: make([][]engine.MatchRule, len(c.rules)),
		Block:  make([]bool, len(c.rules)),
	}
	for i, r := range c.rules {
		k.Rules[i] = engine.FsAccessRule{Action: r.Action, Paths: append([]string(nil), r.Paths...), Ops: append([]string(nil), r.Ops...)}
		k.Except[i] = append([]engine.MatchRule(nil), c.except[i]...)
		k.Block[i] = r.Action == engine.ActionDeny && block(i)
	}
	return k
}
