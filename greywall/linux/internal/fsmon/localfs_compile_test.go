package fsmon

import (
	"path"
	"strings"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/profile"
)

const localTestHome = "/home/u"

func localTestLayer(t *testing.T, src string) *profile.Layer {
	t.Helper()
	f, err := profile.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	l, err := profile.Compile(f, profile.Options{Home: localTestHome})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// The layers of the consistency test: presets, custom rules with
// exceptions by path and by package, Block and Watch, both chains.
var localTestLayers = map[string]string{
	"all block": `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["secrets","env_history"],
		"fs_rules":[
			{"action":"allow","paths":["~/.ssh/shared_*"],"ops":["read"]},
			{"action":"deny","paths":["~/work/**/*.pem"],"ops":["read","write"],"except":[{"path":"/usr/bin/openssl"},{"signing_id":"deb:certtool"}]},
			{"action":"deny","paths":["/**/id_*"],"ops":["read"]}]}}`,
	"all three": `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["secrets","env_history","persistence"]}}`,
	"all watch": `{"version":1,"all_programs":{"fs_enforcement_mode":"shadow","fs_presets":["secrets"],
		"fs_rules":[{"action":"deny","paths":["~/notes"],"ops":["read","delete"]}]}}`,
	"profiles": `{"version":1,
		"profiles":[
			{"id":"agent","rules":[{"path":"/opt/agent/bin/agent"}],"fs_enforcement_mode":"enforce","fs_presets":["secrets"],
				"fs_rules":[{"action":"deny","paths":["~/private"]},{"action":"allow","paths":["~/.aws/config"],"ops":["read"]}]},
			{"id":"watcher","rules":[{"path":"/opt/w/w"}],"fs_enforcement_mode":"shadow",
				"fs_rules":[{"action":"deny","paths":["~/projects/*/secret.txt"],"ops":["read"]}]}],
		"all_programs":{"fs_enforcement_mode":"enforce","fs_rules":[{"action":"deny","paths":["~/vault/**"],"ops":["read"]}]}}`,
}

var localTestIDs = []engine.Identity{
	{Path: "/usr/bin/cat"},
	{Path: "/usr/bin/ssh"},
	{Path: "/usr/bin/ssh-keygen", SigningID: "deb:openssh-client"},
	{Path: "/usr/lib/git-core/git-remote-https"},
	{Path: "/usr/bin/gpg"},
	{Path: "/usr/bin/openssl"},
	{Path: "/opt/x/certtool", SigningID: "deb:certtool"},
	{Path: "/usr/bin/less"},
	{Path: "/opt/agent/bin/agent"},
	{Path: "/tmp/ssh"},
}

var localTestPaths = []string{
	"/home/u/.ssh/id_ed25519", "/home/u/.ssh/id_ed25519.pub", "/home/u/.ssh/config", "/home/u/.ssh/known_hosts",
	"/home/u/.ssh/shared_key", "/home/u/.ssh", "/home/u/.gnupg/private-keys-v1.d/k.key", "/home/u/.aws/credentials",
	"/home/u/.aws/config", "/home/u/.config/gh/hosts.yml", "/home/u/.netrc", "/home/u/.git-credentials",
	"/home/u/.config/google-chrome/Default/Login Data", "/home/u/.mozilla/firefox/a.default/logins.json",
	"/home/u/db/pw.kdbx", "/tmp/pw.kdbx", "/home/u/.bash_history", "/home/u/.zsh_history", "/home/u/proj/.env",
	"/home/u/work/a/b/c.pem", "/home/u/work/c.pem", "/home/u/work/c.txt", "/home/u/notes", "/home/u/notes/a.md",
	"/home/u/private/x", "/home/u/projects/p/secret.txt", "/home/u/projects/p/q/secret.txt", "/home/u/vault/a/b",
	"/home/u/vault", "/home/u/src/id_x", "/etc/passwd", "/home/u/readme.txt", "/home/u/.claude/.credentials.json",
	"/home/u/.kube/config", "/home/u/.docker/config.json", "/home/u/é/id_ü", "/",
}

func localVerdict(d profile.FsRuleDecision) uint8 {
	switch {
	case d.Block:
		return localBlock
	case d.Result == engine.ResultWouldDeny:
		return localWatch
	case d.Result == engine.ResultAllow:
		return localAllow
	}
	return localNone
}

// The compiled policy decides every case as Layer.FsClassFor (the rule
// outcome the daemon reports), and the prefilter passes every path a deny
// rule decides.
func TestLocalPolicyMatchesLayer(t *testing.T) {
	// The fake file system: the test paths and every folder above them.
	existing := map[string]bool{"/etc/ssh": true, "/etc/cron.d": true}
	for _, p := range localTestPaths {
		for d := p; ; d = path.Dir(d) {
			existing[d] = true
			if d == "/" {
				break
			}
		}
	}
	fs := localFS{
		exists: func(p string) bool { return existing[p] },
		glob: func(pat string) []string {
			var out []string
			for p := range existing {
				if ok, _ := path.Match(pat, p); ok {
					out = append(out, p)
				}
			}
			return out
		},
	}
	for name, src := range localTestLayers {
		t.Run(name, func(t *testing.T) {
			l := localTestLayer(t, src)
			profiles, all := l.KernelChains()
			p, err := compileLocalPolicy(profiles, all)
			if err != nil {
				t.Fatal(err)
			}
			var chains []profile.KernelChain
			for _, c := range profiles {
				chains = append(chains, c)
			}
			if all != nil {
				chains = append(chains, *all)
			}
			pre := p.prefilter(chains, localTestHome, fs)
			lps := []string{""}
			for id := range profiles {
				lps = append(lps, id)
			}
			n := 0
			for _, lp := range lps {
				for _, id := range localTestIDs {
					slow := p.slowBits(id)
					for _, fp := range localTestPaths {
						for c, class := range fsClasses {
							want := l.FsClassFor(lp, id, fp, class)
							v, rule, chainAll := p.decide(lp, id.Path, slow, fp, c)
							wv := localVerdict(want)
							if v != wv || (v != localNone && (rule != want.RuleIndex || chainAll != (want.Chain == profile.ChainAll))) {
								t.Errorf("profile %q %s %s %s: kernel %d rule %d all %v; layer %+v", lp, id.Path, class, fp, v, rule, chainAll, want)
							}
							if (v == localWatch || v == localBlock) && !pre.passes(fp, c) {
								t.Errorf("prefilter hides %s %s (verdict %d)", class, fp, v)
							}
							n++
						}
					}
				}
			}
			t.Logf("%d cases, %d exception lists (slow %b), groups all %d, anchors %v names %d prefixes %v suffixes %v always %b",
				n, len(p.excepts), p.slow, groupsOf(p.all), pre.anchors, len(pre.names), pre.prefixes, pre.suffixes, pre.always)
		})
	}
}

// Path exceptions are decided by the executable automaton exactly as
// engine.MatchRule matches them.
func TestLocalExceptAutomaton(t *testing.T) {
	globs := []string{"/usr/bin/{ssh,ssh-agent}", "/usr/lib/openssh/*", "/opt/az/**", "/usr/bin/pinentry*", "/usr/lib/postgresql/*/bin/*"}
	exe, err := compileSetAutomaton([][]string{globs}, [][]int{{0}}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"/usr/bin/ssh", "/usr/bin/ssh-agent", "/usr/bin/sshd", "/usr/bin/ssh/x", "/usr/lib/openssh/ssh-keysign",
		"/usr/lib/openssh/a/b", "/opt/az", "/opt/az/bin/python3", "/opt/azx", "/usr/bin/pinentry-curses",
		"/usr/lib/postgresql/16/bin/psql", "/usr/lib/postgresql/16/lib/x", "/usr/bin/cat",
	} {
		want := false
		for _, g := range globs {
			if (engine.MatchRule{Path: g}).Matches(engine.Identity{Path: p}) {
				want = true
			}
		}
		if got := exe.match(0, p) != 0; got != want {
			t.Errorf("%s: automaton %v, engine %v", p, got, want)
		}
	}
}

// A decision list longer than the kernel's is reported, not silently
// cut: every rule here matches the path and has its own exception.
func TestLocalDecisionTruncated(t *testing.T) {
	var rules []string
	for i := 0; i < localDecisionMax+2; i++ {
		rules = append(rules, `{"action":"deny","paths":["~/x"],"ops":["read"],"except":[{"path":"/usr/bin/t`+strings.Repeat("x", i+1)+`"}]}`)
	}
	l := localTestLayer(t, `{"version":1,"all_programs":{"fs_enforcement_mode":"enforce","fs_rules":[`+strings.Join(rules, ",")+`]}}`)
	profiles, all := l.KernelChains()
	p, err := compileLocalPolicy(profiles, all)
	if err != nil {
		t.Fatal(err)
	}
	if p.all.truncated == 0 {
		t.Fatal("no truncation reported")
	}
}

func groupsOf(c *localChain) int {
	if c == nil {
		return 0
	}
	return len(c.groups)
}

// samplePath makes a path that pattern p matches: ** is two folders, * and
// ? letters, an alternative or a class its first choice.
func samplePath(p string) string {
	alts, err := expandFsAlternatives(path.Clean(p))
	if err != nil || len(alts) == 0 {
		return ""
	}
	p = alts[0]
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		switch c := p[i]; c {
		case '*':
			if i+1 < len(p) && p[i+1] == '*' {
				b.WriteString("d1/d2")
				i++
				continue
			}
			b.WriteString("zz")
		case '?':
			b.WriteByte('q')
		case '[':
			j := strings.IndexByte(p[i:], ']')
			if j < 0 {
				return ""
			}
			b.WriteByte(strings.TrimLeft(p[i+1:i+j], "!^")[0])
			i += j
		case '\\':
			if i+1 < len(p) {
				i++
				b.WriteByte(p[i])
			}
		default:
			b.WriteByte(c)
		}
	}
	return path.Clean(b.String())
}

// Every rule pattern of the presets on both chains, with a path it
// matches and a file below it: the kernel decides as the layer, and the
// prefilter passes every denied one.
func TestLocalPolicyPresetPaths(t *testing.T) {
	src := `{"version":1,
		"profiles":[{"id":"agent","rules":[{"path":"/opt/agent/bin/agent"}],"fs_enforcement_mode":"enforce","fs_presets":["secrets","env_history"]}],
		"all_programs":{"fs_enforcement_mode":"enforce","fs_presets":["secrets","env_history","persistence"]}}`
	l := localTestLayer(t, src)
	profiles, all := l.KernelChains()
	p, err := compileLocalPolicy(profiles, all)
	if err != nil {
		t.Fatal(err)
	}
	chains := []profile.KernelChain{*all}
	for _, c := range profiles {
		chains = append(chains, c)
	}
	var paths []string
	for _, c := range chains {
		for _, r := range c.Rules {
			for _, pat := range r.Paths {
				if s := samplePath(pat); s != "" {
					paths = append(paths, s, s+"/f")
				}
			}
		}
	}
	existing := map[string]bool{}
	for _, fp := range paths {
		// Half the samples exist (with their folders), half do not: both
		// prefilter cases.
		if len(fp)%2 == 0 {
			for d := fp; d != "/"; d = path.Dir(d) {
				existing[d] = true
			}
		}
	}
	existing["/"] = true
	fs := localFS{
		exists: func(p string) bool { return existing[p] },
		glob: func(pat string) []string {
			var out []string
			for p := range existing {
				if ok, _ := path.Match(pat, p); ok {
					out = append(out, p)
				}
			}
			return out
		},
	}
	pre := p.prefilter(chains, localTestHome, fs)
	denied := 0
	for _, lp := range []string{"", "agent"} {
		for _, id := range localTestIDs {
			slow := p.slowBits(id)
			for _, fp := range paths {
				for c, class := range fsClasses {
					want := l.FsClassFor(lp, id, fp, class)
					v, rule, chainAll := p.decide(lp, id.Path, slow, fp, c)
					if v != localVerdict(want) || (v != localNone && (rule != want.RuleIndex || chainAll != (want.Chain == profile.ChainAll))) {
						t.Errorf("profile %q %s %s %s: kernel %d rule %d; layer %+v", lp, id.Path, class, fp, v, rule, want)
					}
					if v == localWatch || v == localBlock {
						denied++
						// The prefilter is built from what exists; a sample
						// that does not exist is found by its name only when
						// the pattern's last segment allows that.
						if (existing[fp] || existing[path.Dir(fp)]) && !pre.passes(fp, c) {
							t.Errorf("prefilter hides %s %s", class, fp)
						}
					}
				}
			}
		}
	}
	t.Logf("%d paths, %d denied cases, always %b", len(paths), denied, pre.always)
}
