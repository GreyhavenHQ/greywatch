package profile

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/agents"
	"github.com/GreyhavenHQ/greywatch/internal/local/filecat"
	"github.com/GreyhavenHQ/greywatch/internal/local/procinfo"
)

// File rule presets. Each preset is a table-driven list of
// rules; the paths come from package filecat (one source of truth with the
// Files page). Capture, the preview and the rules page all expand them with
// ExpandPreset.
//
// Owner exceptions: a deny rule of a preset does not apply to the programs
// that own its files (ssh for ~/.ssh, the browser for its store, …), in
// both chains: an agent's `git push` runs ssh, which must read the key.
// An owner is trusted only by an identity a program cannot imitate:
// an Apple team id with the app's signing id (or its
// prefix); an Apple platform binary by its exact signing id at an exact
// path or in a SIP-protected folder; on the other systems an exact path in
// a folder only root or an administrator can write (/usr/bin, /opt/<app>).
// Tools without such an identity (Homebrew, npm, pip,
// ~/.cargo/bin, /usr/local) have no exception: the preset blocks them from
// their own files too (UntrustedOwnersText). What stays possible: indirect
// access through an owner (the agent runs ssh, gpg, git or curl, which
// read the file for it; curl and git read any file they are told to).
// Keychains are in no preset: every app that uses the login keychain reads
// its file in its own process (seen on macOS: Chrome, 1Password, Discord,
// Claude Code, Greywatch itself), the file is encrypted, and secrets come
// out through the Security framework, which a file rule cannot see.

// Preset ids.
const (
	PresetSecrets     = "secrets"
	PresetPersistence = "persistence"
	PresetDeletes     = "deletes"
	PresetEnvHistory  = "env_history"
)

// PresetOrder is the order presets take in a chain: the specific denies
// first, the deletes preset (broad allows) last, so its allows cannot open
// a file another preset protects.
var PresetOrder = []string{PresetSecrets, PresetPersistence, PresetEnvHistory, PresetDeletes}

// RulePreset describes a preset for the rules page: Rules are its
// expansion with "~" (per-app, no agent; Folders shown as "<folders>").
type RulePreset struct {
	ID           string   `json:"id" ts:"\"secrets\" | \"persistence\" | \"deletes\" | \"env_history\""`
	Label        string   `json:"label"`
	Description  string   `json:"description"`
	Rules        []FsRule `json:"rules"`
	NeedsFolders bool     `json:"needs_folders"`
}

var presetText = map[string][2]string{
	PresetSecrets: {
		"Block reading secrets",
		"Blocks reads and renames (moving a file out) of SSH and GPG keys, cloud and tool credentials, browser password and cookie stores, and password manager data. " +
			"The program that owns a file can still read it when it has a trusted identity (the system ssh its keys, a signed browser its store). " +
			"Keychains are not included: apps read them in their own process. " + UntrustedOwnersText,
	},
	PresetPersistence: {
		"Protect shell and startup files",
		"Blocks changes to shell startup files (~/.zshrc, ~/.bashrc, fish config, …), launch agents and daemons, cron tables, autostart entries, " +
			"systemd user units, SSH authorized keys, rc and config, and the git config (hooks, sshCommand).",
	},
	PresetDeletes: {
		"Block deletes outside chosen folders",
		"Blocks deleting files in your home folder, except in the folders you choose, temp and cache folders, lock and journal files, and the program's own state. " +
			"Moves and overwrites are not blocked: every save that writes a temp file and renames it is a move.",
	},
	PresetEnvHistory: {
		"Block writing env files and history",
		"Blocks changes to .env files and to shell and REPL history files. The system shells (/bin/zsh, /bin/bash) can still write their own history; " +
			"Homebrew shells, node, and other REPLs without a trusted identity cannot.",
	},
}

// KnownPreset reports whether id is a preset id.
func KnownPreset(id string) bool { _, ok := presetText[id]; return ok }

// Presets returns the presets for the rules page, in PresetOrder.
func Presets() []RulePreset {
	out := make([]RulePreset, 0, len(PresetOrder))
	for _, id := range PresetOrder {
		o := PresetOptions{}
		if id == PresetDeletes {
			o.Folders = []string{"~/<folders>"}
		}
		rules, _ := ExpandPreset(id, o)
		out = append(out, RulePreset{ID: id, Label: presetText[id][0], Description: presetText[id][1], Rules: rules, NeedsFolders: id == PresetDeletes})
	}
	return out
}

// PresetOptions shape an expansion.
type PresetOptions struct {
	// All: the all-programs chain (the deletes preset allows the app state
	// folders of every program).
	All bool
	// Folders: where deletes stay allowed (deletes preset).
	Folders []string
	// Agent: the built-in agent id of the program (app chain), "" none.
	Agent string
}

// Op class sets.
var (
	// opsSecrets: reads and renames (a rename moves the file out:
	// "mv ~/.ssh/id_ed25519 /tmp/k; cat /tmp/k"). Not deletes: they do
	// not show a secret (the deletes preset is for those).
	opsSecrets = []string{"read", "rename"}
	opsChange  = []string{"write", "create", "delete", "rename", "setattr"}
	opsEnvHist = []string{"write", "create", "delete", "rename"}
	opsDelete  = []string{"delete"}
)

// ExpandPreset returns the rules of preset id ("~" paths, as authored).
func ExpandPreset(id string, o PresetOptions) ([]FsRule, error) {
	switch id {
	case PresetSecrets:
		return expandSecrets(o), nil
	case PresetPersistence:
		return chunk(engine.ActionDeny, catPaths(filecat.Persistence), opsChange, nil), nil
	case PresetEnvHistory:
		return expandEnvHistory(), nil
	case PresetDeletes:
		if len(o.Folders) == 0 {
			return nil, ErrDeletesNoFolders
		}
		return expandDeletes(o), nil
	}
	return nil, fmt.Errorf("unknown preset %q", id)
}

// chunk makes rules of at most 64 paths (the engine's limit per field).
func chunk(action engine.Action, paths, ops []string, except []engine.MatchRule) []FsRule {
	var out []FsRule
	for len(paths) > 0 {
		n := min(len(paths), 64)
		out = append(out, FsRule{Action: action, Paths: append([]string{}, paths[:n]...), Ops: append([]string{}, ops...), Except: except})
		paths = paths[n:]
	}
	return out
}

// catPaths are filecat's patterns of a category in the engine's grammar.
func catPaths(cat string) []string {
	var out []string
	for _, p := range filecat.Patterns(cat) {
		out = append(out, enginePath(p))
	}
	return out
}

// enginePath turns a filecat pattern into an engine path pattern: a last
// "/**" on a literal folder is that folder as a subtree; any other pattern
// is the same doublestar glob ("X/**" matches X too).
func enginePath(p string) string {
	if strings.HasSuffix(p, "/**") {
		if d := strings.TrimSuffix(p, "/**"); !isGlob(d) {
			return d
		}
	}
	return p
}

// --- secrets -----------------------------------------------------------------

// secretGroup is a set of secret paths and the programs that own them.
type secretGroup struct {
	paths  []string
	owners []engine.MatchRule
}

// UntrustedOwnersText lists the tools that have no trusted identity:
// the secrets preset blocks them from their own
// files.
const UntrustedOwnersText = "Tools without a trusted identity are blocked from their own files too: " +
	"Homebrew and other user-installed tools (gh, aws, gcloud, az, kubectl, terraform, vault, cargo, glab, rclone, Homebrew git, ssh and gpg, GPG Suite), " +
	"npm, yarn, pip, twine, gem, Maven and Gradle builds, Codex, OrbStack, Rancher and Colima docker, " +
	"VS Code and its extensions (GitHub Copilot), the JetBrains bundled Java. " +
	"Add an exception on the card if you accept the risk."

// agentCreds are the agents' own credential files (allowed for the agent's
// own profile; owned by the agent in the all-programs chain).
var agentCreds = map[string][]string{
	"claude-code": {"~/.claude/.credentials.json"},
	"codex":       {"~/.codex/auth.json"},
	"copilot-cli": {"~/.config/github-copilot"},
}

// ownerOS selects the owner table's platform rules (tests change it).
var ownerOS = runtime.GOOS

// secretGroups is the owner table: every SSH, GPG, Credentials, Browser and
// Passwords pattern of filecat is in exactly one group (presets_test).
func secretGroups() []secretGroup {
	cat := func(c string) []string { return catPaths(c) }
	git := ownGit()
	return []secretGroup{
		{cat(filecat.SSH), ownSSH()},
		{cat(filecat.GPG), rootBins([]string{
			"/usr/bin/{gpg,gpg2,gpg-agent,gpgsm,gpgconf,dirmngr,keyboxd}", "/usr/lib/gnupg/*", "/usr/libexec/gnupg/*", "/usr/bin/pinentry*",
		}, nil)},
		{[]string{"~/.aws"}, rootBins(nil, nil)},
		{[]string{"~/.config/gcloud"}, rootBins(
			[]string{"/usr/lib/google-cloud-sdk/**", "/snap/google-cloud-cli/**", "/snap/google-cloud-sdk/**"},
			nil)},
		{[]string{"~/.azure"}, rootBins([]string{"/opt/az/**"}, nil)},
		{[]string{"~/.kube"}, append(signed(teamDocker, "kubectl"),
			rootBins([]string{"/usr/bin/{kubectl,helm,k9s,minikube,kind,kubelogin}", "/snap/{kubectl,helm}/**"}, nil)...)},
		{[]string{"~/.docker/config.json"}, append(signed(teamDocker, dockerIDs...),
			rootBins([]string{"/usr/bin/docker", "/usr/bin/docker-credential-*", "/usr/libexec/docker/**"}, nil)...)},
		{[]string{"~/.netrc"}, append(append(append([]engine.MatchRule{}, git...), mac("com.apple.curl", "/usr/bin/curl")...),
			rootBins([]string{"/usr/bin/curl", "/usr/bin/ftp"}, nil)...)},
		{[]string{"~/.git-credentials", "~/.config/git/credentials"}, git},
		{[]string{"~/.npmrc"}, nil},  // npm runs on node
		{[]string{"~/.pypirc"}, nil}, // twine runs on python
		{[]string{"~/.yarnrc.yml"}, nil},
		{[]string{"~/.gem/credentials"}, nil},
		{[]string{"~/.m2/settings.xml", "~/.gradle/gradle.properties"}, nil}, // Maven and Gradle run on java
		{[]string{"~/.pgpass"}, rootBins([]string{"/usr/bin/psql", "/usr/lib/postgresql/*/bin/*"}, nil)},
		{[]string{"~/.my.cnf"}, rootBins([]string{"/usr/bin/{mysql,mariadb,mysqldump,mariadb-dump}"}, nil)},
		{[]string{"~/.config/sops/age/keys.txt"}, rootBins([]string{"/usr/bin/{sops,age}"}, nil)},
		{[]string{"~/.config/rclone"}, rootBins([]string{"/usr/bin/rclone"}, nil)},
		{[]string{"~/.s3cfg", "~/.boto", "~/.oci"}, nil}, // s3cmd, gsutil and oci run on python
		{[]string{"~/.cache/huggingface/token", "~/.huggingface/token"}, nil},
		{[]string{"~/.config/glab-cli"}, rootBins([]string{"/usr/bin/glab"}, nil)},
		{[]string{"~/.config/gh"}, rootBins([]string{"/usr/bin/gh"}, nil)},
		{agentCreds["claude-code"], agentOwners("claude-code")},
		{agentCreds["codex"], agentOwners("codex")},
		{agentCreds["copilot-cli"], append(agentOwners("copilot-cli"), ownEditors...)},
		{[]string{"~/.cargo/credentials", "~/.cargo/credentials.toml"}, rootBins([]string{"/usr/bin/cargo"}, nil)},
		{[]string{"~/.vault-token"}, rootBins([]string{"/usr/bin/vault"}, nil)},
		{[]string{"~/.terraform.d/credentials.tfrc.json"}, rootBins([]string{"/usr/bin/{terraform,tofu}"}, nil)},
		{cat(filecat.Browser), ownBrowsers()},
		{append(cat(filecat.Passwords), "/**/*.kdbx"), ownPasswords()},
	}
}

// Owner rules.

// mac is an Apple platform binary: its exact signing id at an exact path
// (SIP-protected). macOS only.
func mac(id string, paths ...string) []engine.MatchRule {
	if ownerOS != "darwin" {
		return nil
	}
	out := make([]engine.MatchRule, 0, len(paths))
	for _, p := range paths {
		out = append(out, engine.MatchRule{SigningID: id, Path: p})
	}
	return out
}

// sipRoots are the SIP-protected folders that hold Apple's binaries (the
// cryptex holds Safari).
var sipRoots = []string{"/System/Library/**", "/System/Cryptexes/**", "/System/Volumes/Preboot/Cryptexes/**", "/usr/libexec/**"}

// macSIP is an Apple binary by its exact signing id anywhere in the SIP
// folders. macOS only.
func macSIP(ids ...string) []engine.MatchRule {
	var out []engine.MatchRule
	for _, id := range ids {
		out = append(out, mac(id, sipRoots...)...)
	}
	return out
}

// signed is an app by its Apple team id and exact signing ids.
func signed(team string, ids ...string) []engine.MatchRule {
	out := make([]engine.MatchRule, 0, len(ids))
	for _, id := range ids {
		out = append(out, engine.MatchRule{TeamID: team, SigningID: id})
	}
	return out
}

// signedPrefix is an app family by its Apple team id and a signing id
// prefix (the app and its helpers).
func signedPrefix(team, prefix string) engine.MatchRule {
	return engine.MatchRule{TeamID: team, SigningIDPrefix: prefix}
}

// rootBins are owner paths on Linux (folders only root can write).
func rootBins(linux, _ []string) []engine.MatchRule {
	var ps []string
	if ownerOS != "darwin" {
		ps = linux
	}
	return bins(ps...)
}

// Team ids (verified with codesign on macOS where the app is installed).
const (
	teamApple   = "59GAB85EFG" // Apple's developer tools (Xcode, Command Line Tools)
	teamDocker  = "9BNSXJN65R"
	teamAnthrop = "Q6L2SF6YDW"
)

// dockerIDs are Docker Desktop's binaries that read the docker config.
var dockerIDs = []string{
	"docker", "docker-compose", "docker-credential-desktop", "docker-credential-osxkeychain", "docker-credential-ecr-login",
	"com.docker.docker", "com.docker", "com.electron.dockerdesktop",
}

func ownSSH() []engine.MatchRule {
	var out []engine.MatchRule
	for _, n := range []string{"ssh", "ssh-agent", "ssh-add", "scp", "sftp", "ssh-keygen"} {
		out = append(out, mac("com.apple."+n, "/usr/bin/"+n)...)
	}
	for _, n := range []string{"ssh-pkcs11-helper", "ssh-sk-helper", "ssh-keysign", "ssh-apple-pkcs11"} {
		out = append(out, mac("com.apple."+n, "/usr/libexec/"+n)...)
	}
	return append(out, rootBins(
		[]string{"/usr/bin/{ssh,ssh-agent,ssh-add,scp,sftp,ssh-keygen}", "/usr/lib/openssh/*", "/usr/libexec/openssh/*"},
		nil)...)
}

// ownGit: git (Xcode and the Command Line Tools: Apple's developer team;
// /usr/bin/git on macOS is a shim that runs one of them).
func ownGit() []engine.MatchRule {
	return append([]engine.MatchRule{signedPrefix(teamApple, "com.apple.git")}, rootBins(
		[]string{"/usr/bin/git", "/usr/lib/git-core/*", "/usr/libexec/git-core/*"},
		nil)...)
}

// ownEditors: the JetBrains IDEs by their exact app ids (verified:
// com.jetbrains.rider), not the "com.jetbrains." prefix: the bundled
// runtime (com.jetbrains.jbr.java, javac, jrunscript, …) runs any code.
// VS Code is no owner: its helper runs any JavaScript
// (ELECTRON_RUN_AS_NODE=1), so its Copilot extension is blocked from the
// Copilot token (UntrustedOwnersText).
var ownEditors = signed("2ZEFAR8TH3",
	"com.jetbrains.intellij", "com.jetbrains.intellij.ce", "com.jetbrains.pycharm", "com.jetbrains.pycharm.ce",
	"com.jetbrains.WebStorm", "com.jetbrains.goland", "com.jetbrains.CLion", "com.jetbrains.rider", "com.jetbrains.rubymine",
	"com.jetbrains.PhpStorm", "com.jetbrains.datagrip", "com.jetbrains.dataspell", "com.jetbrains.rustrover", "com.jetbrains.AppCode",
	"com.jetbrains.fleet", "com.jetbrains.aqua", "com.jetbrains.writerside",
)

func ownBrowsers() []engine.MatchRule {
	out := []engine.MatchRule{
		signedPrefix("EQHXZ8M8AV", "com.google.Chrome"), // Chrome and its helpers, not Google's other apps
		signedPrefix("UBF8T346G9", "com.microsoft.edgemac"),
		signedPrefix("KL8N8XSYF4", "com.brave.Browser"),
		signedPrefix("43AQ936H96", "org.mozilla."),        // Firefox
		signedPrefix("S6N382Y83G", "company.thebrowser."), // Arc
	}
	// Safari and WebKit: platform binaries by exact signing id in the SIP
	// folders (not every com.apple. binary: jsc and ruby are there too).
	out = append(out, macSIP("com.apple.Safari", "com.apple.WebKit.Networking", "com.apple.WebKit.WebContent",
		"com.apple.SafariBookmarksSyncAgent", "com.apple.Safari.SafeBrowsing")...)
	out = append(out, mac("com.apple.Safari", "/Applications/Safari.app/Contents/MacOS/Safari")...)
	return append(out, rootBins(
		[]string{
			"/opt/google/chrome/**", "/usr/lib/chromium*/**", "/usr/lib/firefox*/**", "/opt/brave.com/**",
			"/opt/microsoft/msedge/**", "/snap/{chromium,firefox,brave}/**",
		},
		nil)...)
}

func ownPasswords() []engine.MatchRule {
	out := []engine.MatchRule{
		signedPrefix("2BUA8C4S2C", "com.1password"),
		signedPrefix("LTZ2PFU5D6", "com.bitwarden"),
		signedPrefix("G2S7P7J672", "org.keepassxc"),
	}
	return append(out, rootBins(
		[]string{"/opt/1Password/**", "/usr/bin/1password", "/usr/bin/op", "/opt/Bitwarden/**", "/usr/bin/keepassxc*", "/snap/{bitwarden,keepassxc}/**"},
		nil)...)
}

// bins are owner rules by executable path (doublestar).
func bins(paths ...string) []engine.MatchRule {
	out := make([]engine.MatchRule, 0, len(paths))
	for _, p := range paths {
		out = append(out, engine.MatchRule{Path: p})
	}
	return out
}

// agentOwners are an agent's trusted identities (its own credential
// files): only agents with a verified team id and signing id. Codex and
// the other npm or unsigned agents have none.
func agentOwners(agentID string) []engine.MatchRule {
	switch agentID {
	case "claude-code":
		return signed(teamAnthrop, "com.anthropic.claude-code")
	}
	return nil
}

// agentGlob turns an agents pattern ("*" crosses folders) into a rooted
// doublestar pattern: a whole-segment "*" becomes "**".
func agentGlob(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s == "*" {
			segs[i] = "**"
		}
	}
	out := strings.Join(segs, "/")
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	return out
}

// agentPaths are an agent's own state as engine path patterns.
func agentPaths(agentID string) []string {
	var out []string
	for _, d := range agents.Builtin() {
		if agentID != "" && d.ID != agentID {
			continue
		}
		for _, p := range d.Own {
			g := agentGlob(p)
			out = append(out, g)
			if !strings.HasSuffix(g, "/**") {
				out = append(out, g+"/**")
			}
		}
	}
	return out
}

// AgentOf is the built-in agent a profile's program is, from its match
// rules ("" when none): the first rule that names an agent's signing id or
// a literal path the agent list matches.
func AgentOf(rules []engine.MatchRule) string {
	set := agents.NewSet(nil)
	for _, r := range rules {
		info := procinfo.Info{SigningID: r.SigningID, TeamID: r.TeamID}
		if r.Path != "" && !isGlob(unescapeGlob(r.Path)) {
			info.Path = unescapeGlob(r.Path)
		}
		if info.Path == "" && info.SigningID == "" {
			continue
		}
		if id, ok := set.Match(info); ok {
			return id
		}
	}
	return ""
}

// unescapeGlob undoes escapeGlob.
func unescapeGlob(p string) string {
	if !strings.Contains(p, `\`) {
		return p
	}
	var b strings.Builder
	esc := false
	for _, c := range p {
		if c == '\\' && !esc {
			esc = true
			continue
		}
		esc = false
		b.WriteRune(c)
	}
	return b.String()
}

func expandSecrets(o PresetOptions) []FsRule {
	var out []FsRule
	if !o.All && o.Agent != "" && len(agentCreds[o.Agent]) > 0 {
		out = append(out, FsRule{Action: engine.ActionAllow, Paths: append([]string{}, agentCreds[o.Agent]...), Ops: append([]string{}, opsSecrets...)})
	}
	// Not secrets: public keys, known hosts and the client config (editors
	// list the hosts from it, and save it by rename).
	out = append(out, FsRule{Action: engine.ActionAllow, Paths: []string{"~/.ssh/*.pub", "~/.ssh/known_hosts*", "~/.ssh/config"}, Ops: append([]string{}, opsSecrets...)})
	for _, g := range secretGroups() {
		out = append(out, chunk(engine.ActionDeny, g.paths, opsSecrets, g.owners)...)
	}
	return out
}

// --- env files and history ------------------------------------------------------

// historyGroups: every History pattern of filecat, with the program that
// writes it (trusted identities only).
func historyGroups() []secretGroup {
	return []secretGroup{
		{[]string{"~/.zsh_history", "~/.zsh_sessions"}, append(mac("com.apple.zsh", "/bin/zsh"), rootBins([]string{"/bin/zsh", "/usr/bin/zsh"}, nil)...)},
		{[]string{"~/.bash_history"}, append(mac("com.apple.bash", "/bin/bash"), rootBins([]string{"/bin/bash", "/usr/bin/bash"}, nil)...)},
		{[]string{"~/.local/share/fish/fish_history"}, rootBins([]string{"/usr/bin/fish"}, nil)},
		{[]string{"~/.python_history"}, append(signed(teamApple, "com.apple.python3"), rootBins([]string{"/usr/bin/python3*"}, nil)...)},
		{[]string{"~/.node_repl_history"}, rootBins([]string{"/usr/bin/{node,nodejs}"}, nil)},
		{[]string{"~/.psql_history"}, rootBins([]string{"/usr/bin/psql", "/usr/lib/postgresql/*/bin/psql"}, nil)},
		{[]string{"~/.mysql_history"}, rootBins([]string{"/usr/bin/{mysql,mariadb}"}, nil)},
		{[]string{"~/.sqlite_history"}, append(mac("com.apple.sqlite3", "/usr/bin/sqlite3"), rootBins([]string{"/usr/bin/sqlite3"}, nil)...)},
		{
			[]string{"~/.local/share/powershell/PSReadLine/ConsoleHost_history.txt"},
			rootBins([]string{"/usr/bin/pwsh", "/opt/microsoft/powershell/7/pwsh"}, nil),
		},
	}
}

// envTemplates are the checked-in env templates (filecat.IsEnvName).
var envTemplates = []string{"/**/.env.example", "/**/.env.sample", "/**/.env.template", "/**/.env.dist"}

func expandEnvHistory() []FsRule {
	out := []FsRule{
		{Action: engine.ActionAllow, Paths: append([]string{}, envTemplates...), Ops: append([]string{}, opsEnvHist...)},
		{Action: engine.ActionDeny, Paths: []string{"/**/.env", "/**/.env.*"}, Ops: append([]string{}, opsEnvHist...)},
	}
	for _, g := range historyGroups() {
		out = append(out, chunk(engine.ActionDeny, g.paths, opsEnvHist, g.owners)...)
	}
	return out
}

// --- deletes -------------------------------------------------------------------------

// churnPaths are where programs delete files all the time: temp and
// caches, package managers, lock and journal files.
var churnPaths = []string{
	"/tmp", "/private/tmp", "/var/folders", "/private/var/folders", "/var/tmp", "/private/var/tmp",
	"~/Library/Caches", "~/.cache",
	"~/.npm", "~/go/pkg/mod", "~/.cargo/registry", "~/.cargo/git", "~/.rustup", "~/.gradle", "~/.m2",
	"~/.bun", "~/.yarn", "~/Library/pnpm", "~/.local/share/pnpm", "~/.deno", "~/.nvm", "~/.pyenv", "~/.rbenv",
	"/**/*.lock", "/**/*.LOCK", "/**/*.lck", "/**/*-journal", "/**/*-wal", "/**/*-shm",
	"/**/*.tmp", "/**/*.swp", "/**/.#*", "/**/*~", "/**/.DS_Store",
	// gpg-agent removes its sockets when it stops.
	"~/.gnupg/S.*",
}

// appStatePaths (all-programs chain): every program's own state.
var appStatePaths = []string{"~/Library", "~/.Trash", "~/.local", "~/.config"}

func expandDeletes(o PresetOptions) []FsRule {
	allow := append(append([]string{}, o.Folders...), churnPaths...)
	if o.All {
		allow = append(append(allow, appStatePaths...), agentPaths("")...)
	} else if o.Agent != "" {
		allow = append(allow, agentPaths(o.Agent)...)
	}
	out := chunk(engine.ActionAllow, allow, opsDelete, nil)
	return append(out, FsRule{Action: engine.ActionDeny, Paths: []string{"~/"}, Ops: append([]string{}, opsDelete...)})
}
