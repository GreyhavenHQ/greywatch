// Package filecat sorts stored file paths into the Files page's categories:
// SSH keys, credentials, shell history and so on. It works
// on the absolute paths the store keeps, in the canonical form of each
// system. Matching ignores case (the default APFS volume does).
//
// The categories are only a view: they do not change what is captured. The
// sensitive-read capture list is profile.DefaultSensitivePaths.
package filecat

import (
	"path"
	"sort"
	"strings"
)

// Category ids.
const (
	SSH         = "ssh"
	GPG         = "gpg"
	Credentials = "credentials"
	History     = "history"
	Env         = "env"
	Keychains   = "keychains"
	Browser     = "browser"
	Mail        = "mail"
	Passwords   = "passwords"
	Persistence = "persistence"
	// Other holds sensitive accesses (sensitive_paths) outside every
	// category: Classify never returns it.
	Other = "other"
)

// Category is one category, in page order.
type Category struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Categories in page order.
var Categories = []Category{
	{SSH, "SSH keys"},
	{GPG, "GPG keys"},
	{Credentials, "Credentials"},
	{History, "Shell history"},
	{Env, "Env files"},
	{Keychains, "Keychains"},
	{Browser, "Browser profiles"},
	{Mail, "Mail and messages"},
	{Passwords, "Password managers"},
	{Persistence, "Persistence"},
	{Other, "Other sensitive paths"},
}

// Known reports whether id is a category id.
func Known(id string) bool {
	for _, c := range Categories {
		if c.ID == id {
			return true
		}
	}
	return false
}

// rules: the category patterns, in the case the files have on disk (the
// file rules presets use them as written, package profile); they are
// matched lowercased. "~/" is any home (homeRest). A segment is a
// path.Match pattern ("*" = one name); a last "**" is the folder and
// everything under it, the folder itself included. The first matching rule
// wins.
var rules = []struct {
	cat  string
	pats []string
}{
	{SSH, []string{
		"~/.ssh/**", "/etc/ssh/ssh_host_*_key", "/private/etc/ssh/ssh_host_*_key", // macOS reports /private/etc
	}},
	{GPG, []string{"~/.gnupg/**"}},
	{Credentials, []string{
		"~/.aws/**", "~/.config/gcloud/**", "~/.azure/**", "~/.kube/**", "~/.docker/config.json",
		"~/.netrc", "~/.git-credentials", "~/.npmrc", "~/.pypirc", "~/.config/gh/**",
		"~/.claude/.credentials.json", "~/.codex/auth.json", "~/.config/github-copilot/**",
		"~/.cargo/credentials", "~/.cargo/credentials.toml", "~/.vault-token", "~/.terraform.d/credentials.tfrc.json",
		"~/.config/git/credentials", "~/.yarnrc.yml", "~/.gem/credentials", "~/.m2/settings.xml", "~/.gradle/gradle.properties",
		"~/.pgpass", "~/.my.cnf", "~/.config/sops/age/keys.txt", "~/.config/rclone/**", "~/.s3cfg", "~/.boto", "~/.oci/**",
		"~/.cache/huggingface/token", "~/.huggingface/token", "~/.config/glab-cli/**",
	}},
	{History, []string{
		"~/.zsh_history", "~/.bash_history", "~/.zsh_sessions/**", "~/.local/share/fish/fish_history",
		"~/.python_history", "~/.node_repl_history", "~/.psql_history", "~/.mysql_history", "~/.sqlite_history",
		"~/.local/share/powershell/PSReadLine/ConsoleHost_history.txt",
	}},
	{Keychains, []string{
		"~/Library/Keychains/**", "/Library/Keychains/**", "/System/Library/Keychains/**",
		"~/.local/share/keyrings/**",
	}},
	{Browser, browserPats()},
	{Mail, []string{
		"~/Library/Mail/**", "~/Library/Messages/**", "~/Library/Containers/com.apple.mail/**",
		"~/Library/Thunderbird/Profiles/**", "~/.thunderbird/**",
	}},
	{Passwords, []string{
		"~/Library/Group Containers/2BUA8C4S2C.com.1password/**", "~/Library/Application Support/1Password/**",
		"~/.config/1Password/**",
		"~/Library/Application Support/Bitwarden/**", "~/Library/Containers/com.bitwarden.desktop/**",
		"~/.config/Bitwarden/**",
		"~/Library/Application Support/KeePassXC/**", "~/.config/keepassxc/**",
	}},
	{Persistence, []string{
		"~/Library/LaunchAgents/**", "/Library/LaunchAgents/**", "/Library/LaunchDaemons/**",
		"~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.zlogin", "~/.zlogout", "~/.bashrc", "~/.bash_profile", "~/.bash_login",
		"~/.bash_logout", "~/.profile", "~/.config/fish/config.fish", "~/.config/fish/conf.d/**",
		// sshd runs these; git runs what its config names (hooks, sshCommand).
		"~/.ssh/authorized_keys", "~/.ssh/authorized_keys2", "~/.ssh/rc", "~/.ssh/config", "~/.gitconfig", "~/.config/git/config",
		"/usr/lib/cron/tabs/**", "/private/var/at/tabs/**", "/var/at/tabs/**", "/var/spool/cron/**",
		"/etc/cron*/**", "/etc/rc.local", "/private/etc/cron*/**", "/private/etc/rc.local",
		"~/.config/autostart/**", "~/.config/systemd/user/**", "/etc/systemd/system/**",
	}},
}

// Patterns returns the patterns of category id as written (case as on
// disk; "~/" is the home; a last "**" is the folder and all under it), nil
// for an unknown id or a name-only category (env files).
func Patterns(id string) []string {
	for _, r := range rules {
		if r.cat == id {
			return append([]string(nil), r.pats...)
		}
	}
	return nil
}

// ChromiumDirs are the Chromium browsers' user data folders ("~/" is the
// home): each profile is a folder in them ("Default", "Profile 1", …).
var ChromiumDirs = []string{
	// macOS
	"~/Library/Application Support/Google/Chrome",
	"~/Library/Application Support/Chromium",
	"~/Library/Application Support/BraveSoftware/Brave-Browser",
	"~/Library/Application Support/Microsoft Edge",
	"~/Library/Application Support/Arc/User Data",
	// Linux
	"~/.config/google-chrome", "~/.config/chromium",
	"~/.config/BraveSoftware/Brave-Browser", "~/.config/microsoft-edge",
}

// browserPats: the browsers' password, cookie, form and history stores, not
// their whole profile folders (caches and session files change all the
// time). Firefox: the whole profile folder, as the sensitive-read list has
// it.
func browserPats() []string {
	chromium := make([]string, 0, len(ChromiumDirs))
	for _, d := range ChromiumDirs {
		chromium = append(chromium, d+"/*/")
	}
	var out []string
	for _, p := range chromium {
		for _, f := range []string{"Login Data", "Login Data For Account", "Cookies", "Network/Cookies", "Web Data", "History"} {
			out = append(out, p+f)
		}
	}
	return append(out,
		"~/Library/Application Support/Firefox/Profiles/**", "~/.mozilla/firefox/**",
		"~/Library/Safari/**", "~/Library/Cookies/**",
		"~/Library/Containers/com.apple.Safari/Data/Library/Cookies/**",
	)
}

type rule struct {
	cat  string
	home bool     // the pattern starts with "~/"
	segs []string // segments after "/" or "~/"
	tree bool     // the last pattern segment was "**" (dropped from segs)
}

var compiled = compile()

// ruleIndex finds the rules that can match a path by its first segment
// (home-relative or absolute), in rule order.
type ruleIndex struct {
	byFirst map[string][]int
	wild    []int // a pattern first segment
	all     []int
}

var homeIdx, absIdx = indexRules(true), indexRules(false)

func indexRules(home bool) ruleIndex {
	x := ruleIndex{byFirst: map[string][]int{}}
	for i, r := range compiled {
		if r.home != home {
			continue
		}
		x.all = append(x.all, i)
		if strings.ContainsAny(r.segs[0], `*?[\`) {
			x.wild = append(x.wild, i)
		} else {
			x.byFirst[r.segs[0]] = append(x.byFirst[r.segs[0]], i)
		}
	}
	return x
}

// candidates are the rules that can match abs or home (homeOK), sorted.
func candidates(abs, home []string, homeOK bool) []int {
	pick := func(x *ruleIndex, ps []string) []int {
		if len(ps) == 0 {
			return x.all
		}
		return append(append([]int(nil), x.byFirst[ps[0]]...), x.wild...)
	}
	c := pick(&absIdx, abs)
	if homeOK {
		c = append(append([]int(nil), c...), pick(&homeIdx, home)...)
	}
	sort.Ints(c)
	return c
}

func compile() []rule {
	var out []rule
	for _, r := range rules {
		for _, p := range r.pats {
			p = strings.ToLower(p)
			c := rule{cat: r.cat}
			switch {
			case strings.HasPrefix(p, "~/"):
				c.home, p = true, p[2:]
			case strings.HasPrefix(p, "/"):
				p = p[1:]
			default:
				panic("filecat: pattern not rooted: " + p)
			}
			c.segs = strings.Split(p, "/")
			if c.segs[len(c.segs)-1] == "**" {
				c.tree, c.segs = true, c.segs[:len(c.segs)-1]
			}
			for _, s := range c.segs {
				if _, err := path.Match(s, ""); err != nil || s == "" || s == "**" {
					panic("filecat: bad pattern: " + p)
				}
			}
			out = append(out, c)
		}
	}
	return out
}

// homeRest splits a lowercased path into its home folder and the rest
// ("" and false when it is not under a home): /users/<u>/, /home/<u>/,
// /root/, /var/root/.
func homeRest(p string) (string, bool) {
	for _, pre := range []string{"/root/", "/var/root/", "/private/var/root/"} {
		if strings.HasPrefix(p, pre) {
			return p[len(pre):], true
		}
	}
	rest := p
	switch {
	case strings.HasPrefix(p, "/users/"):
		rest = p[len("/users/"):]
	case strings.HasPrefix(p, "/home/"):
		rest = p[len("/home/"):]
	default:
		return "", false
	}
	i := strings.IndexByte(rest, '/')
	if i <= 0 {
		return "", false
	}
	return rest[i+1:], true
}

// segsMatch reports whether name segments ps match pattern segments.
func segsMatch(pat, ps []string) bool {
	if len(pat) != len(ps) {
		return false
	}
	for i, s := range pat {
		if ok, _ := path.Match(s, ps[i]); !ok {
			return false
		}
	}
	return true
}

func (r rule) match(abs, home []string, homeOK bool) bool {
	ps := abs
	if r.home {
		if !homeOK {
			return false
		}
		ps = home
	}
	if r.tree && len(ps) > len(r.segs) {
		ps = ps[:len(r.segs)]
	}
	return segsMatch(r.segs, ps)
}

func split(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// IsEnvName reports whether a file name is an env file: ".env" or
// ".env.<suffix>", but not the checked-in templates (.env.example,
// .env.sample, .env.template, .env.dist) and not direnv's .envrc (a shell
// script that direnv reads on every prompt).
func IsEnvName(name string) bool {
	n := strings.ToLower(name)
	if n == ".env" {
		return true
	}
	if !strings.HasPrefix(n, ".env.") {
		return false
	}
	switch n[len(".env."):] {
	case "example", "sample", "template", "dist", "":
		return false
	}
	return true
}

// isPasswordDB: a KeePass database anywhere.
func isPasswordDB(name string) bool { return strings.HasSuffix(strings.ToLower(name), ".kdbx") }

// NameGlobs are SQL GLOB patterns (GLOB is case-sensitive: the classes
// spell out both cases) that every file name that IsEnvName or a password
// database matches also matches: the store's index and queries pick
// name-only categories with them, then Classify decides.
var NameGlobs = []string{"[.][eE][nN][vV]*", "*.[kK][dD][bB][xX]"}

// Classify returns the category of an absolute path, or "".
func Classify(p string) string {
	lp := strings.ToLower(p)
	abs := split(lp)
	if len(abs) == 0 {
		return ""
	}
	rest, homeOK := homeRest(lp)
	home := split(rest)
	if !homeOK {
		home = nil
	}
	for _, i := range candidates(abs, home, homeOK) {
		if r := compiled[i]; r.match(abs, home, homeOK) {
			return r.cat
		}
	}
	return NameCategory(abs[len(abs)-1])
}

// Dir is what a folder can hold: Whole, the category of every file in it
// (a tree rule covers it); else Files, the categories of some file names
// in it (name patterns, lowercase). Name-only categories (env files,
// password databases) are not in it: see NameGlobs.
type Dir struct {
	Whole string
	Files []NamePat
}

// NamePat is a file-name pattern (path.Match, lowercase) and its category.
type NamePat struct {
	Pat, Cat string
}

// Empty reports whether no category file can be in the folder (apart from
// name-only ones).
func (d Dir) Empty() bool { return d.Whole == "" && len(d.Files) == 0 }

// ClassifyDir returns what folder dir (absolute, with or without the
// trailing "/") can hold.
func ClassifyDir(dir string) Dir {
	ld := strings.ToLower(dir)
	if !strings.HasSuffix(ld, "/") {
		ld += "/"
	}
	abs := split(ld)
	rest, homeOK := homeRest(ld)
	home := split(rest)
	if !homeOK {
		home = nil
	}
	var d Dir
	for _, i := range candidates(abs, home, homeOK) {
		r := compiled[i]
		ps := abs
		if r.home {
			if !homeOK {
				continue
			}
			ps = home
		}
		switch {
		case r.tree && len(ps) >= len(r.segs) && segsMatch(r.segs, ps[:len(r.segs)]):
			// The folder is in the tree. An earlier file rule for a name
			// here still wins for that name (Classify's order).
			if d.Whole == "" {
				d.Whole = r.cat
			}
			return d
		case len(ps)+1 == len(r.segs) && segsMatch(r.segs[:len(ps)], ps):
			// A file of the folder (or the tree's root folder as a name).
			d.Files = append(d.Files, NamePat{Pat: r.segs[len(ps)], Cat: r.cat})
		}
	}
	return d
}

// Of returns the category of name in the folder d (Classify's answer for
// the folder's path joined with name, without the name-only categories).
func (d Dir) Of(name string) string {
	n := strings.ToLower(name)
	for _, f := range d.Files {
		if ok, _ := path.Match(f.Pat, n); ok {
			return f.Cat
		}
	}
	return d.Whole
}

// NameCategory is the category a file name has wherever it is (env files,
// password databases), or "".
func NameCategory(name string) string {
	switch {
	case IsEnvName(name):
		return Env
	case isPasswordDB(name):
		return Passwords
	}
	return ""
}
