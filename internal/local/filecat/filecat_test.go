package filecat

import (
	"path"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := map[string]string{
		// SSH: any home form, the folder itself, not look-alikes.
		"/Users/alice/.ssh/id_ed25519":          SSH,
		"/home/bob/.ssh/known_hosts":            SSH,
		"/root/.ssh/authorized_keys":            SSH,
		"/var/root/.ssh/id_rsa":                 SSH,
		"/Users/alice/.ssh":                     SSH,
		"/etc/ssh/ssh_host_ed25519_key":         SSH,
		"/private/etc/ssh/ssh_host_rsa_key":     SSH,
		"/private/etc/rc.local":                 Persistence,
		"/private/etc/cron.d/job":               Persistence,
		"/Users/alice/src/.ENV":                 Env,
		"/Users/alice/src/.Env.Local":           Env,
		"/Users/alice/db/Vault.KDBX":            Passwords,
		"/etc/ssh/ssh_host_ed25519_key.pub":     "",
		"/Users/alice/.sshx/id_rsa":             "",
		"/tmp/.ssh/id_rsa":                      "",
		"/tmp/.ssh-like":                        "",
		"/Users/alice/src/.ssh/notes":           "",
		"/Users/alice/.gnupg/private-keys-v1.d": GPG,
		// Credentials: files and folders.
		"/Users/alice/.docker/config.json":       Credentials,
		"/Users/alice/.docker/daemon.json":       "",
		"/home/bob/.aws/credentials":             Credentials,
		"/home/bob/.kube/config":                 Credentials,
		"/Users/alice/.netrc":                    Credentials,
		"/Users/alice/.netrc.bak":                "",
		"/Users/alice/.config/gh/hosts.yml":      Credentials,
		"/Users/alice/.claude/.credentials.json": Credentials,
		"/Users/alice/.claude/settings.json":     "",
		// History.
		"/Users/alice/.zsh_history":                History,
		"/Users/alice/.zsh_history.LOCK":           "",
		"/Users/alice/.zsh_sessions/A1.history":    History,
		"/home/bob/.local/share/fish/fish_history": History,
		// Env files anywhere, not templates or .envrc.
		"/Users/alice/src/app/.env":         Env,
		"/Users/alice/src/app/.env.local":   Env,
		"/home/bob/x/.env.production":       Env,
		"/Users/alice/src/app/.env.example": "",
		"/Users/alice/src/app/.envrc":       "",
		"/Users/alice/src/app/.environment": "",
		// Keychains.
		"/Users/alice/Library/Keychains/login.keychain-db":          Keychains,
		"/Library/Keychains/System.keychain":                        Keychains,
		"/System/Library/Keychains/SystemRootCertificates.keychain": Keychains,
		"/home/bob/.local/share/keyrings/login.keyring":             Keychains,
		// Browser stores, not caches.
		"/Users/alice/Library/Application Support/Google/Chrome/Default/Login Data":         Browser,
		"/Users/alice/Library/Application Support/Google/Chrome/Profile 3/Cookies":          Browser,
		"/Users/alice/Library/Application Support/Google/Chrome/Default/Network/Cookies":    Browser,
		"/Users/alice/Library/Application Support/Google/Chrome/Default/Login Data-journal": "",
		"/Users/alice/Library/Application Support/Google/Chrome/Default/GPUCache/data_0":    "",
		"/Users/alice/Library/Application Support/Firefox/Profiles/x.default/logins.json":   Browser,
		"/home/bob/.mozilla/firefox/x.default/key4.db":                                      Browser,
		"/home/bob/.config/google-chrome/Default/History":                                   Browser,
		"/Users/alice/Library/Cookies/Cookies.binarycookies":                                Browser,
		// Mail, password managers.
		"/Users/alice/Library/Mail/V10/x.emlx":                                    Mail,
		"/Users/alice/Library/Messages/chat.db":                                   Mail,
		"/home/bob/.thunderbird/x.default/prefs.js":                               Mail,
		"/Users/alice/Library/Group Containers/2BUA8C4S2C.com.1password/x.sqlite": Passwords,
		"/Users/alice/Documents/vault.kdbx":                                       Passwords,
		"/home/bob/.config/Bitwarden/data.json":                                   Passwords,
		// Persistence.
		"/Users/alice/Library/LaunchAgents/com.evil.plist": Persistence,
		"/Library/LaunchDaemons/com.evil.plist":            Persistence,
		"/Users/alice/.zshrc":                              Persistence,
		"/home/bob/.bashrc":                                Persistence,
		"/etc/crontab":                                     Persistence,
		"/etc/cron.d/job":                                  Persistence,
		"/var/spool/cron/crontabs/bob":                     Persistence,
		"/home/bob/.config/systemd/user/x.service":         Persistence,
		// Not categorized.
		"/Users/alice/src/main.go":    "",
		"/etc/hosts":                  "",
		"/":                           "",
		"/Users/alice":                "",
		"/Users/alice/Library/Caches": "",
	}
	for p, want := range cases {
		if got := Classify(p); got != want {
			t.Errorf("Classify(%q) = %q, want %q", p, got, want)
		}
	}
}

// ClassifyDir + Dir.Of must agree with Classify (apart from the name-only
// categories) for every file of every folder.
func TestClassifyDirAgrees(t *testing.T) {
	paths := []string{
		"/Users/alice/.ssh/id_rsa", "/Users/alice/.ssh", "/Users/alice/.sshx",
		"/Users/alice/.docker/config.json", "/Users/alice/.docker/other.json",
		"/Users/alice/.netrc", "/Users/alice/.zshrc", "/Users/alice/.zsh_history", "/Users/alice/notes.txt",
		"/Users/alice/Library/Application Support/Google/Chrome/Default/Login Data",
		"/Users/alice/Library/Application Support/Google/Chrome/Default/Network/Cookies",
		"/Users/alice/Library/Application Support/Google/Chrome/Default/Preferences",
		"/Users/alice/Library/Application Support/Firefox/Profiles/a/logins.json",
		"/etc/ssh/ssh_host_rsa_key", "/etc/ssh/sshd_config", "/etc/crontab", "/etc/cron.d/x",
		"/home/bob/.config/gh/hosts.yml", "/home/bob/.config/other/x",
	}
	for _, p := range paths {
		dir, name := path.Split(p)
		if got, want := ClassifyDir(dir).Of(name), Classify(p); got != want {
			t.Errorf("ClassifyDir(%q).Of(%q) = %q, Classify = %q", dir, name, got, want)
		}
	}
	if d := ClassifyDir("/Users/alice/src/"); !d.Empty() {
		t.Errorf("src folder: %+v", d)
	}
	if d := ClassifyDir("/Users/alice/.ssh/"); d.Whole != SSH {
		t.Errorf(".ssh folder: %+v", d)
	}
}

// Every env file and password database matches a NameGlob (the store's
// prefilter), as GLOB matches (case-sensitive).
func TestNameGlobs(t *testing.T) {
	for _, n := range []string{".env", ".env.local", "vault.kdbx", ".ENV", ".Env.prod", "Vault.KDBX"} {
		ok := false
		for _, g := range NameGlobs {
			if m, _ := path.Match(g, n); m {
				ok = true
			}
		}
		if !ok {
			t.Errorf("%q matches no NameGlob", n)
		}
	}
}

func TestKnown(t *testing.T) {
	if Known("nope") || !Known(SSH) || !Known(Other) {
		t.Error("Known")
	}
}
