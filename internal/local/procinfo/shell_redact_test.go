package procinfo

import (
	"strings"
	"testing"
)

// Secrets inside a shell command string, in attached curl user flags, and
// in a URL's user-only user info. 8 of 9 such forms kept the secret.
var shellSecretCases = []struct {
	name string
	argv []string
}{
	{"bash -c --password=", []string{"bash", "-c", "mysql --password=S3CRETVAL db"}},
	{"bash -c --password space", []string{"bash", "-c", "mysql --password S3CRETVAL db"}},
	{"bash -c mysql -p", []string{"bash", "-c", "mysql -pS3CRETVAL db"}},
	{"sh -c env prefix", []string{"sh", "-c", "PGPASSWORD=S3CRETVAL psql -h db"}},
	{"sh -c export", []string{"sh", "-c", "export API_TOKEN=S3CRETVAL; ./run"}},
	{"sh -c curl -u", []string{"sh", "-c", "curl -u user:S3CRETVAL https://x.example"}},
	{"sh -c quoted header", []string{"sh", "-c", `curl -H "X-Api-Key: S3CRETVAL" https://x.example`}},
	{"sh -c nested", []string{"sh", "-c", `bash -c 'redis-cli -a S3CRETVAL ping'`}},
	{"sh -c after &&", []string{"sh", "-c", "cd /tmp && sshpass -p S3CRETVAL ssh h"}},
	{"curl -uuser:pass", []string{"curl", "-uuser:S3CRETVAL", "https://x.example"}},
	{"curl -Uuser:pass", []string{"curl", "-Uuser:S3CRETVAL", "https://x.example"}},
	{"https token@host", []string{"git", "clone", "https://S3CRETVAL@github.com/o/r"}},
	{"sh -c token@host", []string{"sh", "-c", "git clone https://S3CRETVAL@github.com/o/r"}},
	// Programs that WSL and Wine run: ".exe" names, "\" paths.
	{"exe path", []string{"/mnt/c/tools/redis-cli.exe", "-a", "S3CRETVAL"}},
	{"backslash path", []string{`Z:\tools\redis-cli.exe`, "-a", "S3CRETVAL"}},
	{"powershell.exe -Command", []string{"powershell.exe", "-Command", "Invoke-Thing -Token S3CRETVAL"}},
	{"powershell $env: quoted", []string{"powershell", "-Command", `$env:API_TOKEN='S3CRETVAL'; ./run`}},
	{"pwsh.exe $env: spaced", []string{"pwsh.exe", "-Command", `$env:API_TOKEN = "S3CRETVAL"; ./run`}},
	{"pwsh -Command", []string{"pwsh", "-Command", "Invoke-Thing -Token S3CRETVAL"}},
	{"pwsh $env: quoted", []string{"pwsh", "-Command", `$env:API_TOKEN='S3CRETVAL'; ./run`}},
	{"pwsh $env: spaced", []string{"pwsh", "-Command", `$env:API_TOKEN = "S3CRETVAL"; ./run`}},
	{"pwsh $env: bare", []string{"pwsh", "-Command", `$env:API_TOKEN=S3CRETVAL; ./run`}},
	{"sh -c sudo", []string{"sh", "-c", "sudo mysql -pS3CRETVAL db"}},
	{"sh -c sudo -u", []string{"sh", "-c", "sudo -u root mysql -pS3CRETVAL db"}},
	{"sh -c env", []string{"sh", "-c", "env LANG=C mysql -pS3CRETVAL db"}},
	{"sh -c if", []string{"sh", "-c", "if mysql -pS3CRETVAL db; then echo ok; fi"}},
	{"sh -c brace", []string{"sh", "-c", "{ mysql -pS3CRETVAL db; }"}},
	{"sh -c backquotes", []string{"sh", "-c", "echo `mysql -pS3CRETVAL db`"}},
	{"sh -c backquotes in quotes", []string{"sh", "-c", "echo \"x `mysql -pS3CRETVAL db`\""}},
	{"sh -c timeout nice", []string{"sh", "-c", "timeout 30 nice -n 5 redis-cli -a S3CRETVAL ping"}},
	{"sudo mysql", []string{"sudo", "mysql", "-pS3CRETVAL"}},
	{"sudo -p prompt", []string{"sudo", "-p", "Pass:", "mysql", "-pS3CRETVAL", "db"}},
	{"sudo curl -u", []string{"sudo", "curl", "-u", "user:S3CRETVAL", "https://x"}},
	{"exec mysql", []string{"exec", "mysql", "-pS3CRETVAL"}},
	{"curl -u token user", []string{"curl", "-u", "ghp_S3CRETVALabcdefghijklmnopqrstu:x-oauth-basic", "https://x"}},
	{"curl -u KEY:", []string{"curl", "-u", "S3CRETVAL:", "https://x"}},
	{"curl -uKEY:", []string{"curl", "-uS3CRETVAL:", "https://x"}},
	// cmd: a command string, an apostrophe, split arguments.
	{"cmd string", []string{"cmd.exe", "/c", "redis-cli -a S3CRETVAL ping"}},
	{"cmd apostrophe", []string{"cmd.exe", "/c", `echo it's & D:\db\redis-cli.exe -a S3CRETVAL`}},
	{"cmd split", []string{"cmd.exe", "/c", "mysql", "-pS3CRETVAL", "db"}},
	{"cmd options split", []string{"/mnt/c/tools/cmd.exe", "/d", "/s", "/C", "curl", "-u", "user:S3CRETVAL", "https://x"}},
	// pwsh with split arguments, pwsh variables, xargs.
	{"powershell -Command split", []string{"powershell.exe", "-Command", "mysql", "-pS3CRETVAL", "db"}},
	{"powershell options split", []string{"powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "curl.exe", "-u", "user:S3CRETVAL", "x"}},
	{"powershell $var = split", []string{"powershell.exe", "-Command", "$password", "=", "'S3CRETVAL';", "./run"}},
	{"powershell $var= split", []string{"powershell.exe", "-Command", "$password=", "S3CRETVAL"}},
	{"powershell $var =x split", []string{"powershell.exe", "-Command", "$password", "=S3CRETVAL"}},
	{"powershell $env: split", []string{"powershell.exe", "-Command", "$env:API_TOKEN='S3CRETVAL';", "./run"}},
	{"pwsh -Command split", []string{"pwsh", "-Command", "mysql", "-pS3CRETVAL", "db"}},
	{"pwsh options split", []string{"pwsh", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "curl", "-u", "user:S3CRETVAL", "x"}},
	{"pwsh $var = split", []string{"pwsh", "-Command", "$password", "=", "'S3CRETVAL';", "./run"}},
	{"pwsh $var= split", []string{"pwsh", "-Command", "$password=", "S3CRETVAL"}},
	{"pwsh $var =x split", []string{"pwsh", "-Command", "$password", "=S3CRETVAL"}},
	{"pwsh $env: split", []string{"pwsh", "-Command", "$env:API_TOKEN='S3CRETVAL';", "./run"}},
	{"pwsh $var string", []string{"pwsh", "-Command", "$password = 'S3CRETVAL'; ./run"}},
	{"pwsh $camelCase", []string{"pwsh", "-Command", "$apiToken='S3CRETVAL'"}},
	{"pwsh -File args", []string{"pwsh", "-File", "deploy.ps1", "-Password", "S3CRETVAL"}},
	{"sh -c xargs", []string{"sh", "-c", "echo db | xargs mysql -pS3CRETVAL"}},
	{"xargs -n", []string{"xargs", "-n", "1", "mysql", "-pS3CRETVAL"}},
	{"xargs -I", []string{"xargs", "-I", "{}", "redis-cli", "-a", "S3CRETVAL", "get", "{}"}},
}

// Each case is also checked with an argument after it and behind a
// wrapper: where a secret stands in argv must not decide whether it is
// found (a wrapper's "mysql -p… db" extra kept the secret once
// the string was no longer the last argument).
func TestRedactShellStrings(t *testing.T) {
	for _, c := range shellSecretCases {
		for _, argv := range shellVariants(c.argv) {
			out := strings.Join(Redact(argv), " ")
			if strings.Contains(out, "S3CRETVAL") {
				t.Errorf("%s: kept: %s", c.name, out)
			}
		}
	}
}

// shellVariants returns argv, argv with arguments after it, and argv behind
// the wrappers.
func shellVariants(argv []string) [][]string {
	vs := [][]string{
		argv,
		append(append([]string{}, argv...), "extra"),
		append(append([]string{}, argv...), "-Verbose", "x y"),
	}
	for _, w := range [][]string{{"sudo"}, {"env", "LANG=C"}, {"nohup"}, {"timeout", "30"}} {
		vs = append(vs, append(append([]string{}, w...), argv...))
	}
	return vs
}

// Words that are not secrets stay readable.
func TestRedactShellStringsKeep(t *testing.T) {
	for _, c := range []struct{ in, keep string }{
		{"mysql --password-file=/etc/p db", "--password-file=/etc/p"},
		{"cd /tmp && make test", "cd /tmp && make test"},
		{"ssh://git@github.com/o/r", "git@github.com"},
		{`echo "hello world"; ls -la`, `echo "hello world"; ls -la`},
		{"curl -u user:S3CRETVAL https://x.example", "curl -u user:"},
		{"git clone https://S3CRETVAL@github.com/o/r", "git clone https://[redacted:9]@github.com/o/r"}, // once, not twice
	} {
		out := Redact([]string{"sh", "-c", c.in})[2]
		if !strings.Contains(out, c.keep) {
			t.Errorf("%q: got %q, want it to keep %q", c.in, out, c.keep)
		}
	}
}

// An "@" in a URL's query or fragment is not user info: the host stays
// (https://example.com?email=a@b.com lost its host).
func TestRedactURLKeepsHost(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"https://example.com?email=a@b.com", "https://example.com?email=a@b.com"},
		{"https://example.com#frag@x", "https://example.com#frag@x"},
		{"https://example.com:8080?x=a@b", "https://example.com:8080?x=a@b"},
		{"https://u:S3CRETVAL@example.com/p?x=a@b", "https://u:[redacted:9]@example.com/p?x=a@b"},
		{"https://S3CRETVAL@example.com/p#a@b", "https://[redacted:9]@example.com/p#a@b"},
	} {
		if got := Redact([]string{"curl", c.in})[1]; got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}

// curl's user: a plain user name stays, the separator stays.
func TestRedactCurlUserKeep(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"user", "user"},
		{"user:S3CRETVAL", "user:[redacted:9]"},
		{"S3CRETVAL:", "[redacted:9]:"},
	} {
		if got := Redact([]string{"curl", "-u", c.in, "https://x"})[2]; got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}

// A wrapper's own option values, paths and other variables stay readable.
func TestRedactWrapperKeep(t *testing.T) {
	for _, in := range [][]string{
		{"sudo", "-u", "postgres", "env", "LANG=C", "timeout", "30", "psql", "-d", "app"},
		{"powershell.exe", "-Command", "$password=", ""},
		{"pwsh", "-Command", "$path", "=", `'/x'`},
		{"pwsh", "-Command", `$path = '/x'; $env:PATH = '/y'`},
		{"pwsh", "-Command", "$password=", ""},
		{"pwsh", "-NoLogo"},
		{"xargs", "-0", "-n", "1", "rm"},
	} {
		if got := strings.Join(Redact(in), " "); got != strings.Join(in, " ") {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

// Any command string: no panic, and a secret flag's value in it is gone.
func FuzzRedactShell(f *testing.F) {
	for _, c := range shellSecretCases {
		f.Add(c.argv[len(c.argv)-1])
	}
	f.Add(`a 'b`)
	f.Add(`a "b\`)
	f.Add(`a \`)
	f.Add(`'' "" ; && | ( )`)
	f.Add("echo `a` b")
	f.Add("sudo -u")
	f.Add("env A=")
	f.Fuzz(func(t *testing.T, s string) {
		_ = Redact([]string{"sh", "-c", s})
		const mark = "Q7ZK9W3MARK"
		if strings.Contains(s, mark) || strings.ContainsAny(s, `'"\\`+"`") {
			return // an open quote or escape can take the separator
		}
		cmd := s + " ; tool --password " + mark
		for _, argv := range [][]string{
			{"sh", "-c", cmd},
			{"sh", "-c", cmd, "extra"},
			{"cmd.exe", "/c", cmd},
			{"cmd.exe", "/d", "/c", cmd, "extra"},
			{"powershell.exe", "-Command", cmd},
			{"powershell.exe", "-NoProfile", "-Command", cmd, "-Verbose"},
			{"pwsh", "-Command", cmd},
			{"pwsh", "-NoProfile", "-Command", cmd, "-Verbose"},
			{"sudo", "sh", "-c", cmd},
		} {
			if out := strings.Join(Redact(argv), " "); strings.Contains(out, mark) {
				t.Fatalf("%q: kept: %q", argv[:len(argv)-1], out)
			}
		}
	})
}
