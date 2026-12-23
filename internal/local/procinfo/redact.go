package procinfo

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/GreyhavenHQ/greywatch/internal/local/redact"
)

// Argument limits: each argument is cut at MaxArgBytes, argv at MaxArgs
// entries.
const (
	MaxArgBytes = 1 << 10
	MaxArgs     = 64
)

// secretWords make a flag or variable name secret when one of its words
// (split at "-", "_", "." and camelCase, lower case) is one of them.
var secretWords = map[string]bool{
	"token": true, "secret": true, "password": true, "passwd": true, "passphrase": true,
	"credential": true, "credentials": true, "cookie": true, "authorization": true, "auth": true,
	"pass": true, "pwd": true, "pw": true, "apikey": true, "accesstoken": true, "authtoken": true,
	"secretkey": true, "privatekey": true, "accesskey": true, "clientsecret": true,
	"refreshtoken": true, "sessiontoken": true, "bearer": true,
}

// secretSuffix reports a word that ends in a secret word (PGPASSWORD,
// dbpassword, githubtoken).
func secretSuffix(w string) bool {
	for _, s := range [...]string{"password", "passwd", "passphrase", "token", "secret"} {
		if len(w) > len(s) && strings.HasSuffix(w, s) {
			return true
		}
	}
	return false
}

// keyWords make "<word>-key" secret (api-key, access-key, ...).
var keyWords = map[string]bool{
	"api": true, "access": true, "private": true, "signing": true, "encryption": true,
	"master": true, "session": true, "client": true, "account": true, "subscription": true,
}

// notSecretLast: a name ending in one of these names a place or a kind, not
// the secret itself (--password-file, --token-url, --auth-type).
var notSecretLast = map[string]bool{
	"file": true, "path": true, "dir": true, "stdin": true, "env": true, "prompt": true,
	"url": true, "uri": true, "type": true, "endpoint": true, "name": true, "method": true,
	"mode": true, "length": true, "len": true, "cmd": true, "command": true, "helper": true,
	"store": true, "source": true, "var": true,
}

// shortSecret are the short flags that carry a secret, per tool (argv[0]
// base name as toolName gives it). attached: only the "-pVALUE" form
// (mysql's "-p" alone prompts, and the next argument is the database).
var shortSecret = map[string]struct {
	flag     string
	attached bool
}{
	"mysql":         {"p", true},
	"mysqldump":     {"p", true},
	"mysqladmin":    {"p", true},
	"mysqlimport":   {"p", true},
	"mysqlshow":     {"p", true},
	"mysqlcheck":    {"p", true},
	"mariadb":       {"p", true},
	"mariadb-dump":  {"p", true},
	"mariadb-admin": {"p", true},
	"sshpass":       {"p", false},
	"redis-cli":     {"a", false},
	"keydb-cli":     {"a", false},
}

// tokenPatterns are credential formats that are redacted wherever they occur.
var tokenPatterns = regexp.MustCompile(strings.Join([]string{
	`gh[pousr]_[A-Za-z0-9]{20,}`,
	`github_pat_[A-Za-z0-9_]{20,}`,
	`glpat-[A-Za-z0-9_\-]{20,}`,
	`sk-ant-[A-Za-z0-9_\-]{10,}`,
	`sk-[A-Za-z0-9_\-]{16,}`,
	`xox[abprs]-[A-Za-z0-9\-]{10,}`,
	`(?:AKIA|ASIA)[0-9A-Z]{16}`,
	`AIza[0-9A-Za-z_\-]{35}`,
	`npm_[A-Za-z0-9]{36}`,
	`eyJ[A-Za-z0-9_\-]{5,}\.eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]+`,
}, "|"))

// bearer is "Bearer <token>".
var bearer = regexp.MustCompile(`(?i)\b(bearer)\s+([A-Za-z0-9._~+/=\-]{8,})`)

// userinfo is the password of a URL's user info (scheme://user:pass@host).
// Neither part runs over "/", "?" or "#": an "@" in the path, query or
// fragment is not user info.
var userinfo = regexp.MustCompile(`(://[^/?#\s:@]*:)([^/?#\s@]+)@`)

// redactedMark starts a redacted value (redact.Value): its ":" must not
// read as a user:password separator when a string is checked again.
const redactedMark = "[redacted:"

// userToken is a web URL's user info without a password, a token in
// practice (https://TOKEN@github.com/…). ssh://git@host keeps its user.
var userToken = regexp.MustCompile(`(?i)(\b(?:https?|ftps?)://)([^/?#\s:@]+)@`)

// Redact returns argv with credentials replaced by "[redacted:N]": values of secret-named flags (--token x,
// --password=x, -p for known tools), name=value pairs with a secret name,
// "Name: value" headers with a credential header name, bearer tokens, URL
// passwords and query secrets, and known token formats. Each argument is cut
// at MaxArgBytes, argv at MaxArgs entries. The input is not modified.
//
// An argument with white space is a command string (sh -c,
// pwsh -Command, ssh host "…"): its words are redacted by the same
// rules, per command, nested strings to maxShellDepth (secrets inside them were kept).
func Redact(args []string) []string {
	if args == nil {
		return nil
	}
	out := redactArgs(args[:min(len(args), MaxArgs)], 0)
	for i := range out {
		out[i] = cut(out[i])
	}
	return out
}

// maxShellDepth bounds nested command strings (sh -c "bash -c '…'").
const maxShellDepth = 3

// redactArgs redacts one command's arguments (args[0] is the program). A
// wrapper in front (sudo, env, xargs, pwsh -Command, shell
// keywords) and its own options are redacted as one command, the program it
// runs as another, so the program's short flags (mysql -p) are found behind
// it. A first argument with white space after the wrappers is a command
// string (pwsh -Command "…"), wherever it stands: it is
// redacted with the last wrapper's syntax, and a program path with spaces
// comes through it unchanged. pwsh's $NAME = value is also found when
// it comes as separate arguments.
func redactArgs(args []string, depth int) []string {
	t, w := toolStart(args)
	if t == 0 || t >= len(args) {
		return redactCmd(args, depth)
	}
	head := redactCmd(args[:t], depth)
	tail := redactCmd(args[t:], depth)
	if strings.ContainsAny(args[t], " \t\n") {
		// Position 0 of tail is a program name and skips the command
		// string pass; run it here (with an argument
		// after the string, a wrapper's "mysql -p… db" extra kept the secret).
		tail[0] = redactCmd([]string{w, args[t]}, depth)[1]
	}
	if syntaxOf(w) == synPS {
		redactPSArgs(args[t:], tail)
	}
	return append(head, tail...)
}

// wrapper is a program or shell keyword that runs the command after it.
// Its options start with opt ("-" when 0); vals are the options that take a
// separate value, end the options after which the command follows (pwsh -Command),
// pos the plain words before the command, assign whether NAME=value words
// come first, fold whether options ignore case.
type wrapper struct {
	vals, end    string
	pos          int
	opt          byte
	assign, fold bool
}

// psWrapper is pwsh and powershell: -Command, -File and their short forms
// end the options. powershell.exe also runs from a Linux shell (WSL).
var psWrapper = wrapper{
	fold: true,
	vals: " -executionpolicy -ep -ex -windowstyle -w -win -version -v -outputformat -of -o -inputformat -if -inp" +
		" -configurationname -config -workingdirectory -wd -psconsolefile -settingsfile" +
		" -encodedcommand -enc -ec -e -encodedarguments -ea ",
	end: " -command -c -file -f -commandwithargs -cwa ",
}

var wrappers = map[string]wrapper{
	"sudo":       {vals: " -u -g -C -h -p -U -r -t -D -T -R --user --group --close-from --host --prompt --other-user --role --type --chdir --command-timeout --chroot ", assign: true},
	"doas":       {vals: " -u -C "},
	"env":        {vals: " -u -C -S --unset --chdir --split-string ", assign: true},
	"nice":       {vals: " -n --adjustment "},
	"timeout":    {vals: " -s -k --signal --kill-after ", pos: 1},
	"time":       {vals: " -f -o --format --output "},
	"exec":       {vals: " -a "},
	"xargs":      {vals: " -n -L -P -I -d -E -s -a --max-args --max-lines --max-procs --replace --delimiter --eof --max-chars --arg-file --process-slot-var "},
	"cmd":        {opt: '/', fold: true, end: " /c /k /r "},
	"powershell": psWrapper,
	"pwsh":       psWrapper,
	"nohup":      {}, "setsid": {}, "command": {}, "builtin": {},
	"if": {}, "then": {}, "else": {}, "elif": {}, "do": {}, "while": {}, "until": {}, "!": {}, "{": {},
}

// toolStart returns the index of the program that args runs behind its
// wrappers (0 without a wrapper, len(args) when nothing follows them) and
// the last wrapper's name.
func toolStart(args []string) (int, string) {
	k, last := 0, ""
	for k < len(args) {
		name := toolName(args[k])
		w, ok := wrappers[name]
		if !ok {
			break
		}
		last = name
		k = w.skip(args, k+1)
	}
	return k, last
}

// skip returns the index after the wrapper's own options and words.
func (w wrapper) skip(args []string, k int) int {
	opt := byte('-')
	if w.opt != 0 {
		opt = w.opt
	}
	pos := w.pos
	for k < len(args) {
		a := args[k]
		key := a
		if w.fold {
			key = strings.ToLower(a)
		}
		switch {
		case a == "--":
			return k + 1
		case len(a) > 1 && a[0] == opt:
			k++
			if strings.Contains(w.end, " "+key+" ") {
				return k
			}
			if strings.Contains(w.vals, " "+key+" ") {
				k++
			}
		case w.assign && isAssign(a):
			k++
		case pos > 0:
			pos--
			k++
		default:
			return k
		}
	}
	return k
}

// redactCmd redacts one command's arguments (args[0] is the program).
func redactCmd(args []string, depth int) []string {
	tool := ""
	if len(args) > 0 {
		tool = toolName(args[0])
	}
	out := make([]string, len(args))
	next := nextPlain
	for i, a := range args {
		if next != nextPlain && (!strings.HasPrefix(a, "-") || a == "-") {
			if next == nextSecret {
				out[i] = redact.Value(len(a))
			} else {
				out[i] = redactUserPass(a)
			}
			next = nextPlain
			continue
		}
		out[i], next = redactArg(tool, a, i, depth)
	}
	return out
}

// What the next argument is.
const (
	nextPlain    = iota
	nextSecret   // the value of a secret flag
	nextUserPass // curl's user:password
)

// curlUser are curl's flags that take user:password.
var curlUser = map[string]bool{"-u": true, "--user": true, "-U": true, "--proxy-user": true}

// curlBool are curl short flags without a value, which may come before -u
// in one cluster ("-su user:pass", "-sSuuser:pass").
const curlBool = "sSvfLkiIgGjJnNqR"

// redactArg redacts one argument and says what the next one is.
func redactArg(tool, a string, i, depth int) (string, int) {
	if i > 0 && strings.HasPrefix(a, "-") && len(a) > 1 {
		if tool == "curl" {
			if curlUser[a] {
				return a, nextUserPass
			}
			if f, v, ok := strings.Cut(a, "="); ok && curlUser[f] {
				return f + "=" + redactUserPass(v), nextPlain
			}
			if !strings.HasPrefix(a, "--") {
				if u := strings.IndexAny(a, "uU"); u > 0 && strings.Trim(a[1:u], curlBool) == "" {
					if u == len(a)-1 {
						return a, nextUserPass
					}
					return a[:u+1] + redactUserPass(a[u+1:]), nextPlain
				}
			}
		}
		if s, next, ok := redactFlag(tool, a); ok {
			if next {
				return s, nextSecret
			}
			return s, nextPlain
		}
	}
	if i > 0 {
		if s, ok := redactAssign(a); ok {
			return s, nextPlain
		}
		if s, ok := redactHeader(a); ok {
			return s, nextPlain
		}
		a = redactShell(a, depth, tool)
	}
	return redactInline(a), nextPlain
}

// redactShell redacts the words of a command string (an argument with white
// space) that tool runs. Each command (between ;, &, |, newlines,
// parentheses and backquotes) is redacted as argv; leading NAME=value words
// are assignments. A changed quoted word keeps its quotes; the rest of the
// string is kept as written. Strings of the other shells are split by their
// own rules (syntaxOf), and pwsh's $env:NAME = value is an assignment.
func redactShell(a string, depth int, tool string) string {
	if depth >= maxShellDepth || !strings.ContainsAny(a, " \t\n") {
		return a
	}
	syn := syntaxOf(tool)
	if syn == synPS {
		a = redactPSEnv(a)
	}
	words := shellWords(a, syn)
	vals := make([]string, len(words))
	for i, w := range words {
		vals[i] = w.val
	}
	red := make([]string, len(words))
	copy(red, vals)
	for start := 0; start < len(words); {
		end := start
		for end < len(words) && !words[end].sep {
			end++
		}
		j := start
		for ; j < end && isAssign(vals[j]); j++ {
			if s, ok := redactAssign(vals[j]); ok {
				red[j] = s
			} else {
				red[j] = redactInline(vals[j])
			}
		}
		copy(red[j:end], redactArgs(vals[j:end], depth+1))
		start = end + 1
	}
	var b strings.Builder
	last := 0
	for i, w := range words {
		if red[i] == vals[i] {
			continue
		}
		raw := a[w.start:w.end]
		b.WriteString(a[last:w.start])
		if q := raw[0]; len(raw) >= 2 && (q == '\'' || q == '"') && raw[len(raw)-1] == q && raw[1:len(raw)-1] == w.val {
			b.WriteByte(q)
			b.WriteString(red[i])
			b.WriteByte(q)
		} else {
			b.WriteString(red[i])
		}
		last = w.end
	}
	if last == 0 {
		return a
	}
	b.WriteString(a[last:])
	return b.String()
}

// isAssign reports a NAME=value word (a shell variable assignment).
func isAssign(w string) bool {
	eq := strings.IndexByte(w, '=')
	if eq <= 0 {
		return false
	}
	for i, r := range w[:eq] {
		letter := r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		if !letter && (i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// shellWord is one word of a command string: its bytes in the string, its
// value without quotes and escapes, or a command separator.
type shellWord struct {
	start, end int
	val        string
	sep        bool
}

// Command string syntaxes: POSIX shell, cmd, pwsh.
const (
	synPOSIX = iota
	synCmd
	synPS
)

// syntaxOf is the syntax of the command strings that tool runs.
func syntaxOf(tool string) int {
	switch tool {
	case "cmd":
		return synCmd
	case "powershell", "pwsh":
		return synPS
	}
	return synPOSIX
}

// psEnv is pwsh's $NAME = value or $env:NAME = value, with or
// without spaces and quotes.
var psEnv = regexp.MustCompile(`(?i)(\$(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)('[^']*'|"[^"]*"|[^\s;|&)'"]+)`)

// redactPSEnv redacts the value of a $NAME = value with a secret name.
func redactPSEnv(a string) string {
	return psEnv.ReplaceAllStringFunc(a, func(m string) string {
		sm := psEnv.FindStringSubmatch(m)
		if !secretName(sm[2]) {
			return m
		}
		return sm[1] + quotedValue(sm[3])
	})
}

// psVar is an argument that starts a pwsh assignment: $NAME, $NAME=
// or $NAME=value.
var psVar = regexp.MustCompile(`(?i)^\$(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(=.*)?$`)

// redactPSArgs redacts in out the values of $NAME = value assignments with
// a secret name that came as separate arguments ($password, =,
// 'x'). in are the arguments as captured, out as redacted so far: a command
// string is left as the shell pass made it.
func redactPSArgs(in, out []string) {
	for k, a := range in {
		if strings.ContainsAny(a, " \t\r\n") {
			continue // a command string: its words were redacted, $NAME= too
		}
		m := psVar.FindStringSubmatch(a)
		if m == nil || !secretName(m[1]) {
			continue
		}
		switch {
		case len(m[2]) > 1:
			out[k] = redactPSEnv(out[k])
		case m[2] == "=" && k+1 < len(in):
			out[k+1] = quotedValue(in[k+1])
		case k+2 < len(in) && in[k+1] == "=":
			out[k+2] = quotedValue(in[k+2])
		case k+1 < len(in) && len(in[k+1]) > 1 && in[k+1][0] == '=':
			out[k+1] = "=" + quotedValue(in[k+1][1:])
		}
	}
}

// quotedValue redacts v and keeps the quotes around it.
func quotedValue(v string) string {
	if v == "" {
		return v
	}
	if q := v[0]; len(v) >= 2 && (q == '\'' || q == '"') && v[len(v)-1] == q {
		return string(q) + redact.Value(len(v)-2) + string(q)
	}
	return redact.Value(len(v))
}

// shellWords splits a command string without expansions: white space
// separates words, quotes group, and ;, &, |, newlines and parentheses
// outside quotes separate commands. POSIX: backslashes escape and
// backquotes separate too. cmd and pwsh: a backslash is a path separator,
// not an escape; cmd has no single quotes.
func shellWords(a string, syn int) []shellWord {
	var words []shellWord
	var b strings.Builder
	start, in := -1, false
	end := func(i int) {
		if in {
			words = append(words, shellWord{start: start, end: i, val: b.String()})
			b.Reset()
			in = false
		}
	}
	for i := 0; i < len(a); i++ {
		c := a[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			end(i)
			continue
		case strings.IndexByte(";&|\n()", c) >= 0 || c == '`' && syn == synPOSIX:
			end(i)
			words = append(words, shellWord{start: i, end: i + 1, val: string(c), sep: true})
			continue
		}
		if !in {
			start, in = i, true
		}
		switch {
		case c == '\'' && syn != synCmd:
			j := strings.IndexByte(a[i+1:], '\'')
			if j < 0 {
				j = len(a) - i - 1
			}
			b.WriteString(a[i+1 : i+1+j])
			i += j + 1
		case c == '"':
			for i++; i < len(a) && a[i] != '"'; i++ {
				if a[i] == '\\' && i+1 < len(a) && syn == synPOSIX {
					i++
				}
				b.WriteByte(a[i])
			}
		case c == '\\' && syn == synPOSIX:
			if i+1 < len(a) {
				i++
				b.WriteByte(a[i])
			}
		default:
			b.WriteByte(c)
		}
	}
	end(len(a))
	return words
}

// redactFlag handles "--name=value", "--name value", "-name=value" and the
// tools' short flags.
func redactFlag(tool, a string) (string, bool, bool) {
	if sf, ok := shortSecret[tool]; ok && !strings.HasPrefix(a, "--") && strings.HasPrefix(a[1:], sf.flag) {
		rest := a[1+len(sf.flag):]
		switch {
		case rest == "" && !sf.attached:
			return a, true, true
		case rest != "":
			rest = strings.TrimPrefix(rest, "=")
			return a[:len(a)-len(rest)] + redact.Value(len(rest)), false, true
		}
	}
	name := strings.TrimLeft(a, "-")
	val, hasVal := "", false
	if eq := strings.IndexByte(name, '='); eq >= 0 {
		name, val, hasVal = name[:eq], name[eq+1:], true
	}
	// A name with white space is a command string that starts with "-",
	// not a flag (found by FuzzRedactShell: "-passA ; tool --password X").
	if strings.ContainsAny(name, " \t\r\n") || !secretName(name) {
		return "", false, false
	}
	if !hasVal {
		return a, true, true
	}
	return a[:len(a)-len(val)] + redact.Value(len(val)), false, true
}

// redactUserPass redacts curl's "user:password": the password, a user
// name in a known token format (-u ghp_…:x-oauth-basic), and the user of
// "user:" with no password, which is an API key by convention (-u KEY:).
func redactUserPass(v string) string {
	c := strings.IndexByte(v, ':')
	if c < 0 {
		return redactTokens(v)
	}
	if c == len(v)-1 {
		return redact.Value(c) + ":"
	}
	return redactTokens(v[:c]) + ":" + redact.Value(len(v)-c-1)
}

// redactTokens redacts the known token formats in s.
func redactTokens(s string) string {
	return tokenPatterns.ReplaceAllStringFunc(s, func(m string) string { return redact.Value(len(m)) })
}

// redactAssign handles NAME=value with a secret name (env-style arguments,
// docker -e, make variables).
func redactAssign(a string) (string, bool) {
	eq := strings.IndexByte(a, '=')
	if eq <= 0 {
		return "", false
	}
	name := a[:eq]
	for _, r := range name {
		if !nameRune(r) {
			return "", false
		}
	}
	if !secretName(name) {
		return "", false
	}
	return a[:eq+1] + redact.Value(len(a)-eq-1), true
}

// nameRune reports a rune allowed in a NAME=value name.
func nameRune(r rune) bool {
	switch {
	case r == '_', r == '-', r == '.':
		return true
	case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		return true
	}
	return false
}

// redactHeader handles "Name: value" (curl -H) with a credential header.
func redactHeader(a string) (string, bool) {
	c := strings.IndexByte(a, ':')
	if c <= 0 || strings.ContainsAny(a[:c], " \t/") {
		return "", false
	}
	if !redact.IsSensitiveHeader(a[:c]) {
		return "", false
	}
	v := strings.TrimLeft(a[c+1:], " \t")
	return a[:len(a)-len(v)] + redact.Value(len(v)), true
}

// redactInline redacts credentials inside a free-form argument.
func redactInline(a string) string {
	a = userinfo.ReplaceAllStringFunc(a, func(m string) string {
		if strings.Contains(m, redactedMark) { // a command string's word, done
			return m
		}
		sm := userinfo.FindStringSubmatch(m)
		return sm[1] + redact.Value(len(sm[2])) + "@"
	})
	a = userToken.ReplaceAllStringFunc(a, func(m string) string {
		if strings.Contains(m, redactedMark) {
			return m
		}
		sm := userToken.FindStringSubmatch(m)
		return sm[1] + redact.Value(len(sm[2])) + "@"
	})
	a = redactTokens(a)
	a = bearer.ReplaceAllStringFunc(a, func(m string) string {
		sm := bearer.FindStringSubmatch(m)
		return m[:len(m)-len(sm[2])] + redact.Value(len(sm[2]))
	})
	if strings.Contains(a, "?") {
		a = redact.URI(a)
	}
	return a
}

func secretName(name string) bool {
	words := nameWords(name)
	if len(words) == 0 || words[0] == "no" || notSecretLast[words[len(words)-1]] {
		return false
	}
	for i, w := range words {
		if secretWords[w] || secretSuffix(w) {
			return true
		}
		if w == "key" && i > 0 && keyWords[words[i-1]] {
			return true
		}
	}
	return false
}

// nameWords splits a name at "-", "_", "." and lower-to-upper case changes,
// in lower case: "apiKey" and "API_KEY" are both [api key].
func nameWords(name string) []string {
	var words []string
	var b strings.Builder
	var prev rune
	flush := func() {
		if b.Len() > 0 {
			words = append(words, strings.ToLower(b.String()))
			b.Reset()
		}
	}
	for _, r := range name {
		switch {
		case r == '-' || r == '_' || r == '.':
			flush()
		case r >= 'A' && r <= 'Z' && prev >= 'a' && prev <= 'z':
			flush()
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
		prev = r
	}
	flush()
	return words
}

// toolName is argv[0]'s base name, lower case, without ".exe" and with "\"
// as a separator too: WSL and Wine run such programs on Linux and macOS, and
// their secrets are redacted by the same rules.
func toolName(arg0 string) string {
	b := strings.ToLower(filepath.Base(strings.ReplaceAll(arg0, `\`, "/")))
	return strings.TrimSuffix(b, ".exe")
}

// cut shortens a to MaxArgBytes on a rune boundary, ending with "…".
func cut(a string) string {
	if len(a) <= MaxArgBytes {
		return a
	}
	const ell = "…"
	n := MaxArgBytes - len(ell)
	for n > 0 && !utf8.RuneStart(a[n]) {
		n--
	}
	return a[:n] + ell
}
