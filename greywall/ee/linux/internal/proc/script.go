package proc

import (
	"path/filepath"
	"slices"
	"strings"
)

// ScriptFromArgv returns a known interpreter's file argument. It understands
// common options, including combined short flags and separate option values.
// Inline code, modules, stdin and unknown options produce no script: guessing
// can record program text or option values in profiles. Arguments after the
// filename belong to the script and are not parsed as interpreter options.
func ScriptFromArgv(argv []string) string {
	if len(argv) < 2 || !IsKnownInterpreter(argv[0]) {
		return ""
	}
	name := filepath.Base(argv[0])
	opts := interpreterOptions(name)
	runCommand := name == "bun" || name == "deno"
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		if arg == "" || arg == "-" {
			return ""
		}
		if arg == "--" {
			if i+1 < len(argv) && argv[i+1] != "-" {
				return argv[i+1]
			}
			return ""
		}
		if !strings.HasPrefix(arg, "-") {
			if runCommand {
				if arg == "run" {
					runCommand = false
					continue
				}
			}
			// Bun/Deno also accept commands, package tasks and remote modules.
			// Only explicit local filenames are identified here.
			if (name == "bun" || name == "deno") && (!strings.ContainsAny(arg, "./") || strings.Contains(arg, ":")) {
				return ""
			}
			return arg
		}
		skip, ok := opts.consume(arg)
		if !ok || i+skip >= len(argv) {
			return ""
		}
		i += skip
	}
	return ""
}

type scriptOptions struct {
	flags, values, stop                 string // short options, one character each
	longFlags, longValues, longOptional string // space-separated option names
}

func interpreterOptions(name string) scriptOptions {
	switch {
	case strings.HasPrefix(name, "python"):
		return scriptOptions{flags: "bBdEiIOPqRsSuvx", values: "WX", stop: "cmhV", longValues: "--check-hash-based-pycs"}
	case name == "node" || name == "nodejs":
		return scriptOptions{
			flags: "ci", values: "rC", stop: "ephv",
			longFlags:    "--check --interactive --no-warnings --trace-warnings --enable-source-maps --preserve-symlinks --preserve-symlinks-main --no-deprecation --trace-deprecation --throw-deprecation --watch",
			longValues:   "--require --import --loader --experimental-loader --conditions --input-type --env-file --env-file-if-exists --icu-data-dir --openssl-config --title --redirect-warnings",
			longOptional: "--inspect --inspect-brk --inspect-wait",
		}
	case name == "ruby":
		return scriptOptions{flags: "acdlnpsvw", values: "CEFIr", stop: "ehS", longFlags: "--debug --verbose --yydebug", longValues: "--encoding --external-encoding --internal-encoding"}
	case name == "perl":
		return scriptOptions{flags: "acfnpstwTUWX", values: "ImM", stop: "eEhvVS"}
	case name == "bun":
		return scriptOptions{
			values: "r", stop: "ephv", longFlags: "--watch --hot --smol --bun --no-install",
			longValues:   "--require --preload --env-file --cwd --config --conditions",
			longOptional: "--inspect --inspect-brk --inspect-wait",
		}
	case name == "deno":
		return scriptOptions{
			flags: "Aq", values: "c", stop: "hV", longFlags: "--allow-all --no-prompt --quiet --cached-only --no-config --no-lock",
			longValues:   "--config --import-map --cert --ext --seed --v8-flags",
			longOptional: "--allow-read --allow-write --allow-net --allow-env --allow-run --allow-ffi --allow-sys --deny-read --deny-write --deny-net --deny-env --deny-run --deny-ffi --deny-sys --watch --inspect --inspect-brk --inspect-wait --check",
		}
	}
	return scriptOptions{}
}

// consume reports whether a supported option consumes the following argument.
// Stop/unknown options intentionally have the same result: no script identity.
func (o scriptOptions) consume(arg string) (int, bool) {
	if strings.HasPrefix(arg, "--") {
		name, _, attached := strings.Cut(arg, "=")
		switch {
		case slices.Contains(strings.Fields(o.longValues), name):
			if attached {
				return 0, true
			}
			return 1, true
		case slices.Contains(strings.Fields(o.longOptional), name):
			return 0, true
		case slices.Contains(strings.Fields(o.longFlags), name):
			return 0, !attached
		default:
			return 0, false
		}
	}
	for j := 1; j < len(arg); j++ {
		switch {
		case strings.ContainsRune(o.stop, rune(arg[j])):
			return 0, false
		case strings.ContainsRune(o.values, rune(arg[j])):
			if j+1 < len(arg) {
				return 0, true // the rest of this token is the option's value
			}
			return 1, true
		case !strings.ContainsRune(o.flags, rune(arg[j])):
			return 0, false
		}
	}
	return 0, true
}

// maxScript bounds a script path: PATH_MAX is 4096, so a longer one is not a
// path. One argument can be 128 KiB (MAX_ARG_STRLEN), and a profile carries
// its script to the log and the profile queue.
const maxScript = 4096

// scriptPath normalizes a filename against the process's current cwd. This is
// advisory attribution: argv and cwd can change, and this does not authenticate
// script contents or resolve symlinks through the daemon's mount namespace.
// "" when the result is longer than maxScript.
func scriptPath(pid int, script string) string {
	if script == "" || len(script) > maxScript || strings.Contains(script, "://") {
		return ""
	}
	if filepath.IsAbs(script) {
		return filepath.Clean(script)
	}
	cwd := Cwd(pid)
	if cwd == "" {
		return ""
	}
	if p := filepath.Join(cwd, script); len(p) <= maxScript {
		return p
	}
	return ""
}
