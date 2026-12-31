package procinfo

import "strings"

// ThreadEnv is the environment variable that names the agent thread of a
// tool command. Codex sets it on each command that it runs, to the id of
// the thread (its conversation id). It is the only variable that capture
// reads from a process's environment for the identity record.
const ThreadEnv = "CODEX_THREAD_ID"

// threadMax bounds a thread id (a UUID has 36 bytes).
const threadMax = 64

// ThreadID is v when it can be a thread id (letters, digits, '-', '_', at
// most threadMax bytes), else "": the value comes from another program.
func ThreadID(v string) string {
	if v == "" || len(v) > threadMax {
		return ""
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return ""
		}
	}
	return v
}

// ThreadOf is the thread id in env ("NAME=value" strings), "" when none.
func ThreadOf(env []string) string {
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, ThreadEnv+"="); ok {
			return ThreadID(v)
		}
	}
	return ""
}
