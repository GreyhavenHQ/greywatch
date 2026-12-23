package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Whether a process has Greywatch's
// certificate variables, from the session (Settings.CAEnvSession) or from
// ca-env.sh. A program that rejected our leaf without them is tried again in a
// process with them (bypass.Learned.Applies).

// hasCertVars reads pid's environment as it was at its start (KERN_PROCARGS2).
// false when it cannot be read: macOS gives none for its own programs and for
// some others (Chrome).
func hasCertVars(pid int) bool {
	if pid <= 0 {
		return false
	}
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	has, shown := certVarsIn(b)
	if err != nil || !shown {
		unreadable.log(pid, err)
	}
	return err == nil && has
}

// unreadable logs an environment that cannot be read, at most once a minute:
// without it a learned bypass would stay for a program that has the variables
// and nothing would say why.
var unreadable unreadableLog

type unreadableLog struct {
	mu   sync.Mutex
	last time.Time
}

func (u *unreadableLog) log(pid int, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if time.Since(u.last) < time.Minute {
		return
	}
	u.last = time.Now()
	why := "macOS does not show it"
	if err != nil {
		why = err.Error()
	}
	logf(catCore, "certificate variables: the environment of pid %d cannot be read (%s); a learned bypass of its program stays", pid, why)
}

// certVarsIn looks through a KERN_PROCARGS2 buffer (argc, the exec path, NUL
// padding, argc arguments, the environment) for a variable that names one of
// our bundles. Arguments are skipped: a program can print such text. shown:
// the buffer has an environment at all.
func certVarsIn(b []byte) (has, shown bool) {
	if len(b) < 4 {
		return false, false
	}
	argc := int(binary.LittleEndian.Uint32(b[:4])) // darwin is little-endian on arm64 and amd64
	_, b, ok := bytes.Cut(b[4:], []byte{0})
	if !ok {
		return false, false
	}
	b = bytes.TrimLeft(b, "\x00")
	for ; argc > 0 && len(b) > 0; argc-- {
		_, b, _ = bytes.Cut(b, []byte{0})
	}
	for len(b) > 0 {
		var s []byte
		s, b, _ = bytes.Cut(b, []byte{0})
		name, val, ok := strings.Cut(string(s), "=")
		shown = shown || ok
		if (name == "SSL_CERT_FILE" || name == "REQUESTS_CA_BUNDLE") && ourBundle(val) {
			return true, true
		}
	}
	return false, shown
}

// ourBundle: the paths RuntimeCAEnv.swift writes (sessionBundlePath and, for
// shells that sourced an earlier ca-env.sh, bundlePath).
func ourBundle(p string) bool {
	return strings.HasSuffix(p, "/.greywatch/ca-bundle.pem") || strings.HasSuffix(p, "/group.co.greywatch/data/ca-bundle.pem")
}
