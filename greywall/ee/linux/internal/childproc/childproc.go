// Package childproc runs the fixed system tools greywatchd needs (nft,
// dpkg-query, getent, systemctl, certutil, ...).
//
// Fix for the exec-gate deadlock: with
// filesystem enforcement on, every exec on the machine waits at the daemon's
// fanotify exec gate. A child the daemon starts itself is forked with
// CLONE_VFORK, so one daemon thread waits in the kernel until the child's
// exec passes that gate; if a Go stop-the-world starts meanwhile, the gate
// goroutine can never run and every exec on the machine hangs. So the daemon
// never forks after start: Use installs a helper process, started before the
// gate opens, and Run sends each command there. The helper's children are
// agent helpers for the enforcer (released by the gate without
// classification), as the daemon's own children were.
//
// Without a helper (tests, tools) Run starts the program directly. The
// helper is Linux only; Run builds everywhere so the portable Linux packages
// (catrust, fsmon) vet on other systems too.
package childproc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"
)

// Cmd is one program run.
type Cmd struct {
	// Path is a tool name ("nft") or an absolute path to one; the helper
	// runs only the tools in Allowed.
	Path string
	Args []string
	// Env replaces the environment when EnvSet (os/exec: a nil Env
	// inherits the runner's environment).
	Env    []string
	EnvSet bool
	Stdin  []byte
	// Credential runs the program as another user (the runner is root).
	Credential *Credential
	// Combined sends stderr to Result.Stdout too, interleaved
	// (os/exec CombinedOutput).
	Combined bool
}

// Credential is the uid and gid a program runs as.
type Credential struct{ UID, GID uint32 }

// Result is a finished run.
type Result struct {
	Stdout, Stderr []byte
}

// ExitError is a program that ran and exited non-zero (or was killed).
type ExitError struct {
	Code   int
	Stderr []byte
}

func (e *ExitError) Error() string {
	if e.Code < 0 {
		return "signal: killed"
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

// runner is how Run starts programs: directly, or through the helper.
var runner atomic.Pointer[func(context.Context, Cmd) (Result, error)]

// Use sends every later Run to run.
func Use(run func(context.Context, Cmd) (Result, error)) { runner.Store(&run) }

// Run runs c and waits for it, like exec.Cmd.Run with Output: the error is an
// *ExitError when the program exited non-zero, the context's error when it
// timed out, otherwise why it did not start.
func Run(ctx context.Context, c Cmd) (Result, error) {
	if r := runner.Load(); r != nil {
		return (*r)(ctx, c)
	}
	return direct(ctx, c)
}

// waitDelay bounds the wait for output after a killed program's children
// still hold its pipes (os/exec WaitDelay).
const waitDelay = time.Second

// direct starts c in this process (the helper, or no helper installed).
func direct(ctx context.Context, c Cmd) (Result, error) {
	if c.Path == "" {
		return Result{}, errors.New("childproc: empty path")
	}
	cmd := exec.CommandContext(ctx, c.Path, c.Args...) //nolint:gosec // fixed tools; the helper checks Allowed
	if c.EnvSet {
		cmd.Env = append([]string{}, c.Env...)
	}
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	if c.Credential != nil {
		if err := setCredential(cmd, *c.Credential); err != nil {
			return Result{}, err
		}
	}
	cmd.WaitDelay = waitDelay
	out, errb := &capped{}, &capped{}
	cmd.Stdout = out
	if c.Combined {
		cmd.Stderr = out
	} else {
		cmd.Stderr = errb
	}
	err := cmd.Run()
	res := Result{Stdout: out.b.Bytes(), Stderr: errb.b.Bytes()}
	if err == nil {
		return res, nil
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return res, &ExitError{Code: ee.ExitCode(), Stderr: res.Stderr}
	}
	return res, err
}

// MaxOutput bounds what is kept of each output stream; the rest is read and
// dropped (a tool run as a user can print without end; the helper's reply
// must stay one bounded line).
const MaxOutput = 16 << 20

type capped struct{ b bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if room := MaxOutput - c.b.Len(); room > 0 {
		c.b.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// Output is Run returning stdout only, for the common case.
func Output(ctx context.Context, path string, args ...string) ([]byte, error) {
	res, err := Run(ctx, Cmd{Path: path, Args: args})
	return res.Stdout, err
}

// CombinedOutput is Run with stdout and stderr together.
func CombinedOutput(ctx context.Context, path string, args ...string) ([]byte, error) {
	res, err := Run(ctx, Cmd{Path: path, Args: args, Combined: true})
	return res.Stdout, err
}

// TrimmedStderr is a short form of a failed run's error output.
func TrimmedStderr(err error) string {
	var ee *ExitError
	if errors.As(err, &ee) {
		return strings.TrimSpace(string(ee.Stderr))
	}
	return ""
}
