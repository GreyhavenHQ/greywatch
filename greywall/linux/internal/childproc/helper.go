//go:build linux

package childproc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// HelperArg is the daemon's argument that makes it the helper (os.Args[1]).
const HelperArg = "--child-helper"

// Allowed are the tools the helper runs: the daemon's fixed set.
var Allowed = map[string]bool{
	"dpkg-query": true, "rpm": true, // package identity
	"getent":                 true,                                         // passwd (NSS users)
	"certutil":               true,                                         // NSS trust stores
	"mkdir":                  true,                                         // a user's NSS folder
	"update-ca-certificates": true, "update-ca-trust": true, "trust": true, // system CA bundle
	"nft":       true, // redirect ruleset
	"systemctl": true, // restart check, user session variables
	"pkcheck":   true, // polkit unlock
}

// toolDirs are where an allowed tool may live (root-owned on a sane system).
var toolDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"}

// maxRun bounds a request without a deadline.
const maxRun = 10 * time.Minute

type request struct {
	ID         uint64      `json:"id"`
	Path       string      `json:"path"`
	Args       []string    `json:"args,omitempty"`
	Env        []string    `json:"env,omitempty"`
	EnvSet     bool        `json:"env_set,omitempty"`
	Stdin      []byte      `json:"stdin,omitempty"`
	Credential *Credential `json:"cred,omitempty"`
	Combined   bool        `json:"combined,omitempty"`
	TimeoutMS  int64       `json:"timeout_ms,omitempty"`
	// Cancel ends the running request ID (the caller gave up).
	Cancel bool `json:"cancel,omitempty"`
}

type response struct {
	ID      uint64 `json:"id"`
	Stdout  []byte `json:"stdout,omitempty"`
	Stderr  []byte `json:"stderr,omitempty"`
	Code    int    `json:"code,omitempty"`
	Exited  bool   `json:"exited,omitempty"`  // ran, exited non-zero
	Timeout bool   `json:"timeout,omitempty"` // the deadline passed
	Err     string `json:"err,omitempty"`     // did not start
}

// resolve maps a request path to an allowed tool's absolute path.
func resolve(p string) (string, error) {
	base := filepath.Base(p)
	if !Allowed[base] {
		return "", fmt.Errorf("childproc: %q is not an allowed tool", p)
	}
	if !filepath.IsAbs(p) && p != base {
		return "", fmt.Errorf("childproc: %q: a tool name or an absolute path", p)
	}
	if filepath.IsAbs(p) {
		dir := filepath.Dir(filepath.Clean(p))
		for _, d := range toolDirs {
			if dir == d {
				return filepath.Clean(p), nil
			}
		}
		return "", fmt.Errorf("childproc: %q is not in a system tool folder", p)
	}
	for _, d := range toolDirs {
		c := filepath.Join(d, base)
		if st, err := os.Stat(c); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return c, nil
		}
	}
	return "", fmt.Errorf("childproc: %s: %w", base, exec.ErrNotFound)
}

// --- the helper process ------------------------------------------------------

// ServeMain is the helper's main: it serves the daemon on fd 3 until the
// daemon goes away, then exits.
func ServeMain() {
	// The terminal's Ctrl-C reaches the whole process group; the daemon may
	// still need the helper while it stops (nft teardown). The helper ends
	// when the daemon's end of the socket closes.
	signal.Ignore(syscall.SIGINT, syscall.SIGTERM)
	// Fd 3 (and anything else the daemon left
	// open) came through exec without close-on-exec; every program the
	// helper runs, certutil as a user among them, would inherit the socket
	// that takes run-as-root requests.
	closeInheritedOnExec()
	f := os.NewFile(3, "childproc")
	if f == nil {
		fmt.Fprintln(os.Stderr, "childproc helper: no fd 3")
		os.Exit(2)
	}
	_ = Serve(f)
	os.Exit(0)
}

// closeInheritedOnExec marks every descriptor above stderr close-on-exec.
func closeInheritedOnExec() {
	if unix.CloseRange(3, math.MaxUint32, unix.CLOSE_RANGE_CLOEXEC) == nil {
		return
	}
	// Before Linux 5.11.
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		fmt.Fprintln(os.Stderr, "childproc helper: list fds:", err)
		os.Exit(2)
	}
	for _, e := range ents {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 {
			unix.CloseOnExec(fd)
		}
	}
}

// unsafeEnv are the variables (from glibc's list for setuid programs) that
// make the dynamic loader or libc load code or read other files: a program
// the helper runs gets none of them, whoever asked.
var unsafeEnv = []string{"GCONV_PATH", "GETCONF_DIR", "GLIBC_TUNABLES", "HOSTALIASES", "LOCALDOMAIN",
	"LOCPATH", "NIS_PATH", "NLSPATH", "RESOLV_HOST_CONF", "RES_OPTIONS"}

// scrubEnv drops unsafeEnv and every LD_ variable from env.
func scrubEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		uk := strings.ToUpper(k)
		if strings.HasPrefix(uk, "LD_") || strings.HasPrefix(uk, "MALLOC_") || slices.Contains(unsafeEnv, uk) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// Serve runs requests from conn until it closes.
func Serve(conn *os.File) error {
	var wmu, cmu sync.Mutex
	cancels := map[uint64]context.CancelFunc{}
	enc := json.NewEncoder(conn)
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64<<10), 64<<20)
	var wg sync.WaitGroup
	defer wg.Wait()
	for sc.Scan() {
		var req request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			continue
		}
		if req.Cancel {
			cmu.Lock()
			if cancel := cancels[req.ID]; cancel != nil {
				cancel()
			}
			cmu.Unlock()
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		cmu.Lock()
		cancels[req.ID] = cancel
		cmu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := serveOne(ctx, req)
			cmu.Lock()
			delete(cancels, req.ID)
			cmu.Unlock()
			cancel()
			wmu.Lock()
			_ = enc.Encode(resp)
			wmu.Unlock()
		}()
	}
	return sc.Err()
}

func serveOne(parent context.Context, req request) response {
	resp := response{ID: req.ID}
	path, err := resolve(req.Path)
	if err != nil {
		resp.Err = err.Error()
		return resp
	}
	timeout := maxRun
	if req.TimeoutMS > 0 {
		timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	env := req.Env
	if !req.EnvSet {
		env = os.Environ()
	}
	res, err := direct(ctx, Cmd{
		Path: path, Args: req.Args, Env: scrubEnv(env), EnvSet: true, Stdin: req.Stdin,
		Credential: req.Credential, Combined: req.Combined,
	})
	resp.Stdout, resp.Stderr = res.Stdout, res.Stderr
	var ee *ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		resp.Exited, resp.Code = true, ee.Code
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		resp.Timeout = true
	default:
		resp.Err = err.Error()
	}
	return resp
}

// --- the daemon's side -------------------------------------------------------

// Helper is the daemon's connection to its helper process.
type Helper struct {
	pid   int
	pidfd int // taken while the helper is our unreaped child: never a reused pid
	conn  *os.File

	wmu sync.Mutex
	enc *json.Encoder

	mu      sync.Mutex
	next    uint64
	pending map[uint64]chan response
	dead    error
	done    chan struct{}
}

// StartHelper starts self (the daemon binary) as the helper. onExit is
// called once if the helper goes away; the daemon must not fork a new one
// while its exec gate is open, so it should stop (systemd restarts it).
func StartHelper(self string, onExit func(error)) (*Helper, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parent, child := os.NewFile(uintptr(fds[0]), "childproc"), os.NewFile(uintptr(fds[1]), "childproc-helper")
	cmd := exec.Command(self, HelperArg) //nolint:gosec // our own binary
	cmd.ExtraFiles = []*os.File{child}   // fd 3
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	// No Pdeathsig: it follows the forking OS thread, which the Go runtime
	// may retire. The helper exits when the daemon's end of the socket
	// closes, which the kernel does when the daemon dies.
	if err := cmd.Start(); err != nil {
		_ = parent.Close()
		_ = child.Close()
		return nil, fmt.Errorf("start helper: %w", err)
	}
	_ = child.Close()
	pidfd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = parent.Close()
		return nil, fmt.Errorf("helper pidfd: %w", err)
	}
	h := &Helper{pid: cmd.Process.Pid, pidfd: pidfd, conn: parent, enc: json.NewEncoder(parent),
		pending: map[uint64]chan response{}, done: make(chan struct{})}
	go h.read(func(err error) {
		// The reader stopped (helper gone, or a bad reply): make sure the
		// helper is gone too, so Wait returns and onExit runs.
		_ = h.conn.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if onExit != nil {
			onExit(err)
		}
	})
	return h, nil
}

// PID is the helper's process id.
func (h *Helper) PID() int { return h.pid }

func (h *Helper) read(exited func(error)) {
	sc := bufio.NewScanner(h.conn)
	sc.Buffer(make([]byte, 0, 64<<10), 64<<20)
	for sc.Scan() {
		var resp response
		if json.Unmarshal(sc.Bytes(), &resp) != nil {
			continue
		}
		h.mu.Lock()
		ch := h.pending[resp.ID]
		delete(h.pending, resp.ID)
		h.mu.Unlock()
		if ch != nil {
			ch <- resp
		}
	}
	err := sc.Err()
	if err == nil {
		err = errors.New("childproc helper exited")
	}
	h.mu.Lock()
	h.dead = err
	close(h.done)
	h.mu.Unlock()
	exited(err)
}

// Run sends c to the helper and waits for the result (Run's contract).
func (h *Helper) Run(ctx context.Context, c Cmd) (Result, error) {
	req := request{Path: c.Path, Args: c.Args, Env: c.Env, EnvSet: c.EnvSet, Stdin: c.Stdin,
		Credential: c.Credential, Combined: c.Combined}
	if dl, ok := ctx.Deadline(); ok {
		left := time.Until(dl)
		if left <= 0 {
			return Result{}, context.DeadlineExceeded
		}
		req.TimeoutMS = max(left.Milliseconds(), 1)
	}
	ch := make(chan response, 1)
	h.mu.Lock()
	if h.dead != nil {
		err := h.dead
		h.mu.Unlock()
		return Result{}, fmt.Errorf("childproc: %w", err)
	}
	h.next++
	req.ID = h.next
	h.pending[req.ID] = ch
	h.mu.Unlock()

	h.wmu.Lock()
	err := h.enc.Encode(req)
	h.wmu.Unlock()
	if err != nil {
		h.forget(req.ID)
		return Result{}, fmt.Errorf("childproc: send: %w", err)
	}
	select {
	case resp := <-ch:
		res := Result{Stdout: resp.Stdout, Stderr: resp.Stderr}
		switch {
		case resp.Err != "":
			return res, errors.New(resp.Err)
		case resp.Timeout:
			return res, context.DeadlineExceeded
		case resp.Exited:
			return res, &ExitError{Code: resp.Code, Stderr: resp.Stderr}
		}
		return res, nil
	case <-ctx.Done():
		h.forget(req.ID)
		h.wmu.Lock()
		_ = h.enc.Encode(request{ID: req.ID, Cancel: true}) // stop the program
		h.wmu.Unlock()
		return Result{}, ctx.Err()
	case <-h.done:
		return Result{}, fmt.Errorf("childproc: %w", h.dead)
	}
}

func (h *Helper) forget(id uint64) {
	h.mu.Lock()
	delete(h.pending, id)
	h.mu.Unlock()
}

// Close ends the helper (it exits when the connection closes).
func (h *Helper) Close() error {
	_ = unix.Close(h.pidfd)
	return h.conn.Close()
}
