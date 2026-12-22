//go:build linux

package childproc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary is its own helper: StartHelper runs os.Args[0] HelperArg.
func TestMain(m *testing.M) {
	// Test-only tools, set before the helper serves (it is this binary).
	Allowed["cat"], Allowed["sleep"], Allowed["sh"] = true, true, true
	if len(os.Args) > 1 && os.Args[1] == HelperArg {
		ServeMain()
	}
	os.Exit(m.Run())
}

func TestResolve(t *testing.T) {
	if p, err := resolve("mkdir"); err != nil || !filepath.IsAbs(p) {
		t.Fatalf("mkdir: %q %v", p, err)
	}
	for _, bad := range []string{"bash", "/tmp/nft", "/opt/bin/nft", "../bin/nft", "/usr/bin/../../tmp/nft"} {
		if _, err := resolve(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func startHelper(t *testing.T) (*Helper, chan error) {
	t.Helper()
	exited := make(chan error, 1)
	h, err := StartHelper(os.Args[0], func(err error) { exited <- err })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h, exited
}

func TestHelperRuns(t *testing.T) {
	h, _ := startHelper(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "made")
	if _, err := h.Run(ctx, Cmd{Path: "mkdir", Args: []string{dir}}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		t.Fatal("not made")
	}
	// Non-zero exit: ExitError with the code and stderr.
	_, err := h.Run(ctx, Cmd{Path: "mkdir", Args: []string{dir}})
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 1 || !strings.Contains(string(ee.Stderr), "exists") {
		t.Fatalf("exit: %v", err)
	}
	// Stdin and combined output.
	res, err := h.Run(ctx, Cmd{Path: "cat", Stdin: []byte("ruleset")})
	if err != nil || string(res.Stdout) != "ruleset" {
		t.Fatalf("stdin: %q %v", res.Stdout, err)
	}
	res, err = h.Run(ctx, Cmd{Path: "sh", Args: []string{"-c", "echo out; echo err >&2"}, Combined: true})
	if err != nil || !strings.Contains(string(res.Stdout), "out") || !strings.Contains(string(res.Stdout), "err") {
		t.Fatalf("combined: %q %v", res.Stdout, err)
	}
	// Environment replaced.
	res, err = h.Run(ctx, Cmd{Path: "sh", Args: []string{"-c", "echo $GW_X"}, Env: []string{"GW_X=1"}, EnvSet: true})
	if err != nil || strings.TrimSpace(string(res.Stdout)) != "1" {
		t.Fatalf("env: %q %v", res.Stdout, err)
	}
	// Not allowed.
	if _, err := h.Run(ctx, Cmd{Path: "bash", Args: []string{"-c", "true"}}); err == nil || !strings.Contains(err.Error(), "not an allowed tool") {
		t.Fatalf("bash allowed: %v", err)
	}
	// Concurrent requests.
	errs := make(chan error, 8)
	for range 8 {
		go func() { _, err := h.Run(ctx, Cmd{Path: "sleep", Args: []string{"0.1"}}); errs <- err }()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

func TestHelperDeadline(t *testing.T) {
	h, _ := startHelper(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := h.Run(ctx, Cmd{Path: "sleep", Args: []string{"5"}}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("deadline not kept")
	}
}

// The helper going away is reported once, and later runs fail at once.
func TestHelperExit(t *testing.T) {
	h, exited := startHelper(t)
	_ = h.Close()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("exit not reported")
	}
	if _, err := h.Run(context.Background(), Cmd{Path: "mkdir", Args: []string{t.TempDir() + "/x"}}); err == nil {
		t.Fatal("run after exit")
	}
}

// Run uses the installed runner; without one it starts the program itself.
func TestRunUsesRunner(t *testing.T) {
	out, err := Output(context.Background(), "/bin/sh", "-c", "echo direct")
	if err != nil || strings.TrimSpace(string(out)) != "direct" {
		t.Fatalf("direct: %q %v", out, err)
	}
	var got Cmd
	Use(func(_ context.Context, c Cmd) (Result, error) { got = c; return Result{Stdout: []byte("via")}, nil })
	defer runner.Store(nil)
	out, err = Output(context.Background(), "nft", "list", "tables")
	if err != nil || string(out) != "via" || got.Path != "nft" || len(got.Args) != 2 {
		t.Fatalf("runner: %q %v %+v", out, err, got)
	}
}

// A caller that gives up cancels the program in the helper;
// output is capped; the helper survives the terminal's SIGINT.
func TestHelperCancelCapSignal(t *testing.T) {
	h, _ := startHelper(t)
	pidFile := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := h.Run(ctx, Cmd{Path: "sh", Args: []string{"-c", "echo $$ > " + pidFile + "; exec sleep 30"}})
		done <- err
	}()
	var pid int
	deadline := time.Now().Add(5 * time.Second)
	for pid == 0 && time.Now().Before(deadline) {
		if b, err := os.ReadFile(pidFile); err == nil && len(b) > 1 {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("program did not start")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	gone := false
	for i := 0; i < 100 && !gone; i++ {
		gone = syscall.Kill(pid, 0) != nil
		time.Sleep(20 * time.Millisecond)
	}
	if !gone {
		t.Fatal("program still running after cancel")
	}

	res, err := h.Run(context.Background(), Cmd{Path: "sh", Args: []string{"-c", "head -c 20000000 /dev/zero"}})
	if err != nil || len(res.Stdout) != MaxOutput {
		t.Fatalf("cap: %d bytes, %v", len(res.Stdout), err)
	}

	if err := syscall.Kill(h.PID(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := h.Run(context.Background(), Cmd{Path: "sh", Args: []string{"-c", "true"}}); err != nil {
		t.Fatalf("helper gone after SIGINT: %v", err)
	}
}

// A program the helper runs gets no descriptor beyond 0-2: above all not the
// helper's socket (fd 3), which takes run-as-root requests.
func TestHelperChildFDs(t *testing.T) {
	h, _ := startHelper(t)
	list := Cmd{Path: "sh", Args: []string{"-c", `for n in 3 4 5 6 7 8 9 10; do [ -e /proc/$$/fd/$n ] && echo "fd $n"; done; true`}}
	cmds := []Cmd{list}
	if os.Geteuid() == 0 { // as another user, like certutil
		list.Credential = &Credential{UID: 65534, GID: 65534}
		cmds = append(cmds, list)
	}
	for _, c := range cmds {
		res, err := h.Run(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(res.Stdout), "fd ") {
			t.Fatalf("child inherited descriptors (cred %v): %q", c.Credential, res.Stdout)
		}
	}
}

// Loader and libc variables never reach a program: a caller
// that passes LD_PRELOAD must not get it into a root or user process.
func TestHelperScrubsLoaderEnv(t *testing.T) {
	h, _ := startHelper(t)
	res, err := h.Run(context.Background(), Cmd{Path: "sh", Args: []string{"-c", "env"}, EnvSet: true,
		Env: []string{"GW_KEEP=1", "LD_PRELOAD=/tmp/x.so", "LD_LIBRARY_PATH=/tmp", "GCONV_PATH=/tmp", "GLIBC_TUNABLES=x", "ld_preload=y"}})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Stdout)
	if !strings.Contains(out, "GW_KEEP=1") {
		t.Fatalf("kept variable lost: %q", out)
	}
	for _, bad := range []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "GCONV_PATH", "GLIBC_TUNABLES"} {
		if strings.Contains(out, bad+"=") {
			t.Errorf("%s reached the program: %q", bad, out)
		}
	}
}
