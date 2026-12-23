package main

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/internal/local/bypass"
)

func procArgs(argc uint32, parts ...string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, argc)
	for i, p := range parts {
		b = append(append(b, p...), 0)
		if i == 0 { // the padding after the exec path
			b = append(b, 0, 0, 0)
		}
	}
	return b
}

func TestCertVarsIn(t *testing.T) {
	const ours = "/Users/a/.greywatch/ca-bundle.pem"
	for _, c := range []struct {
		name        string
		b           []byte
		want, shown bool
	}{
		{"session", procArgs(2, "/py", "py", "x.py", "HOME=/Users/a", "SSL_CERT_FILE="+ours), true, true},
		{"requests only", procArgs(1, "/py", "py", "REQUESTS_CA_BUNDLE="+ours), true, true},
		{"an earlier ca-env.sh", procArgs(1, "/py", "py", "SSL_CERT_FILE=/Users/a/Library/Group Containers/group.co.greywatch/data/ca-bundle.pem"), true, true},
		{"another value", procArgs(1, "/py", "py", "SSL_CERT_FILE=/etc/corp.pem"), false, true},
		{"none", procArgs(1, "/py", "py", "HOME=/Users/a"), false, true},
		{"an argument, not the environment", procArgs(2, "/py", "py", "SSL_CERT_FILE="+ours), false, false},
		{"another name", procArgs(1, "/py", "py", "MY_SSL_CERT_FILE="+ours), false, true},
		{"no environment", procArgs(1, "/py", "py"), false, false},
		{"argc past the end", procArgs(99, "/py", "py", "SSL_CERT_FILE="+ours), false, false},
		{"cut", procArgs(1, "/py", "py", "SSL_CERT_FILE="+ours)[:7], false, false},
		{"empty", nil, false, false},
	} {
		if got, shown := certVarsIn(c.b); got != c.want || shown != c.shown {
			t.Errorf("%s: %v, shown %v", c.name, got, shown)
		}
	}
}

// child starts this test binary again; it waits in TestChildWaits.
func child(t *testing.T, env ...string) int {
	t.Helper()
	c := exec.Command(os.Args[0], "-test.run=^TestChildWaits$") //nolint:gosec // the test itself
	c.Env = append(os.Environ(), append(env, "GW_CHILD_WAITS=1")...)
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = c.Wait() })
	if _, err := out.Read(make([]byte, 1)); err != nil { // it runs
		t.Fatal(err)
	}
	return c.Process.Pid
}

func TestChildWaits(*testing.T) {
	if os.Getenv("GW_CHILD_WAITS") == "" {
		return
	}
	_, _ = os.Stdout.Write([]byte{'x'})
	_, _ = os.Stdin.Read(make([]byte, 1))
}

// Real processes of one program: the one that rejected the leaf without the
// variables stays bypassed, one that has them is tried.
func TestLearnedBypassByProcess(t *testing.T) {
	auditBuf.Drain()
	withLocalLayer(t)
	t.Cleanup(func() { learnedFor(localUID).Load(nil, time.Now()) })
	old := child(t, "SSL_CERT_FILE=/etc/other.pem")
	fresh := child(t, "SSL_CERT_FILE=/Users/a/.greywatch/ca-bundle.pem")
	if hasCertVars(old) || !hasCertVars(fresh) || hasCertVars(0) {
		t.Fatalf("variables: old %v, fresh %v", hasCertVars(old), hasCertVars(fresh))
	}
	id := engine.Identity{Path: "/usr/local/bin/python3"}
	bad := errors.New("remote error: tls: unknown certificate authority")
	onTLSFailure(localUID, id, false, "api.test", "client", bad, old)
	if !learnedBypass(localUID, id, false, "api.test", old) || learnedBypass(localUID, id, false, "api.test", fresh) {
		t.Fatal("after a failure without the variables")
	}
	onTLSFailure(localUID, id, false, "api.test", "client", bad, fresh)
	if !learnedBypass(localUID, id, false, "api.test", fresh) {
		t.Fatal("a program that fails with them too is tried for ever")
	}
	var last string
	for _, e := range drainAuditEvents(t) {
		if e.Code == 1 {
			last = e.Detail
		}
	}
	if _, vars := bypass.ParseDetail(last); !vars {
		t.Fatalf("the host is not told: %q", last)
	}
}
