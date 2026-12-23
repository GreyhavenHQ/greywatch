//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/fsmon"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

// polkit names a process by pid and start time (field 22 of /proc/<pid>/stat);
// the command name may hold spaces and parentheses.
func TestParseStartTime(t *testing.T) {
	stat := "4242 (my (odd) cmd) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 200"
	if got, err := parseStartTime(stat); err != nil || got != 987654 {
		t.Fatalf("got %d %v", got, err)
	}
	if _, err := parseStartTime("4242 (x) S 1"); err == nil {
		t.Fatal("short stat accepted")
	}
	if got, err := procStartTime(int32(os.Getpid())); err != nil || got == 0 {
		t.Fatalf("own start time %d %v", got, err)
	}
}

// The loss counters become audit events with the growth since the last tick;
// the two bpf_lost sources are counted apart.
func TestHostAuditDeltas(t *testing.T) {
	var st fsmon.Stats
	var got []audit.Event
	h := &hostAudit{stats: func() fsmon.Stats { return st }, emit: func(e audit.Event) { got = append(got, e) }}
	h.tick(time.Now())
	if len(got) != 0 {
		t.Fatalf("zero counters: %+v", got)
	}
	st.Overflow, st.BPFLost, st.LateDropped = 2, 5, 1
	h.tick(time.Now())
	want := map[audit.Reason]int64{audit.FanotifyOverflow: 2, audit.LateEvent: 1, audit.BPFLost: 5}
	sum := map[audit.Reason]int64{}
	for _, e := range got {
		sum[e.Reason] += e.Count
	}
	if len(got) != 3 || len(sum) != 3 || sum[audit.FanotifyOverflow] != want[audit.FanotifyOverflow] ||
		sum[audit.LateEvent] != want[audit.LateEvent] || sum[audit.BPFLost] != want[audit.BPFLost] {
		t.Fatalf("events %+v", got)
	}
	got = nil
	st.Overflow = 3
	h.tick(time.Now())
	if len(got) != 1 || got[0].Reason != audit.FanotifyOverflow || got[0].Count != 1 {
		t.Fatalf("delta %+v", got)
	}
}

// A user that only NSS knows (sssd, LDAP, systemd-homed) keeps "~/" in its
// local layer.
func TestPasswdHomeDirectoryUser(t *testing.T) {
	old := getentPasswd
	t.Cleanup(func() { getentPasswd = old })
	const uid = 1987654321 // in no /etc/passwd
	for _, tc := range []struct {
		out  string
		err  error
		home string
	}{
		{out: "ds:*:1987654321:100::/home/ds:/bin/bash\n", home: "/home/ds"},
		{out: "ds:*:1987654322:100::/home/ds:/bin/bash\n"}, // other uid
		{out: "ds:*:1987654321:100::home:/bin/bash\n"},     // relative home
		{out: "garbage\n"},
		{err: errors.New("exit status 2")}, // not found
	} {
		getentPasswd = func(_ context.Context, id string) ([]byte, error) {
			if id != strconv.Itoa(uid) {
				t.Fatalf("looked up %q", id)
			}
			return []byte(tc.out), tc.err
		}
		home, err := passwdHome(uid)
		if home != tc.home || (err == nil) != (tc.home != "") {
			t.Errorf("%q: home %q err %v, want %q", tc.out, home, err, tc.home)
		}
	}
}

// Every account NSS lists resolves to its home (on a host with directory or
// systemd dynamic users, the ones not in /etc/passwd too).
func TestPasswdHomeMatchesGetent(t *testing.T) {
	out, err := exec.Command("getent", "passwd").Output()
	if err != nil {
		t.Skip("no getent")
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Split(line, ":")
		uid, err := strconv.ParseUint(f[2], 10, 32)
		if len(f) != 7 || err != nil || !strings.HasPrefix(f[5], "/") {
			continue
		}
		if home, err := passwdHome(uint32(uid)); err != nil || home != f[5] {
			t.Errorf("uid %d: %q %v, want %q", uid, home, err, f[5])
		}
	}
}
