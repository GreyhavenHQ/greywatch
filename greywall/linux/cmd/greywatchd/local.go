//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/logx"
	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/childproc"
	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/fsmon"
	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
	"github.com/GreyhavenHQ/greywatch/internal/local/host"

	linprocid "github.com/GreyhavenHQ/greywatch/greywall/linux/internal/procid"

	"github.com/GreyhavenHQ/greywatch/internal/local/store"
	"github.com/GreyhavenHQ/greywatch/internal/local/writer"
)

// One local store per human
// user under <state>/users/<uid>/, and a sink that stores each frame for
// its owner.

// usersDir is where the per-uid stores live, under the daemon state folder.
const usersDir = "users"

// localScope is the set of users with a store: human users, uid >= UID_MIN, except nobody.
func localScope() func(uint32) bool {
	lo, hi := uint32(host.DefaultUIDMin), uint32(host.DefaultUIDMax)
	if f, err := os.Open("/etc/login.defs"); err == nil {
		lo, hi = host.ParseUIDRange(f)
		_ = f.Close()
	}
	return host.HumanUsers(lo, hi)
}

// startLocalStores opens the per-uid store set (stores open on first use).
// onFlush is told when a uid's writer stored rows (the local API's live
// stream).
func startLocalStores(state string, inScope func(uint32) bool, onFlush func(uid uint32, rows int)) (*host.Users, error) {
	return host.New(host.Options{
		BaseDir: filepath.Join(state, usersDir),
		InScope: inScope,
		OnError: func(uid uint32, err error) { logx.Logf(logx.Core, "local store uid %d: %v", uid, err) },
		OnFlush: onFlush,
		Writer: writer.Options{
			Alive: linprocid.Alive, // infers the exits the capture lost
			OnInferred: func(scan store.LostExits, took time.Duration) {
				logx.Logf(logx.Core, "local store: lost exits: %d candidates, %d gone, %d inferred, %d deferred, scan %v",
					scan.Candidates, scan.Gone, len(scan.Exits), scan.Deferred, took.Round(time.Millisecond))
			},
		},
	})
}

// newLocalLayers compiles each user's local layer: the file in
// the user's store folder, or the default profile.
func newLocalLayers(state string, inScope func(uint32) bool) *host.Layers {
	return &host.Layers{
		BaseDir: filepath.Join(state, usersDir),
		InScope: inScope,
		Home:    passwdHome,
		OnError: func(uid uint32, err error) { logx.Logf(logx.Core, "local layer uid %d: %v", uid, err) },
	}
}

// getentPasswd is `getent passwd <id>` (a var for tests).
var getentPasswd = func(ctx context.Context, id string) ([]byte, error) {
	return childproc.Output(ctx, "getent", "passwd", id) // via the helper: see childproc
}

// getentEntry is uid id's passwd entry from NSS (getent), split into its
// seven fields, for users the static build's os/user cannot see (sssd, LDAP,
// systemd-homed). The entry must be for id.
func getentEntry(id string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := getentPasswd(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("getent passwd %s: %w", id, err)
	}
	f := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(f) != 7 || f[2] != id {
		return nil, errors.New("getent passwd " + id + ": unexpected entry")
	}
	return f, nil
}

// passwdHome is uid's home for "~/" in its local layer. The
// static build's os/user reads only /etc/passwd; a directory-service user
// (sssd, LDAP, systemd-homed) is found through NSS with getent, as fsmon
// does for its own "~/" rules.
func passwdHome(uid uint32) (string, error) {
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return u.HomeDir, nil
	}
	f, err := getentEntry(id)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(f[5]) {
		return "", errors.New("getent passwd " + id + ": home is not absolute")
	}
	return f[5], nil
}

// --- host-wide capture losses ------------------------

// hostAuditEvery is how often the loss counters are read.
const hostAuditEvery = 10 * time.Second

// hostAudit turns the host-wide loss counters into audit events, as the
// macOS extension's auditCounters: each tick reports what grew since the
// last. A host-wide loss can hide any user's events, so every user with an
// open store gets it.
type hostAudit struct {
	stats func() fsmon.Stats
	emit  func(audit.Event)
	fs    audit.Counter
}

func (h *hostAudit) tick(now time.Time) {
	s := h.stats()
	ts := now.UnixMilli()
	for _, c := range []struct {
		ctr *audit.Counter
		r   audit.Reason
		v   uint64
		d   string
	}{
		{&h.fs, audit.FanotifyOverflow, s.Overflow, "fanotify queue overflow (FAN_Q_OVERFLOW): the kernel dropped fs events; count = overflows"},
		{&h.fs, audit.BPFLost, s.BPFLost, "eBPF process events lost; process tree reconciled from /proc"},
		{&h.fs, audit.LateEvent, s.LateDropped, "event of an exited process dropped: late queue full"},
	} {
		if n := c.ctr.Delta(c.r, c.v); n > 0 {
			h.emit(audit.Event{TS: ts, Reason: c.r, Count: n, Detail: c.d})
		}
	}
}

// runHostAudit reads the fsmon loss counters until ctx ends and stores the
// growth in every open user store.
func runHostAudit(ctx context.Context, users *host.Users, fsm *fsmon.Monitor) {
	h := &hostAudit{stats: fsm.Stats, emit: func(e audit.Event) {
		for _, uid := range users.Opened() {
			if u := users.Get(uid); u != nil {
				u.Writer.Audit(e)
			}
		}
	}}
	h.tick(time.Now()) // losses since fsmon started (to the stores open now)
	t := time.NewTicker(hostAuditEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			h.tick(now)
		}
	}
}
