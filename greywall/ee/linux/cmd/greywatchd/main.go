//go:build linux

// Command greywatchd is the Greywatch EE endpoint daemon for Linux: one root
// process that transparently proxies the host's TCP traffic with per-process
// attribution, intercepts the TLS of the apps that a profile captures
// (with a locally minted CA), monitors the file access of the processes that
// a profile owns, and records everything in
// each user's local store.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/GreyhavenHQ/greywatch/greyproxy/engine"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/attrib"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/catrust"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/childproc"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/config"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/ctl"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/deviceca"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/fsmon"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/netcap"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/proc"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/keylogctl"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/localsink"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
	"github.com/GreyhavenHQ/greywatch/local/host"
	"github.com/GreyhavenHQ/greywatch/local/writer"
)

var version = "dev"

// buildKind names the build in --version (postinstall.sh reads it).
var buildKind = "local only"

// daemon is what run builds, for an extension. A field is nil until run
// has built it.
type daemon struct {
	state, etc string
	capture    *netcap.Capture
	fsm        *fsmon.Monitor
	users      *host.Users
}

// extension is what an optional build part adds to the daemon. Every field
// may be nil.
type extension struct {
	// sink changes the frame sink before capture uses it.
	sink func(*localsink.Sink)
	// mode is the mode the local API reports.
	mode func() string
	// ready runs when capture and the fs monitor are built, before they start.
	ready func()
	// run runs until its context ends.
	run func(context.Context)
	// status adds parts to the daemon status.
	status func(map[string]any)
	// handlers adds verbs to the control socket.
	handlers func(*ctl.Handlers)
}

// extend is set in init() by a build part that has an extension; nil
// otherwise.
var extend func(d *daemon) (extension, error)

func main() {
	// The child-program helper (childproc), started by run.
	if len(os.Args) > 1 && os.Args[1] == childproc.HelperArg {
		childproc.ServeMain()
	}
	etc := flag.String("etc", config.DefaultEtcDir, "configuration directory")
	state := flag.String("state", config.DefaultStateDir, "state directory")
	socket := flag.String("socket", config.DefaultSocket, "control socket path")
	teardown := flag.Bool("teardown", false, "remove the nftables ruleset and exit (systemd ExecStopPost)")
	uninstall := flag.Bool("uninstall", false, "remove the ruleset, the installed CA trust and filesystem enforcement, then exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	switch {
	case *showVersion:
		fmt.Printf("greywatchd %s (%s)\n", version, buildKind)
		return
	case *teardown:
		if err := netcap.TeardownRuleset(); err != nil {
			fmt.Fprintln(os.Stderr, "teardown:", err)
			os.Exit(1)
		}
		return
	case *uninstall:
		rc := 0
		if err := netcap.TeardownRuleset(); err != nil {
			fmt.Fprintln(os.Stderr, "teardown:", err)
			rc = 1
		}
		if err := catrust.Remove(); err != nil {
			fmt.Fprintln(os.Stderr, "remove CA trust:", err)
			rc = 1
		}
		if err := fsmon.RemovePinnedEnforcement(); err != nil {
			fmt.Fprintln(os.Stderr, "remove filesystem enforcement:", err)
			rc = 1
		}
		// Every user's key file and session
		// variables.
		if err := removeAllKeylogs(filepath.Join(*state, usersDir)); err != nil {
			fmt.Fprintln(os.Stderr, "remove key logs:", err)
			rc = 1
		}
		os.Exit(rc)
	}
	if err := run(*etc, *state, *socket); err != nil {
		fmt.Fprintln(os.Stderr, "greywatchd:", err)
		os.Exit(1)
	}
}

func run(etc, state, socket string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if os.Geteuid() != 0 {
		return fmt.Errorf("must run as root (nftables, fanotify and /proc attribution need it)")
	}
	// Every child program runs in a helper started now,
	// before filesystem enforcement opens its exec gate. A fork from the
	// daemon while the gate is open can deadlock the whole machine
	// (childproc). If the helper goes away the daemon stops (systemd
	// restarts it) instead of forking a new one.
	helper, err := childproc.StartHelper("/proc/self/exe", func(err error) {
		logx.Logf(logx.Core, "child-program helper exited (%v); stopping", err)
		cancel()
	})
	if err != nil {
		return err
	}
	defer func() { _ = helper.Close() }()
	childproc.Use(helper.Run)
	opts, err := config.LoadDaemon(etc)
	if err != nil {
		logx.Logf(logx.Core, "daemon options: %v (using defaults)", err)
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(etc, 0o755); err != nil { //nolint:gosec // /etc/greywatch holds world-readable config (public CA cert)
		return err
	}
	logx.Logf(logx.Core, "greywatchd %s starting (etc=%s state=%s)", version, etc, state)

	// Bind the CA to this machine before installing trust.
	certPEM, keyPEM, err := deviceca.Ensure(state, "/etc/machine-id", func(f string, a ...any) { logx.Logf(logx.CA, f, a...) })
	if err != nil {
		return fmt.Errorf("mitm CA: %w", err)
	}

	ident := proc.NewResolver(opts.PackageIdentityEnabled())
	// A process in another mount namespace must not pass
	// for an installed Greywatch program by its path (the self filter).
	ident.Installed = writer.InstalledPaths("linux")
	var (
		capture *netcap.Capture
		fsm     *fsmon.Monitor
		users   *host.Users // per-user local stores
	)
	env := &daemon{state: state, etc: etc}
	var ext extension
	if extend != nil {
		if ext, err = extend(env); err != nil {
			return err
		}
	}

	// per-user local stores, and the sink that
	// feeds them.
	var lapi *localAPI
	// The stores' flush callback runs on writer goroutines, possibly before
	// lapi is assigned below: read it through an atomic.
	var lapiRef atomic.Pointer[localAPI]
	inScope := localScope()
	layers := newLocalLayers(state, inScope)
	users, err = startLocalStores(state, inScope, func(uid uint32, rows int) { lapiRef.Load().notify(uid, rows) })
	if err != nil {
		return fmt.Errorf("local stores: %w", err)
	}
	defer users.Close() // after capture and fsmon stop (defers run last-in first-out)
	env.users = users
	sink := &localsink.Sink{Users: users}
	if ext.sink != nil {
		ext.sink(sink)
	}
	// Process identity per session; every
	// frame passes the tap (procs.go).
	pids, tapped := processTap(sink, ident, inScope)
	pids.Start()
	defer pids.Stop() // after capture and fsmon stop, before users.Close
	// The key-log tier, per user.
	kl := keylogctl.New(users, keylogFiles{})
	kl.StartAll(filepath.Join(state, usersDir), inScope)
	defer kl.Close() // before users.Close: the collectors write to the stores
	// The local API, one socket for every user.
	mode := func() string { return "local" }
	if ext.mode != nil {
		mode = ext.mode
	}
	lapi, err = startLocalAPI(users, layers, kl, mode)
	if err != nil {
		logx.Logf(logx.Core, "local API unavailable: %v", err)
	} else {
		lapiRef.Store(lapi)
		defer lapi.Close()
	}

	resolver, err := attrib.New(opts.Attribution)
	if err != nil {
		return fmt.Errorf("attribution: %w", err)
	}
	if closer, ok := resolver.(interface{ Close() error }); ok {
		defer func() { _ = closer.Close() }()
	}
	capture, err = netcap.New(netcap.Options{
		ProxyPort: opts.ProxyPort, InterceptPorts: opts.InterceptPorts, ExcludeCIDRs: opts.ExcludeCIDRs,
		BypassPath: filepath.Join(etc, config.BypassFile), LogData: opts.LogData,
		NoUDP: !opts.QUICEnabled(), // QUIC (UDP 443) through the packet queue
		// The upstream
		// handshake copies the client's ClientHello (uTLS), so servers that
		// fingerprint TLS see the app, not Go.
		ConfigureEngine: func(cfg *engine.Config) { cfg.MITMMimicClientHello = true },
	}, resolver, ident, tapped) // tapped
	if err != nil {
		return err
	}
	env.capture = capture
	capture.SetMITMCA(certPEM, keyPEM)
	capture.SetLocalLayers(layers.Get)
	// Learned MITM bypass per user, and the
	// flow audit into each user's store.
	capture.SetLocalBypass(localsink.Bypass(users, lapi.notice))
	capture.SetLocalAudit(localsink.Audit(users))
	kl.Connect(capture)
	defer capture.Stop()

	fsm = fsmon.New(tapped, ident) // tapped
	env.fsm = fsm
	if lapi != nil {
		lapi.SetFsBlock(fsm.LocalEnforcing)
		lapi.SetCapture(capture.Status)
	}
	processHooks(fsm, pids) // procs.go
	// Each user's local layer in fs monitoring;
	// open events only while a profile reports reads.
	fsm.SetLocalLayers(layers.Get, layers.AnyWantsReads)
	// On Linux: the sensitive-read source selects these
	// users' sensitive paths.
	fsm.SetLocalUIDs(layers.UIDs)
	layers.SetOnChange(fsm.LocalLayersChanged) // Also a tree seed
	if ext.ready != nil {
		ext.ready()
	}
	if err := capture.Start(); err != nil {
		logx.Logf(logx.Core, "transparent proxy unavailable: %v", err)
	}
	if opts.FSEnabled() {
		if err := fsm.Start(fsmon.Options{Roots: opts.FSRoots}); err != nil {
			logx.Logf(logx.FS, "filesystem monitoring unavailable: %v", err)
		}
		defer fsm.Stop()
	} else {
		fsm.Disable()
	}

	if ctx.Err() != nil {
		return nil
	}
	if ext.run != nil {
		extDone := make(chan struct{})
		go func() { defer close(extDone); ext.run(ctx) }()
		defer func() { cancel(); <-extDone }()
	}
	trust := &trustState{capture: capture, cert: certPEM}
	go trust.run(ctx)
	go runHostAudit(ctx, users, fsm)

	handlers := ctl.Handlers{
		Status: func() any {
			st := map[string]any{
				"version": version, "proxy": capture.Status(), "fs": fsm.Stats(),
				"ca": trust.status(),
			}
			if ext.status != nil {
				ext.status(st)
			}
			return st
		},
		CAInstall: func() (any, error) { return trust.refresh() },
		CAStatus:  func() any { return trust.status() },
		CARemove: func() error {
			return fmt.Errorf("stop monitoring and use greywatchctl uninstall to remove trust; removing trust while monitoring runs is unsupported")
		},
		FsStats: func() any { return fsm.Stats() },
	}
	if ext.handlers != nil {
		ext.handlers(&handlers)
	}
	api := &ctl.Server{Socket: socket, H: handlers}
	if err := api.Start(); err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	defer api.Stop()

	sdNotify("READY=1")
	go watchdog(ctx)
	<-ctx.Done()
	sdNotify("STOPPING=1")
	logx.Logf(logx.Core, "shutting down")
	return nil
}

// Trust checks run serially in the background; status reads never invoke tools.
type trustState struct {
	mu       sync.Mutex
	snapshot atomic.Pointer[catrust.Status]
	capture  *netcap.Capture
	cert     []byte
}

func (t *trustState) status() catrust.Status {
	if st := t.snapshot.Load(); st != nil {
		return *st
	}
	return catrust.Status{Error: "certificate verification pending"}
}

func (t *trustState) refresh() (any, error) {
	if !t.mu.TryLock() {
		return t.status(), fmt.Errorf("certificate reconciliation already running")
	}
	defer t.mu.Unlock()
	st := catrust.Check(t.cert)
	if !st.Installed {
		t.capture.DisableMITM()
	}
	st, err := catrust.Reconcile(t.cert)
	if st.Installed {
		if e := t.capture.EnableMITM(); e != nil {
			err = e
		}
	} else {
		t.capture.DisableMITM()
	}
	if err != nil {
		st.Error = err.Error()
	}
	t.snapshot.Store(&st)
	return st, err
}

func (t *trustState) run(ctx context.Context) {
	for {
		if _, err := t.refresh(); err != nil {
			logx.Logf(logx.CA, "trust reconciliation: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}
