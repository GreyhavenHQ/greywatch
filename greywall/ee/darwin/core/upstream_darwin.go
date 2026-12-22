package main

import "C"

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"weak"

	"golang.org/x/sys/unix"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/panics"
)

// Upstream connections the network left behind.
//
// The client's side of a flow is not a kernel connection (the system diverts
// it to this extension), so the client learns that the path is dead only
// when the upstream connection ends. Two things end it sooner than the
// kernel's default (many minutes of retransmissions):
//
//   - rxtDropSeconds: the kernel drops a connection whose data stays
//     unacknowledged this long. A server that is alive but does not read
//     (zero window) still acknowledges, so a slow server is not cut.
//   - the address sweep: after a change to a usable network the host calls
//     gw_network_changed; connections bound to a local address the machine no
//     longer has (other Wi-Fi network, interface gone) are closed at once.

// rxtDropSeconds is TCP_RXT_CONNDROPTIME for each upstream connection.
const rxtDropSeconds = 60

// sweepDelay is how long the sweep waits after the last change to a usable
// network: a network that is still coming up must have its addresses first.
const sweepDelay = 3 * time.Second

// trackedConn is an upstream TCP connection in the sweep's list. It embeds
// the *net.TCPConn, so CloseWrite and the rest stay available.
type trackedConn struct {
	*net.TCPConn
	id uint64
}

func (c *trackedConn) Close() error {
	untrackUpstream(c.id)
	return c.TCPConn.Close()
}

// The list holds weak pointers: a connection that some path drops without
// Close leaves the list when the collector frees it (as its descriptor
// does), so the list cannot keep connections alive.
var (
	upstreamsMu  sync.Mutex
	upstreams    = map[uint64]weak.Pointer[trackedConn]{}
	upstreamNext uint64
)

func trackUpstream(tc *net.TCPConn) *trackedConn {
	upstreamsMu.Lock()
	upstreamNext++
	t := &trackedConn{TCPConn: tc, id: upstreamNext}
	upstreams[t.id] = weak.Make(t)
	upstreamsMu.Unlock()
	runtime.AddCleanup(t, untrackUpstream, t.id)
	return t
}

func untrackUpstream(id uint64) {
	upstreamsMu.Lock()
	delete(upstreams, id)
	upstreamsMu.Unlock()
}

// dialTracked is the engine's dialer (relayed and intercepted flows).
func dialTracked(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialTrackedOn(0)(ctx, network, addr)
}

// dialerFor is the dialer for a flow: nil (the engine's own, dialTracked)
// when the client did not bind the flow to an interface.
func dialerFor(boundIf uint32) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if boundIf == 0 {
		return nil
	}
	return dialTrackedOn(boundIf)
}

// dialTrackedOn is dialTracked for a flow that its client bound to the
// interface with index boundIf (0 = not bound: the connection follows the
// routes). The client selected that interface itself (IP_BOUND_IF, or a
// required interface in Network.framework); without the same binding here
// the connection would leave on the default route, which for a VPN client's
// own connection can be its own tunnel.
//
// There is no fallback to a connection that is not bound: if the binding or
// the connect on that interface fails, the dial fails, as the client's own
// connect would.
func dialTrackedOn(boundIf uint32) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialOn(ctx, network, addr, boundIf)
	}
}

// bindIf binds a socket to an interface. network is the dialer's ("tcp4",
// "udp6", ...).
func bindIf(fd int, network string, boundIf uint32) error {
	if strings.HasSuffix(network, "6") {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, int(boundIf))
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, int(boundIf))
}

func dialOn(ctx context.Context, network, addr string, boundIf uint32) (net.Conn, error) {
	d := net.Dialer{Control: func(network, _ string, rc syscall.RawConn) error {
		var bindErr error
		err := rc.Control(func(fd uintptr) {
			// Best effort: a connection without the option still works.
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_RXT_CONNDROPTIME, rxtDropSeconds)
			if boundIf != 0 {
				bindErr = bindIf(int(fd), network, boundIf)
			}
		})
		if bindErr != nil {
			return fmt.Errorf("bind to interface %d: %w", boundIf, bindErr)
		}
		return err
	}}
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return c, nil
	}
	return trackUpstream(tc), nil
}

// localIPs lists the machine's current addresses; a test replaces it.
var localIPs = func() (map[string]bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	have := make(map[string]bool, len(addrs))
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			have[n.IP.String()] = true
		}
	}
	return have, nil
}

// addrGone reports if a's address is not one of the machine's (have).
func addrGone(a net.Addr, have map[string]bool) bool {
	var ip net.IP
	switch v := a.(type) {
	case *net.TCPAddr:
		ip = v.IP
	case *net.UDPAddr:
		ip = v.IP
	}
	if ip == nil || ip.IsUnspecified() {
		return false
	}
	return !have[ip.String()]
}

// sweepUpstreams closes the upstream connections whose local address the
// machine no longer has. Each close ends its flow through the flow's own
// error path. It returns how many it closed.
func sweepUpstreams() int {
	have, err := localIPs()
	if err != nil {
		logf(catCore, "network change: cannot list the addresses: %v", err)
		return 0
	}
	upstreamsMu.Lock()
	var dead []*trackedConn
	for _, w := range upstreams {
		if c := w.Value(); c != nil && addrGone(c.LocalAddr(), have) {
			dead = append(dead, c)
		}
	}
	upstreamsMu.Unlock()
	for _, c := range dead {
		_ = c.Close()
	}

	udpFlowsMu.Lock()
	var deadUDP []*udpFlow
	for _, fs := range udpFlows {
		fs.mu.Lock()
		up := fs.upstream
		fs.mu.Unlock()
		if up != nil && addrGone(up.LocalAddr(), have) {
			deadUDP = append(deadUDP, fs)
		}
	}
	udpFlowsMu.Unlock()
	for _, fs := range deadUDP {
		fs.closeAndNotify()
	}
	return len(dead) + len(deadUDP)
}

var (
	sweepMu    sync.Mutex
	sweepTimer *time.Timer
	sweepGen   uint64 // a newer network change makes an older timer's sweep stale
)

// networkChanged is gw_network_changed. A usable network runs one sweep
// delay after the last change. A network that is not usable runs none, and
// cancels one that waits: with no network, no address is on the machine, and
// a sweep then would close every connection, also those that continue when
// the same address comes back (Wi-Fi that needs some seconds after a wake).
// Such connections are left to the kernel's drop time (rxtDropSeconds).
func networkChanged(usable bool, delay time.Duration) {
	sweepMu.Lock()
	defer sweepMu.Unlock()
	sweepGen++
	gen := sweepGen
	if sweepTimer != nil {
		sweepTimer.Stop()
		sweepTimer = nil
	}
	if !usable {
		return
	}
	sweepTimer = time.AfterFunc(delay, func() {
		defer func() { // a timer goroutine must not end the extension
			if p := recover(); p != nil {
				panics.Log("network change", "sweep stopped", p)
			}
		}()
		sweepMu.Lock()
		stale := gen != sweepGen // Stop came after the timer fired
		sweepMu.Unlock()
		if stale {
			return
		}
		if n := sweepUpstreams(); n > 0 {
			logf(catCore, "network change: closed %d flows on addresses that are gone", n)
		}
	})
}

// gw_network_changed tells Go that the machine's network path changed, and
// if the new path is usable (1) or not (0). The host calls it from its path
// monitor; it returns at once.
//
//export gw_network_changed
func gw_network_changed(usable C.int) {
	networkChanged(usable != 0, sweepDelay)
}

// The port range that macOS uses for a socket without a port (sysctl
// net.inet.ip.portrange.first and .last).
const (
	udpPortFirst = 49152
	udpPortLast  = 65535
	udpBindTries = 32
)

// listenUDPOn makes a UDP socket that is not connected, bound to the
// interface boundIf (0 = not bound). Used for a UDP flow's upstream socket
// and for the QUIC interception's upstream.
//
// The socket is dual-stack and has no address. For such a socket, macOS does
// not keep the port free of IPv4 sockets (measured on macOS 26):
//   - without a port number, it can select a port that an IPv4 socket holds;
//   - with a port number, it refuses the port of a socket with an IPv4
//     address, but accepts the port of a socket on 0.0.0.0.
//
// The IPv4 datagrams for that port then go to the other socket: the flow
// gets no reply, and the other program gets datagrams that are not its own.
// A bind of 0.0.0.0 with the port number is refused for each holder (IPv4
// with or without address, connected, dual-stack). So this function selects
// the port itself, takes it first with such a probe socket, then binds the
// real socket, and tries a different port when one of the two is refused.
func listenUDPOn(boundIf uint32) (*net.UDPConn, error) {
	var lc net.ListenConfig
	if boundIf != 0 {
		lc.Control = func(network, _ string, rc syscall.RawConn) error {
			var bindErr error
			err := rc.Control(func(fd uintptr) {
				// The socket is dual-stack (IPv6 with IPv4-mapped addresses):
				// the IPv6 option is the one that must hold; the IPv4 one is
				// set too where the system accepts it.
				bindErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, int(boundIf))
				if bindErr != nil {
					bindErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, int(boundIf))
				} else {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, int(boundIf))
				}
			})
			if bindErr != nil {
				return fmt.Errorf("bind to interface %d: %w", boundIf, bindErr)
			}
			return err
		}
	}
	var pc net.PacketConn
	var err error
	for range udpBindTries {
		port := udpPortFirst + rand.IntN(udpPortLast-udpPortFirst+1)
		// The probe needs no interface: only its port counts. An error
		// other than "in use" (no IPv4 on this system) is not a holder.
		probe, perr := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
		if errors.Is(perr, syscall.EADDRINUSE) {
			err = perr
			continue
		}
		pc, err = lc.ListenPacket(context.Background(), "udp", ":"+strconv.Itoa(port))
		if probe != nil {
			_ = probe.Close()
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			break
		}
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		// No free port found: let the system select one. This socket can
		// share its port with an IPv4 socket, as before this check.
		logf(catCore, "udp socket: no free port in %d tries; the system selects it (replies can be lost)", udpBindTries)
		pc, err = lc.ListenPacket(context.Background(), "udp", ":0")
	}
	if err != nil {
		return nil, err
	}
	c, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("udp listen returned %T", pc)
	}
	return c, nil
}

// boundNote is the log suffix for a flow that is bound to an interface.
func boundNote(boundIf uint32) string {
	if boundIf == 0 {
		return ""
	}
	return fmt.Sprintf(" (bound to interface %d)", boundIf)
}
