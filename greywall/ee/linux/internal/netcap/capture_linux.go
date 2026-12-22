package netcap

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/attrib"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
	core "github.com/GreyhavenHQ/greywatch/greywall/internal/ee/netcap"
)

// rulesetWatchdog re-installs the nft table if something (a firewall reload,
// an admin) removed it, and keeps the status honest meanwhile.
const rulesetWatchdog = 30 * time.Second

// nftPlatform is the nftables redirect (TCP) and the packet queue (UDP).
type nftPlatform struct {
	c         *core.Capture
	resolver  attrib.Resolver
	listeners []net.Listener
	rulesMu   sync.Mutex
	// udp is the UDP diversion; nil when it is off or could not start. Set
	// in Start and cleared in Stop, both under rulesMu.
	udp *udpCapture
}

func newPlatform(resolver attrib.Resolver) core.Platform { return &nftPlatform{resolver: resolver} }

// Start binds the loopback listeners (REDIRECT sends locally generated
// packets to 127.0.0.1 / ::1), installs the nft table and begins accepting.
func (p *nftPlatform) Start(c *core.Capture) error {
	p.c = c
	if err := NftAvailable(); err != nil {
		return err
	}
	port := c.Options().ProxyPort
	for _, addr := range []string{"127.0.0.1", "::1"} {
		ln, err := net.Listen("tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
		if err != nil {
			// Only a missing IPv6 stack downgrades to IPv4-only; anything else
			// (a squatter on [::1]:port) would let IPv6 bypass capture.
			if addr == "::1" && (errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL)) {
				logx.Logf(logx.Core, "ipv6 listener unavailable (%v); intercepting IPv4 only", err)
				continue
			}
			return fmt.Errorf("listen %s: %w", addr, err)
		}
		p.listeners = append(p.listeners, ln)
		go p.acceptLoop(ln)
	}
	p.rulesMu.Lock()
	defer p.rulesMu.Unlock()
	// The queue is bound before the rules send packets to it. UDP is an
	// addition: without it (no nfnetlink_queue, or an nft that refuses the
	// rules) TCP is still captured, and QUIC goes out directly as before.
	if !c.Options().NoUDP {
		u, err := startUDP(c, p.resolver, c.Stopping())
		if err != nil {
			logx.Logf(logx.Core, "udp diversion unavailable (QUIC is not captured): %v", err)
		}
		p.udp = u
	}
	if err := ApplyRuleset(p.rulesetOptions()); err != nil {
		if p.udp == nil {
			return err
		}
		logx.Logf(logx.Core, "nft ruleset with udp diversion refused (QUIC is not captured): %v", err)
		p.udp.stop()
		p.udp = nil
		if err := ApplyRuleset(p.rulesetOptions()); err != nil {
			return err
		}
	}
	if p.udp != nil {
		c.SetUDPDiversion(true)
		logx.Logf(logx.Core, "udp diversion active: ports %v, queue %d", DefaultUDPPorts, UDPQueueNum)
	}
	go p.watchRuleset()
	return nil
}

// rulesetOptions is the ruleset for the current state; rulesMu is held.
func (p *nftPlatform) rulesetOptions() RulesetOptions {
	o := p.c.Options()
	r := RulesetOptions{IPv4Only: len(p.listeners) == 1, ProxyPort: o.ProxyPort, InterceptPorts: o.InterceptPorts, ExcludeCIDRs: o.ExcludeCIDRs}
	if p.udp != nil {
		r.UDPPorts = DefaultUDPPorts
	}
	return r
}

// Stop removes the nft table (traffic then flows directly) and closes the
// listeners.
func (p *nftPlatform) Stop() {
	p.rulesMu.Lock()
	defer p.rulesMu.Unlock()
	if err := TeardownRuleset(); err != nil {
		logx.Logf(logx.Core, "nft teardown: %v", err)
	}
	for _, ln := range p.listeners {
		_ = ln.Close()
	}
	// After the rules: nothing new is queued, and what the queue holds is
	// accepted.
	if p.udp != nil {
		p.c.SetUDPDiversion(false)
		p.udp.stop()
		p.udp = nil
	}
}

func (p *nftPlatform) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-p.c.Stopping():
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go p.handleAccepted(conn)
	}
}

func (p *nftPlatform) handleAccepted(conn net.Conn) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		_ = conn.Close()
		return
	}
	dst, err := originalDst(tc)
	if err != nil {
		logx.Logf(logx.Core, "original destination unavailable for %s: %v", conn.RemoteAddr(), err)
		_ = conn.Close()
		return
	}
	// Loop guard: a connection addressed to the listener itself.
	if int(dst.Port()) == p.c.Options().ProxyPort && dst.Addr().IsLoopback() {
		_ = conn.Close()
		return
	}
	src, err := originalSource(tc, dst)
	if err != nil {
		// Relay without attributing rather than trust a possibly remapped port.
		logx.Logf(logx.Core, "original source unavailable for %s: %v", conn.RemoteAddr(), err)
	}
	p.c.Serve(conn, src, dst, core.Hint{})
}

func (p *nftPlatform) watchRuleset() {
	t := time.NewTicker(rulesetWatchdog)
	defer t.Stop()
	for {
		select {
		case <-p.c.Stopping():
			return
		case <-t.C:
			p.checkRuleset()
		}
	}
}

func (p *nftPlatform) checkRuleset() {
	p.rulesMu.Lock()
	defer p.rulesMu.Unlock()
	select {
	case <-p.c.Stopping():
		return
	default:
	}
	if RulesetPresent() {
		p.c.SetRedirect(true, "")
		return
	}
	logx.Logf(logx.Core, "nft table missing; re-installing")
	if err := ApplyRuleset(p.rulesetOptions()); err != nil {
		p.c.SetRedirect(false, "nft ruleset missing: "+err.Error())
		return
	}
	p.c.SetRedirect(true, "")
}

// ParseDst is a helper for tests and tools.
func ParseDst(s string) (netip.AddrPort, error) { return netip.ParseAddrPort(s) }
