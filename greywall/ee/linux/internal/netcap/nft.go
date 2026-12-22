package netcap

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/sockmark"
)

// TableName is the nftables table the daemon owns. Everything lives in one
// table so a single `delete table` (also run by the unit's ExecStopPost)
// removes every rule atomically.
const TableName = "greywatch"

// UDP diversion (QUIC). The kernel puts each UDP datagram to a diverted
// port in a queue (nfnetlink_queue) and holds it until the daemon gives a
// verdict. The verdict is "accept" with a packet mark, and the udp_verdict
// chain does what the mark says:
//
//   - MarkUDPRelease: the flow is not intercepted. The datagram continues
//     from the client's own socket, unchanged, and its addresses go into a
//     set. Later datagrams of the flow match the set and skip the queue, so
//     only the opening of a flow crosses user space.
//   - MarkUDPBlock: the datagram is rejected (ICMP port unreachable), so a
//     client with a connected socket gets an error at once and uses TCP.
//
// A flow the daemon relays itself gets "drop" verdicts.
const (
	// UDPQueueNum is the queue number ("GW", like sockmark.Mark).
	UDPQueueNum = 0x4757
	// MarkUDPRelease and MarkUDPBlock are the verdict marks. They are on a
	// packet only between the verdict and the udp_verdict chain, which sets
	// the mark back to 0.
	MarkUDPRelease = 0x47570001
	MarkUDPBlock   = 0x47570002
	// UDPReleasedTimeout is how long a released flow skips the queue. The
	// time is not restarted, so a flow that is still in use sends one
	// datagram through the daemon each time it ends. That datagram is how
	// the daemon knows the flow is alive (udpIdle is longer than this).
	UDPReleasedTimeout = "2m"
)

// DefaultUDPPorts are the UDP destination ports diverted: QUIC (HTTP/3).
var DefaultUDPPorts = []int{443}

// RulesetOptions parameterizes the generated nft script.
type RulesetOptions struct {
	IPv4Only       bool
	ProxyPort      int
	InterceptPorts []int    // empty = all TCP ports
	ExcludeCIDRs   []string // never redirected (in addition to the built-ins)
	// UDPPorts are the UDP destination ports queued for the daemon. Empty
	// means no UDP diversion (TCP only).
	UDPPorts []int
}

// RenderRuleset produces an `nft -f` script that atomically (re)creates the
// table. `add table` is a no-op when it exists, so the following `delete` never
// fails, and the whole file is one transaction.
//
// With UDPPorts, the table also diverts UDP (QUIC): see renderUDP.
//
// Only locally generated traffic is redirected (nat/output hook), which is
// exactly the macOS transparent-proxy scope. Excluded: packets the daemon
// marked (its own upstreams), anything to a local address
// (loopback, the host's own IPs), link-local and multicast, and operator
// CIDRs.
func RenderRuleset(o RulesetOptions) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", TableName)
	fmt.Fprintf(&b, "delete table inet %s\n", TableName)
	fmt.Fprintf(&b, "table inet %s {\n", TableName)
	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype nat hook output priority -100; policy accept;\n")
	fmt.Fprintf(&b, "\t\tmeta mark 0x%x return\n", sockmark.Mark)
	b.WriteString("\t\toifname \"lo\" return\n")
	b.WriteString("\t\tfib daddr type local return\n")
	b.WriteString("\t\tip daddr { 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } return\n")
	b.WriteString("\t\tip6 daddr { ::1, fe80::/10, ff00::/8 } return\n")
	var v4, v6 []string
	for _, c := range o.ExcludeCIDRs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if strings.Contains(c, ":") {
			v6 = append(v6, c)
		} else {
			v4 = append(v4, c)
		}
	}
	if len(v4) > 0 {
		fmt.Fprintf(&b, "\t\tip daddr { %s } return\n", strings.Join(v4, ", "))
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "\t\tip6 daddr { %s } return\n", strings.Join(v6, ", "))
	}
	if o.IPv4Only {
		b.WriteString("\t\tmeta nfproto ipv6 return\n")
	}
	if len(o.InterceptPorts) > 0 {
		ports := make([]string, 0, len(o.InterceptPorts))
		for _, p := range o.InterceptPorts {
			ports = append(ports, strconv.Itoa(p))
		}
		fmt.Fprintf(&b, "\t\ttcp dport { %s } redirect to :%d\n", strings.Join(ports, ", "), o.ProxyPort)
	} else {
		fmt.Fprintf(&b, "\t\tmeta l4proto tcp redirect to :%d\n", o.ProxyPort)
	}
	b.WriteString("\t}\n")
	if len(o.UDPPorts) > 0 {
		renderUDP(&b, o, v4, v6)
	}
	b.WriteString("}\n")
	return b.String()
}

// renderUDP writes the UDP diversion: the two sets of released flows, the
// chain that queues, and the chain that applies a verdict's mark. Both
// chains are filter chains at the output hook (locally generated traffic
// only, as for TCP), after conntrack and before the nat chain.
//
// Not queued: packets that already have a mark. That is the daemon's own
// sockets (sockmark.Mark) and traffic that other software marked (a VPN's
// policy routing); the verdict mark would replace that mark. Then the same
// destinations as for TCP. IPv4Only does not apply: UDP needs no listener.
func renderUDP(b *strings.Builder, o RulesetOptions, exclude4, exclude6 []string) {
	const (
		tuple4 = "ip saddr . udp sport . ip daddr . udp dport"
		tuple6 = "ip6 saddr . udp sport . ip6 daddr . udp dport"
	)
	for _, set := range []struct{ name, addr string }{{"udp_released4", "ipv4_addr"}, {"udp_released6", "ipv6_addr"}} {
		fmt.Fprintf(b, "\tset %s {\n", set.name)
		fmt.Fprintf(b, "\t\ttype %s . inet_service . %s . inet_service\n", set.addr, set.addr)
		b.WriteString("\t\tflags dynamic,timeout\n")
		b.WriteString("\t\tsize 65535\n")
		fmt.Fprintf(b, "\t\ttimeout %s\n", UDPReleasedTimeout)
		b.WriteString("\t}\n")
	}
	ports := make([]string, 0, len(o.UDPPorts))
	for _, p := range o.UDPPorts {
		ports = append(ports, strconv.Itoa(p))
	}
	b.WriteString("\tchain udp_divert {\n")
	b.WriteString("\t\ttype filter hook output priority -150; policy accept;\n")
	b.WriteString("\t\tmeta l4proto != udp return\n")
	fmt.Fprintf(b, "\t\tudp dport != { %s } return\n", strings.Join(ports, ", "))
	b.WriteString("\t\tmeta mark != 0x0 return\n")
	b.WriteString("\t\toifname \"lo\" return\n")
	b.WriteString("\t\tfib daddr type local return\n")
	b.WriteString("\t\tip daddr { 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } return\n")
	b.WriteString("\t\tip6 daddr { ::1, fe80::/10, ff00::/8 } return\n")
	if len(exclude4) > 0 {
		fmt.Fprintf(b, "\t\tip daddr { %s } return\n", strings.Join(exclude4, ", "))
	}
	if len(exclude6) > 0 {
		fmt.Fprintf(b, "\t\tip6 daddr { %s } return\n", strings.Join(exclude6, ", "))
	}
	fmt.Fprintf(b, "\t\tmeta nfproto ipv4 %s @udp_released4 return\n", tuple4)
	fmt.Fprintf(b, "\t\tmeta nfproto ipv6 %s @udp_released6 return\n", tuple6)
	// bypass: with no daemon on the queue, the kernel accepts the packet.
	fmt.Fprintf(b, "\t\tqueue num %d bypass\n", UDPQueueNum)
	b.WriteString("\t}\n")
	b.WriteString("\tchain udp_verdict {\n")
	b.WriteString("\t\ttype filter hook output priority -149; policy accept;\n")
	b.WriteString("\t\tmeta l4proto != udp return\n")
	fmt.Fprintf(b, "\t\tmeta mark 0x%x meta nfproto ipv4 update @udp_released4 { %s } meta mark set 0x0 return\n", MarkUDPRelease, tuple4)
	fmt.Fprintf(b, "\t\tmeta mark 0x%x meta nfproto ipv6 update @udp_released6 { %s } meta mark set 0x0 return\n", MarkUDPRelease, tuple6)
	// A full set stops the rule at "update" (the flow then stays on the
	// queue): the mark must still not leave with the packet.
	fmt.Fprintf(b, "\t\tmeta mark 0x%x meta mark set 0x0 return\n", MarkUDPRelease)
	fmt.Fprintf(b, "\t\tmeta mark 0x%x meta mark set 0x0 reject\n", MarkUDPBlock)
	b.WriteString("\t}\n")
}

// RenderTeardown produces the script that removes the table (idempotent).
func RenderTeardown() string {
	return fmt.Sprintf("add table inet %s\ndelete table inet %s\n", TableName, TableName)
}
