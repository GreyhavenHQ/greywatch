package netcap

import (
	"strings"
	"testing"
)

func TestRenderRulesetAllPorts(t *testing.T) {
	s := RenderRuleset(RulesetOptions{ProxyPort: 44343, ExcludeCIDRs: []string{"10.0.0.0/8", "fd00::/8"}})
	for _, want := range []string{
		"add table inet greywatch\n", "delete table inet greywatch\n",
		"type nat hook output priority -100",
		"meta mark 0x4757 return",
		"fib daddr type local return",
		"ip daddr { 10.0.0.0/8 } return",
		"ip6 daddr { fd00::/8 } return",
		"meta l4proto tcp redirect to :44343",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
}

func TestRenderRulesetPorts(t *testing.T) {
	s := RenderRuleset(RulesetOptions{ProxyPort: 1, InterceptPorts: []int{80, 443}})
	if !strings.Contains(s, "tcp dport { 80, 443 } redirect to :1") {
		t.Fatalf("ports rule missing:\n%s", s)
	}
	if strings.Contains(s, "meta l4proto tcp redirect") {
		t.Fatal("all-ports rule must not appear when ports are given")
	}
}

func TestIPv4OnlyRulesExcludeIPv6(t *testing.T) {
	rules := RenderRuleset(RulesetOptions{ProxyPort: 44343, IPv4Only: true})
	if !strings.Contains(rules, "meta nfproto ipv6 return") {
		t.Fatal("IPv4 listener must not redirect IPv6")
	}
}

func TestRenderRulesetUDP(t *testing.T) {
	s := RenderRuleset(RulesetOptions{ProxyPort: 44343, UDPPorts: DefaultUDPPorts, ExcludeCIDRs: []string{"10.0.0.0/8", "fd00::/8"}, IPv4Only: true})
	for _, want := range []string{
		"set udp_released4 {\n\t\ttype ipv4_addr . inet_service . ipv4_addr . inet_service\n\t\tflags dynamic,timeout\n\t\tsize 65535\n\t\ttimeout 2m\n",
		"set udp_released6 {\n\t\ttype ipv6_addr . inet_service . ipv6_addr . inet_service\n",
		"chain udp_divert {\n\t\ttype filter hook output priority -150; policy accept;\n\t\tmeta l4proto != udp return\n\t\tudp dport != { 443 } return\n\t\tmeta mark != 0x0 return\n",
		"\t\tip daddr { 10.0.0.0/8 } return\n\t\tip6 daddr { fd00::/8 } return\n\t\tmeta nfproto ipv4 ip saddr . udp sport . ip daddr . udp dport @udp_released4 return\n",
		"meta nfproto ipv6 ip6 saddr . udp sport . ip6 daddr . udp dport @udp_released6 return\n\t\tqueue num 18263 bypass\n",
		"chain udp_verdict {\n\t\ttype filter hook output priority -149; policy accept;\n",
		"meta mark 0x47570001 meta nfproto ipv4 update @udp_released4 { ip saddr . udp sport . ip daddr . udp dport } meta mark set 0x0 return\n",
		"meta mark 0x47570001 meta nfproto ipv6 update @udp_released6 { ip6 saddr . udp sport . ip6 daddr . udp dport } meta mark set 0x0 return\n",
		"{ ip6 saddr . udp sport . ip6 daddr . udp dport } meta mark set 0x0 return\n\t\tmeta mark 0x47570001 meta mark set 0x0 return\n",
		"meta mark 0x47570002 meta mark set 0x0 reject\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	// IPv4Only is the TCP listener's limit: it must not stop IPv6 QUIC from
	// being queued.
	if i := strings.Index(s, "chain udp_divert"); strings.Contains(s[i:], "meta nfproto ipv6 return") {
		t.Error("the UDP chains skip IPv6")
	}
	if strings.Count(s, "{") != strings.Count(s, "}") {
		t.Error("unbalanced braces")
	}
}

// Without UDP ports the table is the TCP redirect alone, as before.
func TestRenderRulesetNoUDP(t *testing.T) {
	s := RenderRuleset(RulesetOptions{ProxyPort: 44343})
	for _, not := range []string{"udp", "queue", "set "} {
		if strings.Contains(s, not) {
			t.Errorf("%q in a TCP-only table:\n%s", not, s)
		}
	}
}
