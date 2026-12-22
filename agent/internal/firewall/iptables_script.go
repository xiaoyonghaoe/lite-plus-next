package firewall

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

const (
	IPTablesChainName    = "LITEPLUS_INPUT"
	IPTablesSSHTempChain = "LITEPLUS_SSH_TEMP"
)

// RenderIPTablesScripts builds deterministic `iptables-restore --noflush` (IPv4) and
// `ip6tables-restore --noflush` (IPv6) rulesets for Linux hosts where `nft` is unavailable.
// Rules live inside isolated chains (LITEPLUS_INPUT and LITEPLUS_SSH_TEMP) so unrelated
// host chains (e.g. Docker FORWARD/NAT) are never flushed or disturbed.
func RenderIPTablesScripts(p wsproto.FirewallApplyPayload) (v4Script, v6Script string) {
	return renderIPTablesFamily(p, false), renderIPTablesFamily(p, true)
}

func renderIPTablesFamily(p wsproto.FirewallApplyPayload, isV6 bool) string {
	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(fmt.Sprintf(":%s - [0:0]\n", IPTablesChainName))
	b.WriteString(fmt.Sprintf(":%s - [0:0]\n", IPTablesSSHTempChain))
	b.WriteString(fmt.Sprintf("-F %s\n", IPTablesChainName))
	b.WriteString(fmt.Sprintf("-A %s -i lo -j ACCEPT\n", IPTablesChainName))
	b.WriteString(fmt.Sprintf("-A %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n", IPTablesChainName))

	sshPort := p.SSHPort
	if sshPort <= 0 {
		sshPort = DefaultSSHPort
	}
	if p.SSHWhitelistEnabled {
		for _, cidr := range p.SSHWhitelistCIDRs {
			pfx, err := netip.ParsePrefix(cidr)
			if err != nil {
				continue
			}
			if isV6 != pfx.Addr().Is6() {
				continue
			}
			b.WriteString(fmt.Sprintf("-A %s -s %s -p tcp --dport %d -j ACCEPT\n", IPTablesChainName, pfx.String(), sshPort))
		}
		b.WriteString(fmt.Sprintf("-A %s -p tcp --dport %d -j %s\n", IPTablesChainName, sshPort, IPTablesSSHTempChain))
		b.WriteString(fmt.Sprintf("-A %s -p tcp --dport %d -j DROP\n", IPTablesChainName, sshPort))
	} else {
		b.WriteString(fmt.Sprintf("-A %s -p tcp --dport %d -j ACCEPT\n", IPTablesChainName, sshPort))
	}

	if !isV6 && p.BlockPingV4 {
		b.WriteString(fmt.Sprintf("-A %s -p icmp --icmp-type echo-request -j DROP\n", IPTablesChainName))
	}
	if isV6 && p.BlockPingV6 {
		b.WriteString(fmt.Sprintf("-A %s -p ipv6-icmp --icmpv6-type echo-request -j DROP\n", IPTablesChainName))
	}

	sorted := append([]wsproto.FirewallRuleSpec(nil), p.Rules...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority < sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})

	wantStack := "v4"
	if isV6 {
		wantStack = "v6"
	}
	for _, r := range sorted {
		if !r.Enabled || r.Stack != wantStack {
			continue
		}
		line := formatIPTablesRuleLine(r)
		if line != "" {
			b.WriteString(line + "\n")
		}
	}

	if !isV6 && p.DefaultDenyV4 {
		b.WriteString(fmt.Sprintf("-A %s -j DROP\n", IPTablesChainName))
	}
	if isV6 && p.DefaultDenyV6 {
		b.WriteString(fmt.Sprintf("-A %s -j DROP\n", IPTablesChainName))
	}

	b.WriteString("COMMIT\n")
	return b.String()
}

func formatIPTablesRuleLine(r wsproto.FirewallRuleSpec) string {
	parts := []string{"-A", IPTablesChainName}
	if r.Source != "" {
		parts = append(parts, "-s", r.Source)
	}
	parts = append(parts, "-p", r.Protocol)

	portExpr := strings.TrimSpace(r.Port)
	if portExpr != "" && portExpr != "*" {
		// iptables uses start:end for port ranges whereas nftables uses start-end.
		iptPort := strings.ReplaceAll(portExpr, "-", ":")
		parts = append(parts, "--dport", iptPort)
	}
	target := "ACCEPT"
	if r.Action == "deny" {
		target = "DROP"
	}
	parts = append(parts, "-j", target)
	return strings.Join(parts, " ")
}

// IPTablesCommand represents a single iptables / ip6tables CLI invocation.
type IPTablesCommand struct {
	Binary string // "iptables" or "ip6tables"
	Args   []string
}

// BuildSSHTempIPTablesCommands builds iptables / ip6tables commands for firewall.ssh_temp
// when running on the iptables fallback backend.
func BuildSSHTempIPTablesCommands(req wsproto.FirewallSSHTempPayload, sshPort int) ([]IPTablesCommand, error) {
	if sshPort <= 0 {
		sshPort = DefaultSSHPort
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "close":
		return []IPTablesCommand{
			{Binary: "iptables", Args: []string{"-F", IPTablesSSHTempChain}},
			{Binary: "ip6tables", Args: []string{"-F", IPTablesSSHTempChain}},
		}, nil

	case "open":
		scope := strings.ToLower(strings.TrimSpace(req.Scope))
		if scope == "" {
			scope = "my_ip"
		}
		portStr := fmt.Sprintf("%d", sshPort)
		if scope == "all" {
			return []IPTablesCommand{
				{Binary: "iptables", Args: []string{"-A", IPTablesSSHTempChain, "-p", "tcp", "--dport", portStr, "-j", "ACCEPT"}},
				{Binary: "ip6tables", Args: []string{"-A", IPTablesSSHTempChain, "-p", "tcp", "--dport", portStr, "-j", "ACCEPT"}},
			}, nil
		}
		norm, err := normalizeCIDR(req.IP)
		if err != nil {
			return nil, fmt.Errorf("invalid ssh_temp ip %q: %w", req.IP, err)
		}
		pfx := netip.MustParsePrefix(norm)
		bin := "iptables"
		if pfx.Addr().Is6() {
			bin = "ip6tables"
		}
		return []IPTablesCommand{
			{Binary: bin, Args: []string{"-A", IPTablesSSHTempChain, "-s", pfx.String(), "-p", "tcp", "--dport", portStr, "-j", "ACCEPT"}},
		}, nil

	default:
		return nil, fmt.Errorf("unsupported ssh_temp action %q", req.Action)
	}
}
