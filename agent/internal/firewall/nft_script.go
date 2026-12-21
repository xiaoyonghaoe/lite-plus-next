package firewall

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/lite-plus/lite-plus-next/shared/wsproto"
)

// RenderNFTablesScript builds the deterministic nftables ruleset for `table inet liteplus`
// (hook input priority -150) suitable for live application and non-root boot loading
// at /opt/lite-plus-agent/firewall-boot.nft.
func RenderNFTablesScript(p wsproto.FirewallApplyPayload) string {
	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("# Managed by lite-agent (non-root CAP_NET_ADMIN)\n")
	b.WriteString(fmt.Sprintf("table inet %s\n", TableName))
	b.WriteString(fmt.Sprintf("delete table inet %s\n\n", TableName))
	b.WriteString(fmt.Sprintf("table inet %s {\n", TableName))

	// Native-TTL dynamic SSH temporary allow sets (kernel auto-expires entries even if Panel is offline).
	b.WriteString("    set ssh_temp4 {\n")
	b.WriteString("        type ipv4_addr\n")
	b.WriteString("        flags interval, timeout\n")
	b.WriteString("    }\n")
	b.WriteString("    set ssh_temp6 {\n")
	b.WriteString("        type ipv6_addr\n")
	b.WriteString("        flags interval, timeout\n")
	b.WriteString("    }\n\n")

	b.WriteString(fmt.Sprintf("    chain %s {\n", ChainName))
	b.WriteString(fmt.Sprintf("        type filter hook input priority %d; policy accept;\n", ChainPriority))
	b.WriteString("        iif lo accept\n")
	b.WriteString("        ct state established,related accept\n")

	// Priority-1 manual SSH port protection (Spec Section 3.1 & 7.4).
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
			if pfx.Addr().Is4() {
				b.WriteString(fmt.Sprintf("        ip saddr %s tcp dport %d accept comment \"ssh-whitelist\"\n", pfx.String(), sshPort))
			} else {
				b.WriteString(fmt.Sprintf("        ip6 saddr %s tcp dport %d accept comment \"ssh-whitelist\"\n", pfx.String(), sshPort))
			}
		}
		b.WriteString(fmt.Sprintf("        ip saddr @ssh_temp4 tcp dport %d accept comment \"ssh-temp-v4\"\n", sshPort))
		b.WriteString(fmt.Sprintf("        ip6 saddr @ssh_temp6 tcp dport %d accept comment \"ssh-temp-v6\"\n", sshPort))
		b.WriteString(fmt.Sprintf("        tcp dport %d drop comment \"ssh-deny-others\"\n", sshPort))
	} else {
		// Default OFF: explicitly keep SSH reachable so newly deployed agents NEVER lock out administrators.
		b.WriteString(fmt.Sprintf("        tcp dport %d accept comment \"ssh-open-default\"\n", sshPort))
	}

	// Dual-stack interlocked Ping blocking (never modifies /proc/sys).
	if p.BlockPingV4 {
		b.WriteString("        icmp type echo-request drop comment \"block-ping-v4\"\n")
	}
	if p.BlockPingV6 {
		b.WriteString("        icmpv6 type echo-request drop comment \"block-ping-v6\"\n")
	}

	// Custom / inbound-linked rules sorted by priority ASC.
	sorted := append([]wsproto.FirewallRuleSpec(nil), p.Rules...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority < sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})

	for _, r := range sorted {
		if !r.Enabled {
			continue
		}
		line := formatNFTRuleLine(r)
		if line != "" {
			b.WriteString("        " + line + "\n")
		}
	}

	// Dual-stack interlocked default deny at end of input chain.
	if p.DefaultDenyV4 {
		b.WriteString("        meta nfproto ipv4 drop comment \"default-deny-v4\"\n")
	}
	if p.DefaultDenyV6 {
		b.WriteString("        meta nfproto ipv6 drop comment \"default-deny-v6\"\n")
	}

	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String()
}

func formatNFTRuleLine(r wsproto.FirewallRuleSpec) string {
	var parts []string
	if r.Stack == "v4" {
		if r.Source != "" {
			parts = append(parts, "ip saddr "+r.Source)
		} else {
			parts = append(parts, "meta nfproto ipv4")
		}
	} else {
		if r.Source != "" {
			parts = append(parts, "ip6 saddr "+r.Source)
		} else {
			parts = append(parts, "meta nfproto ipv6")
		}
	}

	portExpr := strings.TrimSpace(r.Port)
	if portExpr != "" && portExpr != "*" {
		parts = append(parts, fmt.Sprintf("%s dport %s", r.Protocol, portExpr))
	} else {
		parts = append(parts, "meta l4proto "+r.Protocol)
	}

	verdict := "accept"
	if r.Action == "deny" {
		verdict = "drop"
	}
	parts = append(parts, verdict)
	if r.Comment != "" {
		safeComment := strings.ReplaceAll(r.Comment, `"`, `'`)
		parts = append(parts, fmt.Sprintf(`comment %q`, safeComment))
	}
	return strings.Join(parts, " ")
}

// BuildSSHTempNFTCommands builds the exact nftables set commands for firewall.ssh_temp.
func BuildSSHTempNFTCommands(req wsproto.FirewallSSHTempPayload) ([][]string, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "close":
		return [][]string{
			{"flush", "set", "inet", TableName, "ssh_temp4"},
			{"flush", "set", "inet", TableName, "ssh_temp6"},
		}, nil

	case "open":
		ttl := req.TTLSec
		if ttl <= 0 {
			ttl = DefaultSSHTTLSec
		}
		scope := strings.ToLower(strings.TrimSpace(req.Scope))
		if scope == "" {
			scope = "my_ip"
		}
		if scope == "all" {
			return [][]string{
				{"add", "element", "inet", TableName, "ssh_temp4", fmt.Sprintf("{ 0.0.0.0/0 timeout %ds }", ttl)},
				{"add", "element", "inet", TableName, "ssh_temp6", fmt.Sprintf("{ ::/0 timeout %ds }", ttl)},
			}, nil
		}
		norm, err := normalizeCIDR(req.IP)
		if err != nil {
			return nil, fmt.Errorf("invalid ssh_temp ip %q: %w", req.IP, err)
		}
		pfx := netip.MustParsePrefix(norm)
		setName := "ssh_temp4"
		if pfx.Addr().Is6() {
			setName = "ssh_temp6"
		}
		return [][]string{
			{"add", "element", "inet", TableName, setName, fmt.Sprintf("{ %s timeout %ds }", pfx.String(), ttl)},
		}, nil

	default:
		return nil, fmt.Errorf("unsupported ssh_temp action %q", req.Action)
	}
}

// BuildWindowsNetshCommands constructs Windows `netsh advfirewall` commands under group "Lite Plus".
func BuildWindowsNetshCommands(p wsproto.FirewallApplyPayload) [][]string {
	cmds := [][]string{
		{"advfirewall", "firewall", "delete", "rule", "name=all", "group=Lite Plus"},
	}
	for _, r := range p.Rules {
		if !r.Enabled {
			continue
		}
		act := "allow"
		if r.Action == "deny" {
			act = "block"
		}
		args := []string{
			"advfirewall", "firewall", "add", "rule",
			"name=LitePlus-" + r.ID,
			"group=Lite Plus",
			"dir=in",
			"action=" + act,
			"protocol=" + r.Protocol,
		}
		if r.Port != "" && r.Port != "*" {
			args = append(args, "localport="+r.Port)
		}
		if r.Source != "" {
			args = append(args, "remoteip="+r.Source)
		}
		cmds = append(cmds, args)
	}
	return cmds
}
