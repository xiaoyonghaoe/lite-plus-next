package install

import (
	"fmt"
	"strings"
)

const (
	DefaultServiceName = "lite-agent"
	DefaultDataDir     = "/opt/lite-plus-agent"
	DefaultBinaryPath  = "/usr/local/bin/lite-agent"
	DefaultUser        = "lite-agent"
	DefaultGroup       = "lite-agent"
)

// Params configures rendered install scripts and sandbox service units.
// NOTE: CF API Tokens are strictly prohibited on Agents and never appear here.
type Params struct {
	Endpoint         string
	Token            string
	DataDir          string
	BinaryPath       string
	ServiceName      string
	DownloadURL      string
	GitHubProxy      string
	CFAccessClientID string
	CFAccessSecret   string
	EnableL7Logs     bool
	InsecureTLS      bool
}

func (p Params) withDefaults() Params {
	out := p
	if out.DataDir == "" {
		out.DataDir = DefaultDataDir
	}
	if out.BinaryPath == "" {
		out.BinaryPath = DefaultBinaryPath
	}
	if out.ServiceName == "" {
		out.ServiceName = DefaultServiceName
	}
	if out.DownloadURL == "" {
		out.DownloadURL = "https://github.com/xiaoyonghaoe/lite-plus-next/releases/latest/download/lite-agent-linux-amd64"
	}
	return out
}

// ComputeSysctlBufMax returns the Appendix A.3 3-tier adaptive socket buffer size in bytes:
//
//	<= 700 MiB      -> 8 MiB  (8388608)
//	701..1536 MiB   -> 16 MiB (16777216)
//	> 1536 MiB      -> 32 MiB (33554432)
func ComputeSysctlBufMax(hostMemMB uint64) uint64 {
	switch {
	case hostMemMB <= 700:
		return 8388608
	case hostMemMB <= 1536:
		return 16777216
	default:
		return 33554432
	}
}

// RenderLinuxSysctlConf renders /etc/sysctl.d/zzz-lite-plus-tuning.conf per Appendix A.3.
// Deliberately NEVER modifies net.ipv4.tcp_fastopen.
func RenderLinuxSysctlConf(hostMemMB uint64) string {
	bufMax := ComputeSysctlBufMax(hostMemMB)
	return fmt.Sprintf(`# Managed by Lite-Plus Next (Appendix A.3 baseline)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = %d
net.core.wmem_max = %d
net.ipv4.tcp_rmem = 4096 87380 %d
net.ipv4.tcp_wmem = 4096 65536 %d
net.ipv4.tcp_moderate_rcvbuf = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_no_metrics_save = 1
net.ipv4.tcp_ecn = 0
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_retries2 = 5
-net.mptcp.enabled = 0
vm.swappiness = 10
`, bufMax, bufMax, bufMax, bufMax)
}

// RenderSystemdUnit renders the hardened non-root lite-agent systemd service unit (Spec Section 7.6).
func RenderSystemdUnit(raw Params) string {
	p := raw.withDefaults()
	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Lite-Plus Next Non-Root Agent\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("Wants=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("User=" + DefaultUser + "\n")
	b.WriteString("Group=" + DefaultGroup + "\n")
	if p.EnableL7Logs {
		b.WriteString("SupplementaryGroups=adm systemd-journal\n")
	}
	b.WriteString("AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE\n")
	b.WriteString("CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE\n")
	b.WriteString("NoNewPrivileges=true\n")
	b.WriteString("ProtectSystem=strict\n")
	b.WriteString("ReadWritePaths=" + p.DataDir + "\n")
	b.WriteString("ProtectHome=true\n")
	b.WriteString("PrivateTmp=true\n")
	b.WriteString("Environment=GODEBUG=disablethp=1\n")
	b.WriteString("Environment=GOGC=50\n")
	b.WriteString("Environment=AGENT_DATA_DIR=" + p.DataDir + "\n")
	if p.Endpoint != "" {
		b.WriteString("Environment=LITE_AGENT_ENDPOINT=" + p.Endpoint + "\n")
	}
	if p.Token != "" {
		b.WriteString("Environment=LITE_AGENT_TOKEN=" + p.Token + "\n")
	}
	if p.CFAccessClientID != "" && p.CFAccessSecret != "" {
		b.WriteString("Environment=CF_ACCESS_CLIENT_ID=" + p.CFAccessClientID + "\n")
		b.WriteString("Environment=CF_ACCESS_CLIENT_SECRET=" + p.CFAccessSecret + "\n")
	}
	execCmd := p.BinaryPath + " --data-dir=" + p.DataDir
	if p.InsecureTLS {
		execCmd += " --insecure-tls"
	}
	b.WriteString("ExecStart=" + execCmd + "\n")
	b.WriteString("Restart=always\n")
	b.WriteString("RestartSec=3\n")
	b.WriteString("LimitNOFILE=1048576\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	return b.String()
}

// RenderFirewallBootUnit renders the non-root lite-plus-firewall.service boot loader unit (Spec Section 7.6).
func RenderFirewallBootUnit(raw Params) string {
	p := raw.withDefaults()
	bootFile := strings.TrimRight(p.DataDir, "/") + "/firewall-boot.nft"
	return fmt.Sprintf(`[Unit]
Description=Lite-Plus Next Non-Root Firewall Boot Loader
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
User=%s
Group=%s
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=true
ProtectSystem=strict
ReadOnlyPaths=%s
ProtectHome=true
PrivateTmp=true
ExecStart=/bin/sh -c '[ -f %s ] && /usr/sbin/nft -f %s || true'

[Install]
WantedBy=multi-user.target
`, DefaultUser, DefaultGroup, p.DataDir, bootFile, bootFile)
}

// RenderLinuxTuningScript renders the Appendix A.3 tuning snippet (skips containers & NixOS).
func RenderLinuxTuningScript() string {
	return `# Appendix A.3: Linux system & kernel tuning (skip containers & NixOS)
if [ ! -f /etc/NIXOS ] && ! (command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt -c >/dev/null 2>&1); then
  # 1. journald disk cap (50M)
  mkdir -p /etc/systemd/journald.conf.d
  cat >/etc/systemd/journald.conf.d/99-lite-plus-limit.conf <<'EOF'
[Journal]
SystemMaxUse=50M
RuntimeMaxUse=20M
EOF
  systemctl restart systemd-journald || true
  journalctl --vacuum-size=50M || true

  # 2. Low-memory (<= 2048 MiB) automatic 1G Swap when no active swap and > 2 GiB free
  MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
  SWAP_KB=$(awk '/SwapTotal/ {print $2}' /proc/meminfo)
  ROOT_FREE_MB=$(df -m / | awk 'NR==2 {print $4}')
  if [ "${MEM_MB:-0}" -le 2048 ] && [ "${SWAP_KB:-0}" -eq 0 ] && [ "${ROOT_FREE_MB:-0}" -gt 2048 ] && [ ! -f /swapfile ]; then
    (fallocate -l 1G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=1024) && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi

  # 3. 3-tier adaptive sysctl tuning (fq + bbr; never touches tcp_fastopen)
  if [ "${MEM_MB:-0}" -le 700 ]; then
    BUF_MAX=8388608
  elif [ "${MEM_MB:-0}" -le 1536 ]; then
    BUF_MAX=16777216
  else
    BUF_MAX=33554432
  fi
  mkdir -p /etc/sysctl.d
  cat >/etc/sysctl.d/zzz-lite-plus-tuning.conf <<EOF
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = ${BUF_MAX}
net.core.wmem_max = ${BUF_MAX}
net.ipv4.tcp_rmem = 4096 87380 ${BUF_MAX}
net.ipv4.tcp_wmem = 4096 65536 ${BUF_MAX}
net.ipv4.tcp_moderate_rcvbuf = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_no_metrics_save = 1
net.ipv4.tcp_ecn = 0
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_retries2 = 5
-net.mptcp.enabled = 0
vm.swappiness = 10
EOF
  sysctl --system || true
fi
`
}

// RenderLinuxInstallScript renders the full Linux systemd installer with non-root user creation,
// read-only root:root 0755 binary, sandbox units, and Appendix A.3 system tuning.
func RenderLinuxInstallScript(raw Params) string {
	p := raw.withDefaults()
	dlURL := p.DownloadURL
	if p.GitHubProxy != "" {
		dlURL = strings.TrimRight(p.GitHubProxy, "/") + "/" + strings.TrimLeft(dlURL, "/")
	}
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

# Create dedicated non-root system user & data directory
id -u %s >/dev/null 2>&1 || useradd --system --home-dir %s --shell /usr/sbin/nologin %s
mkdir -p %s/certs %s/geodata %s/decoy
chown -R %s:%s %s
chmod 0750 %s

# Install agent binary as root:root 0755 (tamper resistant)
curl -fsSL %q -o %s.tmp
chown root:root %s.tmp
chmod 0755 %s.tmp
mv %s.tmp %s

cat >/etc/systemd/system/%s.service <<'UNIT'
%sUNIT

cat >/etc/systemd/system/lite-plus-firewall.service <<'FWUNIT'
%sFWUNIT

%s
systemctl daemon-reload
systemctl enable --now lite-plus-firewall.service %s.service
`, DefaultUser, p.DataDir, DefaultUser,
		p.DataDir, p.DataDir, p.DataDir,
		DefaultUser, DefaultGroup, p.DataDir, p.DataDir,
		dlURL, p.BinaryPath, p.BinaryPath, p.BinaryPath, p.BinaryPath, p.BinaryPath,
		p.ServiceName, RenderSystemdUnit(p),
		RenderFirewallBootUnit(p),
		RenderLinuxTuningScript(),
		p.ServiceName,
	)
}

// RenderOpenWrtScript renders an OpenWrt procd init script for lite-agent.
func RenderOpenWrtScript(raw Params) string {
	p := raw.withDefaults()
	return fmt.Sprintf(`#!/bin/sh /etc/rc.common
START=95
STOP=10
USE_PROCD=1

start_service() {
    mkdir -p %s
    procd_open_instance
    procd_set_param command %s --endpoint %q --token %q --data-dir %q
    procd_set_param env GOGC=50 GODEBUG=disablethp=1
    procd_set_param respawn
    procd_close_instance
}
`, p.DataDir, p.BinaryPath, p.Endpoint, p.Token, p.DataDir)
}

// RenderMacOSInstallScript renders a macOS launchd plist installer.
func RenderMacOSInstallScript(raw Params) string {
	p := raw.withDefaults()
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
mkdir -p %q
cat >/Library/LaunchDaemons/com.liteplus.%s.plist <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.liteplus.%s</string>
  <key>ProgramArguments</key><array>
    <string>%s</string>
    <string>--endpoint</string><string>%s</string>
    <string>--token</string><string>%s</string>
    <string>--data-dir</string><string>%s</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
PLIST
launchctl load -w /Library/LaunchDaemons/com.liteplus.%s.plist
`, p.DataDir, p.ServiceName, p.ServiceName, p.BinaryPath, p.Endpoint, p.Token, p.DataDir, p.ServiceName)
}

// RenderWindowsInstallScript renders a Windows PowerShell service registration script.
func RenderWindowsInstallScript(raw Params) string {
	p := raw.withDefaults()
	return fmt.Sprintf("$ErrorActionPreference = \"Stop\"\n"+
		"$DataDir = \"C:\\ProgramData\\lite-plus-agent\"\n"+
		"New-Item -ItemType Directory -Force -Path $DataDir | Out-Null\n"+
		"$BinPath = \"$DataDir\\lite-agent.exe\"\n"+
		"Invoke-WebRequest -Uri %q -OutFile $BinPath\n"+
		"$Args = \"--endpoint %s --token %s --data-dir $DataDir\"\n"+
		"sc.exe create %s binPath= \"\\\"$BinPath\\\" $Args\" start= auto\n"+
		"sc.exe start %s\n", p.DownloadURL, p.Endpoint, p.Token, p.ServiceName, p.ServiceName)
}

// RenderDockerCompose renders a non-root least-privilege Docker Compose definition with exact 3 capabilities.
func RenderDockerCompose(raw Params) string {
	p := raw.withDefaults()
	return fmt.Sprintf(`services:
  %s:
    image: ghcr.io/xiaoyonghaoe/lite-plus-next-agent:v3.0.0
    restart: unless-stopped
    network_mode: host
    user: "10001:10001"
    cap_drop:
      - ALL
    cap_add:
      - NET_ADMIN
      - NET_RAW
      - NET_BIND_SERVICE
    security_opt:
      - no-new-privileges:true
    environment:
      - GODEBUG=disablethp=1
      - GOGC=50
      - AGENT_DATA_DIR=%s
      - LITE_AGENT_ENDPOINT=%s
      - LITE_AGENT_TOKEN=%s
    volumes:
      - %s:%s
`, p.ServiceName, p.DataDir, p.Endpoint, p.Token, p.DataDir, p.DataDir)
}
