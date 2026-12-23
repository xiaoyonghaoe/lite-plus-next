package ops

import (
	"fmt"
	"net/http"
)

func (s *Service) handleInstallAgentLinuxScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(renderPublicLinuxInstallScript()))
}

func (s *Service) handleInstallAgentMacOSScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(renderPublicMacOSInstallScript()))
}

func (s *Service) handleInstallAgentWindowsScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(renderPublicWindowsInstallScript()))
}

// renderPublicLinuxInstallScript renders the public /install-agent.sh installer
// matching GenerateInstallCommands flags, non-root User=lite-agent with exact 3 Capabilities,
// and Appendix A.3 kernel/journald/swap tuning (never touching tcp_fastopen).
func renderPublicLinuxInstallScript() string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

PANEL_URL=""
AGENT_TOKEN=""
RUN_USER="%s"
INSTALL_DIR="%s"
SERVICE_NAME="%s"
BIN_PATH="%s"
CAPS="CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE"
IGNORE_CERT="0"
IP_FROM_NIC="0"
NO_TUNING="0"
NO_FW_INSTALL="0"
CF_ACCESS_ID=""
CF_ACCESS_SECRET=""
DOWNLOAD_URL=""
EXPECTED_SHA256=""
ALLOW_UNVERIFIED="0"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --panel) PANEL_URL="$2"; shift 2 ;;
    --token) AGENT_TOKEN="$2"; shift 2 ;;
    --user) RUN_USER="$2"; shift 2 ;;
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --service) SERVICE_NAME="$2"; shift 2 ;;
    --caps) CAPS="${2//,/ }"; shift 2 ;;
    --ignore-cert) IGNORE_CERT="1"; shift 1 ;;
    --ip-from-nic) IP_FROM_NIC="1"; shift 1 ;;
    --no-tuning) NO_TUNING="1"; shift 1 ;;
    --no-fw-install) NO_FW_INSTALL="1"; shift 1 ;;
    --cf-access-id=*) CF_ACCESS_ID="${1#*=}"; shift 1 ;;
    --cf-access-secret=*) CF_ACCESS_SECRET="${1#*=}"; shift 1 ;;
    --download-url) DOWNLOAD_URL="$2"; shift 2 ;;
    --sha256) EXPECTED_SHA256="$2"; shift 2 ;;
    --allow-unverified) ALLOW_UNVERIFIED="1"; shift 1 ;;
    *) shift 1 ;;
  esac
done

if [ -z "$PANEL_URL" ] || [ -z "$AGENT_TOKEN" ]; then
  echo "Usage: install-agent.sh --panel <panel_url> --token <agent_token> [--user lite-agent] [--dir /opt/lite-plus-agent] [--service lite-plus-agent]" >&2
  exit 2
fi

PANEL_HOST_PATH="${PANEL_URL#*://}"
PANEL_HOST_PATH="${PANEL_HOST_PATH%%/}"
PANEL_HOST_PATH="${PANEL_HOST_PATH%%/api/agent/ws}"
WS_ENDPOINT="wss://${PANEL_HOST_PATH}/api/agent/ws"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

AGENT_ASSET="lite-agent-linux-${GOARCH}"
USE_OFFICIAL_CHECKSUM="0"
if [ -z "$DOWNLOAD_URL" ]; then
  DOWNLOAD_URL="https://github.com/xiaoyonghaoe/lite-plus-next/releases/latest/download/${AGENT_ASSET}"
  USE_OFFICIAL_CHECKSUM="1"
fi

if [ "$USE_OFFICIAL_CHECKSUM" = "0" ] && [ -z "$EXPECTED_SHA256" ] && [ "$ALLOW_UNVERIFIED" != "1" ]; then
  echo "ERROR: --download-url requires --sha256 <hex> (or explicit --allow-unverified)" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [ "$USE_OFFICIAL_CHECKSUM" = "1" ]; then
  curl -fsSL "https://github.com/xiaoyonghaoe/lite-plus-next/releases/latest/download/checksums.txt" -o "${TMP_DIR}/checksums.txt" || {
    echo "ERROR: failed to download checksums.txt; aborting unverified install" >&2
    exit 1
  }
  EXPECTED_SHA256="$(awk -v f="$AGENT_ASSET" '$2 == f || $2 == ("*" f) {print $1; exit}' "${TMP_DIR}/checksums.txt")"
  if [ -z "$EXPECTED_SHA256" ]; then
    echo "ERROR: checksums.txt missing entry for ${AGENT_ASSET}; aborting install" >&2
    exit 1
  fi
fi

# Auto-check and install preferred firewall backend (nftables) & setcap unless --no-fw-install
if [ "$NO_FW_INSTALL" != "1" ]; then
  NEED_NFT="0"; command -v nft >/dev/null 2>&1 || NEED_NFT="1"
  NEED_SETCAP="0"; command -v setcap >/dev/null 2>&1 || NEED_SETCAP="1"
  if [ "$NEED_NFT" = "1" ] || [ "$NEED_SETCAP" = "1" ]; then
    if command -v apt-get >/dev/null 2>&1; then
      PKGS=""; [ "$NEED_NFT" = "1" ] && PKGS="$PKGS nftables"; [ "$NEED_SETCAP" = "1" ] && PKGS="$PKGS libcap2-bin"
      DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $PKGS || true
    elif command -v dnf >/dev/null 2>&1; then
      PKGS=""; [ "$NEED_NFT" = "1" ] && PKGS="$PKGS nftables"; [ "$NEED_SETCAP" = "1" ] && PKGS="$PKGS libcap"
      dnf install -y -q $PKGS || true
    elif command -v yum >/dev/null 2>&1; then
      PKGS=""; [ "$NEED_NFT" = "1" ] && PKGS="$PKGS nftables"; [ "$NEED_SETCAP" = "1" ] && PKGS="$PKGS libcap"
      yum install -y -q $PKGS || true
    elif command -v pacman >/dev/null 2>&1; then
      PKGS=""; [ "$NEED_NFT" = "1" ] && PKGS="$PKGS nftables"; [ "$NEED_SETCAP" = "1" ] && PKGS="$PKGS libcap"
      pacman -Sy --noconfirm --needed $PKGS || true
    elif command -v zypper >/dev/null 2>&1; then
      PKGS=""; [ "$NEED_NFT" = "1" ] && PKGS="$PKGS nftables"; [ "$NEED_SETCAP" = "1" ] && PKGS="$PKGS libcap-progs"
      zypper --non-interactive install $PKGS || true
    elif command -v apk >/dev/null 2>&1; then
      PKGS=""; [ "$NEED_NFT" = "1" ] && PKGS="$PKGS nftables"; [ "$NEED_SETCAP" = "1" ] && PKGS="$PKGS libcap"
      apk add --no-cache $PKGS || true
    fi
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    echo "WARN: ufw is active; agent stays in safe mode until conflicting firewall is disabled" >&2
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    echo "WARN: firewalld is active; agent stays in safe mode until conflicting firewall is disabled" >&2
  fi
fi

# Create dedicated non-root system user & data directories
id -u "$RUN_USER" >/dev/null 2>&1 || useradd --system --home-dir "$INSTALL_DIR" --shell /usr/sbin/nologin "$RUN_USER"
mkdir -p "${INSTALL_DIR}/certs" "${INSTALL_DIR}/geodata" "${INSTALL_DIR}/decoy"
chown -R "${RUN_USER}:${RUN_USER}" "$INSTALL_DIR"
chmod 0750 "$INSTALL_DIR"

# Download, verify SHA256 strictly, and install read-only root:root 0755 binary
curl -fsSL "$DOWNLOAD_URL" -o "${TMP_DIR}/${AGENT_ASSET}"
if [ -n "$EXPECTED_SHA256" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA256="$(sha256sum "${TMP_DIR}/${AGENT_ASSET}" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA256="$(shasum -a 256 "${TMP_DIR}/${AGENT_ASSET}" | awk '{print $1}')"
  else
    echo "ERROR: sha256sum/shasum not found; refusing to install unverified binary" >&2
    exit 1
  fi
  if [ "$ACTUAL_SHA256" != "$(echo "$EXPECTED_SHA256" | tr 'A-F' 'a-f' | tr -d '[:space:]')" ]; then
    echo "ERROR: SHA256 mismatch for ${AGENT_ASSET} (expected=${EXPECTED_SHA256} actual=${ACTUAL_SHA256})" >&2
    exit 1
  fi
fi
chown root:root "${TMP_DIR}/${AGENT_ASSET}"
chmod 0755 "${TMP_DIR}/${AGENT_ASSET}"
mv -f "${TMP_DIR}/${AGENT_ASSET}" "$BIN_PATH"
command -v setcap >/dev/null 2>&1 && setcap cap_net_bind_service,cap_net_admin,cap_net_raw=ep "$BIN_PATH" || true

EXTRA_ARGS=""
if [ "$IGNORE_CERT" = "1" ]; then
  EXTRA_ARGS="$EXTRA_ARGS --insecure-tls"
fi

cat >"/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=Lite-Plus Next Non-Root Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_USER}
AmbientCapabilities=${CAPS}
CapabilityBoundingSet=${CAPS}
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${INSTALL_DIR}
ProtectHome=true
PrivateTmp=true
Environment=GODEBUG=disablethp=1
Environment=GOGC=50
Environment=AGENT_DATA_DIR=${INSTALL_DIR}
Environment=LITE_AGENT_ENDPOINT=${WS_ENDPOINT}
Environment=LITE_AGENT_TOKEN=${AGENT_TOKEN}
Environment=CF_ACCESS_CLIENT_ID=${CF_ACCESS_ID}
Environment=CF_ACCESS_CLIENT_SECRET=${CF_ACCESS_SECRET}
ExecStart=${BIN_PATH} --data-dir=${INSTALL_DIR}${EXTRA_ARGS}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

NFT_BIN="$(command -v nft 2>/dev/null || echo /usr/sbin/nft)"

cat >/etc/systemd/system/lite-plus-firewall.service <<EOF
[Unit]
Description=Lite-Plus Next Non-Root Firewall Boot Loader
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
User=${RUN_USER}
Group=${RUN_USER}
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=true
ProtectSystem=strict
ReadOnlyPaths=${INSTALL_DIR}
ProtectHome=true
PrivateTmp=true
ExecStart=/bin/sh -c '[ -f ${INSTALL_DIR}/firewall-boot.nft ] && ${NFT_BIN} -f ${INSTALL_DIR}/firewall-boot.nft || true'

[Install]
WantedBy=multi-user.target
EOF

if [ "$NO_TUNING" != "1" ]; then
%s
fi

systemctl daemon-reload
systemctl enable --now lite-plus-firewall.service "${SERVICE_NAME}.service"
echo "Lite-Plus Agent (${SERVICE_NAME}) installed and started as non-root user ${RUN_USER}."
`, "lite-agent", "/opt/lite-plus-agent", "lite-plus-agent", "/usr/local/bin/lite-agent", linuxTuningScriptAppendixA3)
}

// linuxTuningScriptAppendixA3 mirrors Appendix A.3 Linux tuning (journald 50M cap, low-mem swap,
// 3-tier fq+bbr sysctl; skips containers & NixOS and never modifies net.ipv4.tcp_fastopen).
const linuxTuningScriptAppendixA3 = `  # Appendix A.3: Linux system & kernel tuning (skip containers & NixOS)
  if [ ! -f /etc/NIXOS ] && ! (command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt -c >/dev/null 2>&1); then
    mkdir -p /etc/systemd/journald.conf.d
    cat >/etc/systemd/journald.conf.d/99-lite-plus-limit.conf <<'JEOF'
[Journal]
SystemMaxUse=50M
RuntimeMaxUse=20M
JEOF
    systemctl restart systemd-journald || true
    journalctl --vacuum-size=50M || true

    MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
    SWAP_KB=$(awk '/SwapTotal/ {print $2}' /proc/meminfo)
    ROOT_FREE_MB=$(df -m / | awk 'NR==2 {print $4}')
    if [ "${MEM_MB:-0}" -le 2048 ] && [ "${SWAP_KB:-0}" -eq 0 ] && [ "${ROOT_FREE_MB:-0}" -gt 2048 ] && [ ! -f /swapfile ]; then
      (fallocate -l 1G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=1024) && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
      grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    fi

    if [ "${MEM_MB:-0}" -le 700 ]; then
      BUF_MAX=8388608
    elif [ "${MEM_MB:-0}" -le 1536 ]; then
      BUF_MAX=16777216
    else
      BUF_MAX=33554432
    fi
    mkdir -p /etc/sysctl.d
    cat >/etc/sysctl.d/zzz-lite-plus-tuning.conf <<SEOF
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
SEOF
    sysctl --system || true
  fi`

func renderPublicMacOSInstallScript() string {
	return `#!/usr/bin/env bash
set -euo pipefail

PANEL_URL=""
AGENT_TOKEN=""
INSTALL_DIR="/opt/lite-plus-agent"
SERVICE_NAME="lite-plus-agent"
BIN_PATH="/usr/local/bin/lite-agent"
IGNORE_CERT="0"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --panel) PANEL_URL="$2"; shift 2 ;;
    --token) AGENT_TOKEN="$2"; shift 2 ;;
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --service) SERVICE_NAME="$2"; shift 2 ;;
    --ignore-cert) IGNORE_CERT="1"; shift 1 ;;
    *) shift 1 ;;
  esac
done

if [ -z "$PANEL_URL" ] || [ -z "$AGENT_TOKEN" ]; then
  echo "Usage: install-agent-macos.sh --panel <panel_url> --token <agent_token> [--dir /opt/lite-plus-agent]" >&2
  exit 2
fi

PANEL_HOST_PATH="${PANEL_URL#*://}"
PANEL_HOST_PATH="${PANEL_HOST_PATH%%/}"
PANEL_HOST_PATH="${PANEL_HOST_PATH%%/api/agent/ws}"
WS_ENDPOINT="wss://${PANEL_HOST_PATH}/api/agent/ws"

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) GOARCH="arm64" ;;
  x86_64|amd64) GOARCH="amd64" ;;
  *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
esac

mkdir -p "$INSTALL_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
AGENT_ASSET="lite-agent-darwin-${GOARCH}"
curl -fsSL "https://github.com/xiaoyonghaoe/lite-plus-next/releases/latest/download/checksums.txt" -o "${TMP_DIR}/checksums.txt" || {
  echo "ERROR: failed to download checksums.txt; aborting unverified install" >&2
  exit 1
}
EXPECTED_SHA256="$(awk -v f="$AGENT_ASSET" '$2 == f || $2 == ("*" f) {print $1; exit}' "${TMP_DIR}/checksums.txt")"
if [ -z "$EXPECTED_SHA256" ]; then
  echo "ERROR: checksums.txt missing entry for ${AGENT_ASSET}; aborting install" >&2
  exit 1
fi
curl -fsSL "https://github.com/xiaoyonghaoe/lite-plus-next/releases/latest/download/${AGENT_ASSET}" -o "${TMP_DIR}/${AGENT_ASSET}"
ACTUAL_SHA256="$(shasum -a 256 "${TMP_DIR}/${AGENT_ASSET}" | awk '{print $1}')"
if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
  echo "ERROR: SHA256 mismatch for ${AGENT_ASSET} (expected=${EXPECTED_SHA256} actual=${ACTUAL_SHA256})" >&2
  exit 1
fi
chmod 0755 "${TMP_DIR}/${AGENT_ASSET}"
mv -f "${TMP_DIR}/${AGENT_ASSET}" "$BIN_PATH"

PLIST_PATH="/Library/LaunchDaemons/com.liteplus.${SERVICE_NAME}.plist"
cat >"$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.liteplus.${SERVICE_NAME}</string>
  <key>ProgramArguments</key><array>
    <string>${BIN_PATH}</string>
    <string>--endpoint</string><string>${WS_ENDPOINT}</string>
    <string>--token</string><string>${AGENT_TOKEN}</string>
    <string>--data-dir</string><string>${INSTALL_DIR}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
EOF

launchctl unload -w "$PLIST_PATH" >/dev/null 2>&1 || true
launchctl load -w "$PLIST_PATH"
echo "Lite-Plus Agent installed on macOS (${PLIST_PATH})."
`
}

func renderPublicWindowsInstallScript() string {
	return "$ErrorActionPreference = \"Stop\"\n\n" +
		"function Install-LiteAgent {\n" +
		"    param(\n" +
		"        [Parameter(Mandatory=$true)][string]$Panel,\n" +
		"        [Parameter(Mandatory=$true)][string]$Token,\n" +
		"        [string]$ServiceName = \"lite-plus-agent\",\n" +
		"        [string]$DataDir = \"C:\\ProgramData\\lite-plus-agent\",\n" +
		"        [string]$DownloadUrl = \"https://github.com/xiaoyonghaoe/lite-plus-next/releases/latest/download/lite-agent-windows-amd64.exe\"\n" +
		"    )\n" +
		"    $HostPath = ($Panel -replace '^[a-zA-Z]+://', '').TrimEnd('/') -replace '/api/agent/ws$', ''\n" +
		"    $WsEndpoint = \"wss://$HostPath/api/agent/ws\"\n" +
		"    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null\n" +
		"    $BinPath = Join-Path $DataDir \"lite-agent.exe\"\n" +
		"    Invoke-WebRequest -Uri $DownloadUrl -OutFile $BinPath\n" +
		"    $Args = \"--endpoint $WsEndpoint --token $Token --data-dir $DataDir\"\n" +
		"    sc.exe stop $ServiceName 2>$null | Out-Null\n" +
		"    sc.exe delete $ServiceName 2>$null | Out-Null\n" +
		"    sc.exe create $ServiceName binPath= \"\\\"$BinPath\\\" $Args\" start= auto | Out-Null\n" +
		"    sc.exe start $ServiceName | Out-Null\n" +
		"    Write-Host \"Lite-Plus Agent ($ServiceName) installed and started.\"\n" +
		"}\n"
}
