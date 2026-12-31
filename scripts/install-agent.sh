#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Lite-Plus Next Non-Root Agent Installer / Upgrader / Uninstaller (Linux)
# Repo: https://github.com/xiaoyonghaoe/lite-plus-next
# ==============================================================================

REPO="xiaoyonghaoe/lite-plus-next"
VERSION="${LITE_VERSION:-latest}"
PANEL_URL=""
AGENT_TOKEN=""
RUN_USER="lite-agent"
INSTALL_DIR="/opt/lite-plus-agent"
SERVICE_NAME="lite-plus-agent"
SYMLINK_PATH="/usr/local/bin/lite-agent"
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
GITHUB_PROXY="${GITHUB_PROXY:-}"
ACTION="install"
PURGE="0"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_info()  { echo -e "${CYAN}[INFO]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_err()   { echo -e "${RED}[ERROR]${NC} $*" >&2; }

usage() {
  cat <<'EOF'
Lite-Plus Next 节点探针（非 root Agent）一键安装脚本 (Linux amd64 / arm64)

用法:
  install-agent.sh --panel <panel_url> --token <agent_token> [选项]
  install-agent.sh --upgrade [--version <ver>] [--github-proxy <prefix>]
  install-agent.sh --uninstall [--purge]

常用选项:
  --panel <url>             主控面板地址（如 https://panel.example.com:27902）
  --token <token>           在面板「节点管理」中为该节点生成的专属 Agent Token
  --version <ver>           指定发布版本（如 v2.0.0），默认 latest
  --ignore-cert             忽略主控自签证书校验（--insecure-tls）
  --no-tuning               跳过 BBR / sysctl / journald / swap 内核调优
  --no-fw-install           跳过自动检查与安装 nftables 防火墙依赖
  --user <user>             非 root 运行用户，默认 lite-agent
  --dir <path>              探针数据目录，默认 /opt/lite-plus-agent
  --service <name>          systemd 服务名，默认 lite-plus-agent
  --caps <list>             Capabilities 列表，默认 CAP_NET_ADMIN,CAP_NET_RAW,CAP_NET_BIND_SERVICE
  --cf-access-id=<id>       可选 Cloudflare Access Client ID
  --cf-access-secret=<sec>  可选 Cloudflare Access Client Secret
  --download-url <url>      自定义 lite-agent 二进制下载地址（需配合 --sha256 或 --allow-unverified）
  --sha256 <hex>            配合 --download-url 指定二进制预期 SHA256 校验值
  --allow-unverified        显式允许跳过自定义 --download-url 的 SHA256 校验（不推荐）
  --github-proxy <prefix>   GitHub 下载加速前缀（如 https://ghfast.top/）
  --upgrade                 原地升级 lite-agent 二进制并重启服务（无需重填 --panel/--token）
  --uninstall               卸载探针服务与二进制（默认保留数据目录）
  --purge                   配合 --uninstall 一并删除数据目录与系统调优配置
  -h, --help                显示此帮助信息

示例:
  # 安装并接入主控面板
  curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-agent.sh | sudo bash -s -- \
    --panel https://panel.example.com:27902 \
    --token <YOUR_AGENT_TOKEN>

  # 原地升级到最新版
  curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-agent.sh | sudo bash -s -- --upgrade
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --panel) PANEL_URL="$2"; shift 2 ;;
    --token) AGENT_TOKEN="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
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
    --github-proxy) GITHUB_PROXY="$2"; shift 2 ;;
    --upgrade) ACTION="upgrade"; shift 1 ;;
    --uninstall) ACTION="uninstall"; shift 1 ;;
    --purge) PURGE="1"; shift 1 ;;
    -h|--help) usage; exit 0 ;;
    *) shift 1 ;;
  esac
done

INSTALL_DIR="${INSTALL_DIR%/}"
BIN_PATH="${INSTALL_DIR}/bin/lite-agent"
GUARD_PATH="${INSTALL_DIR}/bin/prestart-guard.sh"

if [ "$(id -u)" -ne 0 ]; then
  log_err "请使用 root 权限或 sudo 运行此脚本"
  exit 1
fi

if [ "$(uname -s)" != "Linux" ]; then
  log_err "此脚本仅支持 Linux 系统"
  exit 1
fi

for cmd in curl systemctl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    log_err "缺少必需依赖: ${cmd}"
    exit 1
  fi
done

build_release_url() {
  local asset="$1"
  local base
  if [ "$VERSION" = "latest" ]; then
    base="https://github.com/${REPO}/releases/latest/download/${asset}"
  else
    base="https://github.com/${REPO}/releases/download/${VERSION}/${asset}"
  fi
  if [ -n "$GITHUB_PROXY" ]; then
    echo "${GITHUB_PROXY%/}/${base}"
  else
    echo "$base"
  fi
}

do_uninstall() {
  log_info "正在停止并卸载 ${SERVICE_NAME}..."
  systemctl stop "${SERVICE_NAME}.service" lite-plus-firewall.service 2>/dev/null || true
  systemctl disable "${SERVICE_NAME}.service" lite-plus-firewall.service 2>/dev/null || true
  rm -f "/etc/systemd/system/${SERVICE_NAME}.service" /etc/systemd/system/lite-plus-firewall.service
  systemctl daemon-reload
  rm -f "$BIN_PATH" "$GUARD_PATH" "$SYMLINK_PATH"

  if [ "$PURGE" = "1" ]; then
    rm -rf "$INSTALL_DIR" /etc/sysctl.d/zzz-lite-plus-tuning.conf /etc/systemd/journald.conf.d/99-lite-plus-limit.conf
    if id -u "$RUN_USER" >/dev/null 2>&1; then
      userdel "$RUN_USER" 2>/dev/null || true
    fi
    log_ok "已彻底卸载探针、数据目录及调优配置"
  else
    log_ok "已卸载探针服务与二进制；数据已保留在 ${INSTALL_DIR}"
  fi
}

if [ "$ACTION" = "uninstall" ]; then
  do_uninstall
  exit 0
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) log_err "Unsupported architecture: $ARCH"; exit 1 ;;
esac

AGENT_ASSET="lite-agent-linux-${GOARCH}"
USE_OFFICIAL_CHECKSUM="0"
if [ -z "$DOWNLOAD_URL" ]; then
  DOWNLOAD_URL="$(build_release_url "$AGENT_ASSET")"
  USE_OFFICIAL_CHECKSUM="1"
fi

compute_sha256() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print $1}'
  else
    log_err "缺少 SHA256 校验工具（sha256sum / shasum），拒绝安装未校验的二进制！"
    exit 1
  fi
}

write_prestart_guard() {
  mkdir -p "${INSTALL_DIR}/bin" "${INSTALL_DIR}/upgrade"
  cat >"${GUARD_PATH}" <<EOF
#!/bin/sh
set -eu
DATA_DIR="${INSTALL_DIR}"
STATE_FILE="\${DATA_DIR}/upgrade/state.json"
LIVE_BIN="\${DATA_DIR}/bin/lite-agent"
BAK_BIN="\${DATA_DIR}/bin/lite-agent.bak"

[ -f "\$STATE_FILE" ] || exit 0

STATUS=\$(sed -n 's/.*"status"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p' "\$STATE_FILE" | head -n 1)
[ "\$STATUS" = "verifying" ] || exit 0

ATTEMPTS=\$(sed -n 's/.*"attempts"[[:space:]]*:[[:space:]]*\\([0-9][0-9]*\\).*/\\1/p' "\$STATE_FILE" | head -n 1)
MAX_ATTEMPTS=\$(sed -n 's/.*"max_attempts"[[:space:]]*:[[:space:]]*\\([0-9][0-9]*\\).*/\\1/p' "\$STATE_FILE" | head -n 1)
FROM_VER=\$(sed -n 's/.*"from_version"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p' "\$STATE_FILE" | head -n 1)
TO_VER=\$(sed -n 's/.*"to_version"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p' "\$STATE_FILE" | head -n 1)
SHA=\$(sed -n 's/.*"staged_sha256"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p' "\$STATE_FILE" | head -n 1)

ATTEMPTS=\${ATTEMPTS:-0}
MAX_ATTEMPTS=\${MAX_ATTEMPTS:-2}
NEXT=\$((ATTEMPTS + 1))
NOW=\$(date +%s 2>/dev/null || echo 0)

if [ "\$NEXT" -gt "\$MAX_ATTEMPTS" ]; then
  if [ -f "\$BAK_BIN" ]; then
    mv -f "\$BAK_BIN" "\$LIVE_BIN"
    chmod 0755 "\$LIVE_BIN" || true
  fi
  cat >"\${STATE_FILE}.tmp" <<JSON
{"status":"rolled_back","from_version":"\${FROM_VER}","to_version":"\${TO_VER}","attempts":\${NEXT},"max_attempts":\${MAX_ATTEMPTS},"error":"new binary crashed repeatedly on boot; prestart guard automatically restored previous version","updated_at_unix":\${NOW}}
JSON
  mv -f "\${STATE_FILE}.tmp" "\$STATE_FILE"
  exit 0
fi

cat >"\${STATE_FILE}.tmp" <<JSON
{"status":"verifying","from_version":"\${FROM_VER}","to_version":"\${TO_VER}","staged_sha256":"\${SHA}","attempts":\${NEXT},"max_attempts":\${MAX_ATTEMPTS},"updated_at_unix":\${NOW}}
JSON
mv -f "\${STATE_FILE}.tmp" "\$STATE_FILE"
exit 0
EOF
  chown "${RUN_USER}:${RUN_USER}" "${GUARD_PATH}"
  chmod 0755 "${GUARD_PATH}"
}

install_binary() {
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT

  if [ "$USE_OFFICIAL_CHECKSUM" = "0" ] && [ -z "$EXPECTED_SHA256" ] && [ "$ALLOW_UNVERIFIED" != "1" ]; then
    log_err "使用自定义 --download-url 时必须提供 --sha256 <hex>（或显式附加 --allow-unverified）！"
    exit 1
  fi

  local expected=""
  if [ "$USE_OFFICIAL_CHECKSUM" = "1" ]; then
    log_info "正在下载官方校验清单 checksums.txt (${VERSION})..."
    if ! curl -fsSL --retry 3 --retry-delay 2 "$(build_release_url "checksums.txt")" -o "${TMP_DIR}/checksums.txt"; then
      log_err "下载 checksums.txt 失败，拒绝安装未校验的二进制！"
      exit 1
    fi
    expected="$(awk -v f="$AGENT_ASSET" '$2 == f || $2 == ("*" f) {print $1; exit}' "${TMP_DIR}/checksums.txt")"
    if [ -z "$expected" ]; then
      log_err "checksums.txt 中缺少 ${AGENT_ASSET} 校验条目，拒绝继续安装！"
      exit 1
    fi
  elif [ -n "$EXPECTED_SHA256" ]; then
    expected="$(echo "$EXPECTED_SHA256" | tr 'A-F' 'a-f' | tr -d '[:space:]')"
  fi

  log_info "正在下载 ${AGENT_ASSET} (${VERSION})..."
  curl -fL --retry 3 --retry-delay 2 "$DOWNLOAD_URL" -o "${TMP_DIR}/${AGENT_ASSET}"

  if [ -n "$expected" ]; then
    local actual
    actual="$(compute_sha256 "${TMP_DIR}/${AGENT_ASSET}")"
    if [ "$expected" != "$actual" ]; then
      log_err "${AGENT_ASSET} SHA256 校验失败! 期望=${expected} 实际=${actual}"
      exit 1
    fi
    log_ok "SHA256 校验通过: ${AGENT_ASSET}"
  else
    log_warn "已显式指定 --allow-unverified，跳过自定义 URL 的 SHA256 校验"
  fi

  mkdir -p "${INSTALL_DIR}/bin" "${INSTALL_DIR}/upgrade"
  if id -u "$RUN_USER" >/dev/null 2>&1; then
    chown -R "${RUN_USER}:${RUN_USER}" "${INSTALL_DIR}/bin" "${INSTALL_DIR}/upgrade"
    chown "${RUN_USER}:${RUN_USER}" "${TMP_DIR}/${AGENT_ASSET}"
  fi
  chmod 0755 "${TMP_DIR}/${AGENT_ASSET}"
  mv -f "${TMP_DIR}/${AGENT_ASSET}" "$BIN_PATH"
  ln -sfn "$BIN_PATH" "$SYMLINK_PATH"
}

if [ "$ACTION" = "upgrade" ]; then
  install_binary
  write_prestart_guard
  UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
  if [ -f "$UNIT_FILE" ]; then
    # Migrate legacy /usr/local/bin/lite-agent unit to non-root self-upgradeable bin path + ExecStartPre guard
    if grep -q "ExecStart=/usr/local/bin/lite-agent" "$UNIT_FILE"; then
      sed -i "s|ExecStart=/usr/local/bin/lite-agent|ExecStart=${BIN_PATH}|g" "$UNIT_FILE"
    fi
    if ! grep -q "ExecStartPre=" "$UNIT_FILE"; then
      sed -i "/^ExecStart=/i ExecStartPre=/bin/sh ${GUARD_PATH}" "$UNIT_FILE"
    fi
    systemctl daemon-reload
    systemctl restart "${SERVICE_NAME}.service"
    log_ok "Lite-Plus Agent (${SERVICE_NAME}) 已原地升级并启用非 root 面板自升级能力"
    exit 0
  elif systemctl cat "${SERVICE_NAME}.service" >/dev/null 2>&1; then
    systemctl restart "${SERVICE_NAME}.service"
    log_ok "Lite-Plus Agent (${SERVICE_NAME}) 已原地升级并重启完成"
    exit 0
  else
    log_warn "未检测到已安装的 ${SERVICE_NAME}.service，请提供 --panel 与 --token 进行首次安装"
    exit 1
  fi
fi

if [ -z "$PANEL_URL" ] || [ -z "$AGENT_TOKEN" ]; then
  log_err "缺少 --panel 或 --token 参数"
  usage >&2
  exit 2
fi

PANEL_HOST_PATH="${PANEL_URL#*://}"
PANEL_HOST_PATH="${PANEL_HOST_PATH%/}"
PANEL_HOST_PATH="${PANEL_HOST_PATH%/api/agent/ws}"
WS_ENDPOINT="wss://${PANEL_HOST_PATH}/api/agent/ws"

ensure_firewall_deps() {
  if [ "$NO_FW_INSTALL" = "1" ]; then
    log_info "已指定 --no-fw-install，跳过防火墙依赖检查与安装"
    return 0
  fi

  local need_nft="0"
  local need_setcap="0"
  if ! command -v nft >/dev/null 2>&1; then
    need_nft="1"
  fi
  if ! command -v setcap >/dev/null 2>&1; then
    need_setcap="1"
  fi

  if [ "$need_nft" = "1" ] || [ "$need_setcap" = "1" ]; then
    log_info "正在检查并安装所需防火墙与权限工具 (nftables / setcap)..."
    if command -v apt-get >/dev/null 2>&1; then
      local pkgs=""
      [ "$need_nft" = "1" ] && pkgs="$pkgs nftables"
      [ "$need_setcap" = "1" ] && pkgs="$pkgs libcap2-bin"
      DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $pkgs || log_warn "apt-get 自动安装 $pkgs 失败，请手动安装"
    elif command -v dnf >/dev/null 2>&1; then
      local pkgs=""
      [ "$need_nft" = "1" ] && pkgs="$pkgs nftables"
      [ "$need_setcap" = "1" ] && pkgs="$pkgs libcap"
      dnf install -y -q $pkgs || log_warn "dnf 自动安装 $pkgs 失败，请手动安装"
    elif command -v yum >/dev/null 2>&1; then
      local pkgs=""
      [ "$need_nft" = "1" ] && pkgs="$pkgs nftables"
      [ "$need_setcap" = "1" ] && pkgs="$pkgs libcap"
      yum install -y -q $pkgs || log_warn "yum 自动安装 $pkgs 失败，请手动安装"
    elif command -v pacman >/dev/null 2>&1; then
      local pkgs=""
      [ "$need_nft" = "1" ] && pkgs="$pkgs nftables"
      [ "$need_setcap" = "1" ] && pkgs="$pkgs libcap"
      pacman -Sy --noconfirm --needed $pkgs || log_warn "pacman 自动安装 $pkgs 失败，请手动安装"
    elif command -v zypper >/dev/null 2>&1; then
      local pkgs=""
      [ "$need_nft" = "1" ] && pkgs="$pkgs nftables"
      [ "$need_setcap" = "1" ] && pkgs="$pkgs libcap-progs"
      zypper --non-interactive install $pkgs || log_warn "zypper 自动安装 $pkgs 失败，请手动安装"
    elif command -v apk >/dev/null 2>&1; then
      local pkgs=""
      [ "$need_nft" = "1" ] && pkgs="$pkgs nftables"
      [ "$need_setcap" = "1" ] && pkgs="$pkgs libcap"
      apk add --no-cache $pkgs || log_warn "apk 自动安装 $pkgs 失败，请手动安装"
    else
      log_warn "未识别系统包管理器，请手动安装 nftables"
    fi
  fi

  if command -v nft >/dev/null 2>&1; then
    if nft list ruleset >/dev/null 2>&1; then
      log_ok "防火墙后端就绪: nftables ($(nft --version 2>/dev/null || echo ok))"
    else
      log_warn "已安装 nft，但当前内核/容器环境不可访问 netfilter，Agent 将自动检测回退后端"
    fi
  elif command -v iptables-restore >/dev/null 2>&1; then
    log_warn "未检测到 nft，Agent 将自动回退使用 iptables-restore（建议优先安装 nftables 以支持内核级 TTL SSH 临时开门）"
  else
    log_warn "宿主机既无 nftables 也无 iptables-restore，面板防火墙下发功能将不可用"
  fi

  # Check conflicting firewall managers (never forcefully disable them to avoid locking out host)
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    log_warn "检测到宿主机 ufw 处于运行状态：探针默认安全模式不会强行关闭 ufw；如需在面板启用「默认拒绝」，请先手动停用 ufw"
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    log_warn "检测到宿主机 firewalld 处于运行状态：探针默认安全模式不会强行关闭 firewalld；如需在面板启用「默认拒绝」，请先手动停用 firewalld"
  fi
}

# Ensure nftables & setcap are installed before setting capabilities and service units
ensure_firewall_deps

# Create dedicated non-root system user & data directories (including self-upgrade bin & state dirs)
id -u "$RUN_USER" >/dev/null 2>&1 || useradd --system --home-dir "$INSTALL_DIR" --shell /usr/sbin/nologin "$RUN_USER"
mkdir -p "${INSTALL_DIR}/bin" "${INSTALL_DIR}/upgrade" "${INSTALL_DIR}/certs" "${INSTALL_DIR}/geodata" "${INSTALL_DIR}/decoy"
chown -R "${RUN_USER}:${RUN_USER}" "$INSTALL_DIR"
chmod 0750 "$INSTALL_DIR"

# Install non-root self-upgradeable binary and Layer-3 ExecStartPre rollback guard
install_binary
write_prestart_guard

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
Environment=GODEBUG=disablethp=1,multipathtcp=0
Environment=GOGC=50
Environment=AGENT_DATA_DIR=${INSTALL_DIR}
Environment=XRAY_LOCATION_ASSET=${INSTALL_DIR}/geodata
Environment=LITE_AGENT_ENDPOINT=${WS_ENDPOINT}
Environment=LITE_AGENT_TOKEN=${AGENT_TOKEN}
Environment=CF_ACCESS_CLIENT_ID=${CF_ACCESS_ID}
Environment=CF_ACCESS_CLIENT_SECRET=${CF_ACCESS_SECRET}
ExecStartPre=/bin/sh ${GUARD_PATH}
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
  # Appendix A.3: Linux system & kernel tuning (skip containers & NixOS)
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
  fi
fi

systemctl daemon-reload
systemctl enable --now lite-plus-firewall.service "${SERVICE_NAME}.service"
log_ok "Lite-Plus Agent (${SERVICE_NAME}) installed and started as non-root user ${RUN_USER}."
log_info "查看状态: systemctl status ${SERVICE_NAME} | 实时日志: journalctl -u ${SERVICE_NAME} -f"
