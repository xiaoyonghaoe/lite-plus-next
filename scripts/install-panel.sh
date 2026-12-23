#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Lite-Plus Next Panel Installer / Upgrader / Uninstaller (Linux amd64 / arm64)
# Repo: https://github.com/xiaoyonghaoe/lite-plus-next
# ==============================================================================

REPO="xiaoyonghaoe/lite-plus-next"
VERSION="${LITE_VERSION:-latest}"
INSTALL_DIR="${LITE_INSTALL_DIR:-/opt/lite-plus-panel}"
ENV_DIR="/etc/lite-plus-panel"
ENV_FILE="${ENV_DIR}/panel.env"
RUN_USER="${LITE_RUN_USER:-lite-panel}"
SERVICE_NAME="${LITE_SERVICE_NAME:-lite-panel}"
PANEL_BIN="/usr/local/bin/lite-panel"
CTL_BIN="/usr/local/bin/lite-ctl"
PORT="${LITE_PORT:-}"
TLS_DOMAIN="${LITE_TLS_DOMAIN:-}"
TLS_PUBLIC_IP="${LITE_TLS_PUBLIC_IP:-}"
PANEL_URL="${LITE_PANEL_URL:-}"
ENABLE_TLS="1"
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
Lite-Plus Next 主控面板一键安装脚本 (Linux amd64 / arm64)

用法:
  install-panel.sh [选项]

选项:
  --version <ver>         指定发布版本（如 v2.0.0），默认 latest
  --port <port>           指定固定监听端口（留空则自动生成并持久化随机高位端口 20000-59999）
  --domain <domain>       指定面板 HTTPS 域名（写入 LITE_TLS_DOMAIN）
  --ip <public_ip>        指定服务器公网 IP（写入 LITE_TLS_PUBLIC_IP，用于自签证书 SAN）
  --panel-url <url>       指定面板对外基础地址（写入 LITE_PANEL_URL，用于生成探针安装命令）
  --no-tls                关闭内置 HTTPS（仅推荐前方已有反代时使用）
  --dir <path>            安装与数据目录，默认 /opt/lite-plus-panel
  --user <user>           非 root 运行用户，默认 lite-panel
  --service <name>        systemd 服务名，默认 lite-panel
  --github-proxy <prefix> GitHub 下载加速前缀（如 https://ghfast.top/）
  --upgrade               原地升级面板二进制与前端资源（保留数据、证书与环境配置）
  --uninstall             卸载面板服务与二进制（默认保留数据目录）
  --purge                 配合 --uninstall 一并删除数据与配置目录
  -h, --help              显示此帮助信息

示例:
  # 默认安装（内置 HTTPS + 随机高位端口）
  curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-panel.sh | sudo bash

  # 指定端口与域名安装
  curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-panel.sh | sudo bash -s -- --port 27902 --domain panel.example.com

  # 原地升级到最新版本
  curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-panel.sh | sudo bash -s -- --upgrade

  # 卸载（保留数据）
  curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-panel.sh | sudo bash -s -- --uninstall
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --domain) TLS_DOMAIN="$2"; shift 2 ;;
    --ip) TLS_PUBLIC_IP="$2"; shift 2 ;;
    --panel-url) PANEL_URL="$2"; shift 2 ;;
    --no-tls) ENABLE_TLS="0"; shift 1 ;;
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --user) RUN_USER="$2"; shift 2 ;;
    --service) SERVICE_NAME="$2"; shift 2 ;;
    --github-proxy) GITHUB_PROXY="$2"; shift 2 ;;
    --upgrade) ACTION="upgrade"; shift 1 ;;
    --uninstall) ACTION="uninstall"; shift 1 ;;
    --purge) PURGE="1"; shift 1 ;;
    -h|--help) usage; exit 0 ;;
    *) log_err "未知参数: $1"; usage; exit 2 ;;
  esac
done

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    log_err "请使用 root 权限或 sudo 运行此脚本"
    exit 1
  fi
}

detect_arch() {
  local arch
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) GOARCH="amd64" ;;
    aarch64|arm64) GOARCH="arm64" ;;
    *)
      log_err "不支持的 CPU 架构: ${arch}（目前仅支持 amd64 / arm64）"
      exit 1
      ;;
  esac
}

check_deps() {
  if [ "$(uname -s)" != "Linux" ]; then
    log_err "此脚本仅支持 Linux 系统"
    exit 1
  fi
  for cmd in curl tar systemctl; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      log_err "缺少必需依赖: ${cmd}，请先安装后重试"
      exit 1
    fi
  done
}

build_download_url() {
  local asset="$1"
  local base
  if [ "$VERSION" = "latest" ]; then
    base="https://github.com/${REPO}/releases/latest/download/${asset}"
  else
    base="https://github.com/${REPO}/releases/download/${VERSION}/${asset}"
  fi
  if [ -n "$GITHUB_PROXY" ]; then
    local prefix="${GITHUB_PROXY%/}/"
    echo "${prefix}${base}"
  else
    echo "$base"
  fi
}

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

verify_checksum() {
  local checksums_file="$1"
  local asset_name="$2"
  local target_file="$3"
  if [ ! -s "$checksums_file" ]; then
    log_err "校验清单 ${checksums_file} 不存在或为空，终止安装！"
    exit 1
  fi
  local expected actual
  expected="$(awk -v f="$asset_name" '$2 == f || $2 == ("*" f) {print $1; exit}' "$checksums_file")"
  if [ -z "$expected" ]; then
    log_err "checksums.txt 中缺少 ${asset_name} 的校验条目，拒绝继续安装！"
    exit 1
  fi
  actual="$(compute_sha256 "$target_file")"
  if [ "$expected" != "$actual" ]; then
    log_err "${asset_name} SHA256 校验失败! 期望=${expected} 实际=${actual}"
    exit 1
  fi
  log_ok "SHA256 校验通过: ${asset_name}"
}

detect_public_ip() {
  if [ -n "$TLS_PUBLIC_IP" ]; then
    echo "$TLS_PUBLIC_IP"
    return 0
  fi
  local ip=""
  ip="$(curl -4 -fsS --max-time 4 https://api.ipify.org 2>/dev/null || curl -4 -fsS --max-time 4 https://ifconfig.me 2>/dev/null || true)"
  echo "$ip"
}

do_uninstall() {
  log_info "正在停止并卸载 ${SERVICE_NAME}..."
  systemctl stop "${SERVICE_NAME}.service" 2>/dev/null || true
  systemctl disable "${SERVICE_NAME}.service" 2>/dev/null || true
  rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
  systemctl daemon-reload
  rm -f "$PANEL_BIN" "$CTL_BIN"

  if [ "$PURGE" = "1" ]; then
    rm -rf "$INSTALL_DIR" "$ENV_DIR"
    if id -u "$RUN_USER" >/dev/null 2>&1; then
      userdel "$RUN_USER" 2>/dev/null || true
    fi
    log_ok "已彻底卸载面板及所有数据目录 (${INSTALL_DIR}, ${ENV_DIR})"
  else
    log_ok "已卸载面板服务与二进制；数据与配置已保留在 ${INSTALL_DIR} 和 ${ENV_DIR}"
    log_info "如需彻底清除数据，请重新运行并附加 --purge"
  fi
}

download_and_install_artifacts() {
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT

  local panel_asset="lite-panel-linux-${GOARCH}"
  local ctl_asset="lite-ctl-linux-${GOARCH}"
  local web_asset="lite-web-dist.tar.gz"
  local checksums_asset="checksums.txt"

  log_info "正在下载校验清单 (${VERSION})..."
  curl -fL --retry 3 --retry-delay 2 "$(build_download_url "$checksums_asset")" -o "${TMP_DIR}/${checksums_asset}"

  log_info "正在下载 ${panel_asset}..."
  curl -fL --retry 3 --retry-delay 2 "$(build_download_url "$panel_asset")" -o "${TMP_DIR}/${panel_asset}"
  verify_checksum "${TMP_DIR}/${checksums_asset}" "$panel_asset" "${TMP_DIR}/${panel_asset}"

  log_info "正在下载 ${ctl_asset}..."
  curl -fL --retry 3 --retry-delay 2 "$(build_download_url "$ctl_asset")" -o "${TMP_DIR}/${ctl_asset}"
  verify_checksum "${TMP_DIR}/${checksums_asset}" "$ctl_asset" "${TMP_DIR}/${ctl_asset}"

  log_info "正在下载前端静态资源 ${web_asset}..."
  curl -fL --retry 3 --retry-delay 2 "$(build_download_url "$web_asset")" -o "${TMP_DIR}/${web_asset}"
  verify_checksum "${TMP_DIR}/${checksums_asset}" "$web_asset" "${TMP_DIR}/${web_asset}"

  # Ensure user and directories exist
  if ! id -u "$RUN_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$INSTALL_DIR" --shell /usr/sbin/nologin "$RUN_USER"
  fi
  mkdir -p "${INSTALL_DIR}/data" "${INSTALL_DIR}/certs" "${INSTALL_DIR}/web" "$ENV_DIR"

  # Install binaries atomically
  chown root:root "${TMP_DIR}/${panel_asset}" "${TMP_DIR}/${ctl_asset}"
  chmod 0755 "${TMP_DIR}/${panel_asset}" "${TMP_DIR}/${ctl_asset}"
  mv -f "${TMP_DIR}/${panel_asset}" "$PANEL_BIN"
  mv -f "${TMP_DIR}/${ctl_asset}" "$CTL_BIN"

  # Atomically replace web static assets
  local web_stage="${TMP_DIR}/web_stage"
  mkdir -p "$web_stage"
  tar -xzf "${TMP_DIR}/${web_asset}" -C "$web_stage"
  rm -rf "${INSTALL_DIR}/web"
  mv "$web_stage" "${INSTALL_DIR}/web"

  chown -R "${RUN_USER}:${RUN_USER}" "$INSTALL_DIR"
  chmod 0750 "$INSTALL_DIR"
  log_ok "面板二进制与前端静态资源已安装完成"
}

write_env_and_service() {
  local detected_ip=""
  if [ "$ENABLE_TLS" = "1" ] && [ -z "$TLS_DOMAIN" ]; then
    detected_ip="$(detect_public_ip)"
  elif [ -n "$TLS_PUBLIC_IP" ]; then
    detected_ip="$TLS_PUBLIC_IP"
  fi

  if [ ! -f "$ENV_FILE" ] || [ "$ACTION" = "install" ]; then
    {
      echo "LITE_DATA_DIR=${INSTALL_DIR}/data"
      echo "LITE_STATIC_WEB_DIR=${INSTALL_DIR}/web"
      if [ "$ENABLE_TLS" = "1" ]; then
        echo "LITE_TLS_ENABLED=true"
      else
        echo "LITE_TLS_ENABLED=false"
      fi
      if [ -n "$PORT" ]; then
        echo "LITE_LISTEN_ADDR=:${PORT}"
        echo "LITE_RANDOM_PORT=false"
      else
        echo "LITE_RANDOM_PORT=true"
      fi
      if [ -n "$TLS_DOMAIN" ]; then
        echo "LITE_TLS_DOMAIN=${TLS_DOMAIN}"
      fi
      if [ -n "$detected_ip" ]; then
        echo "LITE_TLS_PUBLIC_IP=${detected_ip}"
      fi
      if [ -n "$PANEL_URL" ]; then
        echo "LITE_PANEL_URL=${PANEL_URL}"
      fi
      echo "GOGC=50"
      echo "GODEBUG=disablethp=1"
    } >"$ENV_FILE"
    chown "${RUN_USER}:${RUN_USER}" "$ENV_FILE"
    chmod 0600 "$ENV_FILE"
  fi

  cat >"/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=Lite-Plus Next Control Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_USER}
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=-${ENV_FILE}
ExecStart=${PANEL_BIN}
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${INSTALL_DIR}
ProtectHome=true
PrivateTmp=true
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}.service" >/dev/null
}

print_summary() {
  local final_port="$PORT"
  local port_file="${INSTALL_DIR}/data/panel.port"
  if [ -z "$final_port" ]; then
    for _ in $(seq 1 20); do
      if [ -f "$port_file" ]; then
        final_port="$(tr -d '[:space:]' <"$port_file")"
        break
      fi
      sleep 0.5
    done
  fi
  if [ -z "$final_port" ] && [ -f "$ENV_FILE" ]; then
    final_port="$(awk -F= '/^LITE_LISTEN_ADDR=/{sub(/^.*:/,"",$2); print $2}' "$ENV_FILE" | tr -d '[:space:]')"
  fi

  local scheme="https"
  if [ "$ENABLE_TLS" = "0" ]; then
    scheme="http"
  fi
  local host="${TLS_DOMAIN:-}"
  if [ -z "$host" ]; then
    host="$(detect_public_ip)"
  fi
  if [ -z "$host" ]; then
    host="<你的服务器IP>"
  fi

  echo ""
  echo "============================================================"
  log_ok "Lite-Plus Next 主控面板已就绪！"
  echo "------------------------------------------------------------"
  if [ -n "$final_port" ]; then
    echo "  访问地址:  ${scheme}://${host}:${final_port}"
  else
    echo "  访问地址:  请通过 journalctl -u ${SERVICE_NAME} -n 30 查看监听端口"
  fi
  echo "  安装目录:  ${INSTALL_DIR}"
  echo "  环境配置:  ${ENV_FILE}"
  echo "  查看状态:  systemctl status ${SERVICE_NAME}"
  echo "  实时日志:  journalctl -u ${SERVICE_NAME} -f"
  echo "------------------------------------------------------------"
  echo "  提示:"
  echo "  1. 首次访问请打开上方地址完成管理员初始化（若未配置域名证书，浏览器会提示自签证书信任）。"
  echo "  2. 请在云服务器安全组 / 防火墙放行 TCP ${final_port:-<监听端口>}。"
  echo "============================================================"
}

main() {
  require_root
  check_deps
  if [ "$ACTION" = "uninstall" ]; then
    do_uninstall
    exit 0
  fi

  detect_arch
  log_info "开始${ACTION} Lite-Plus Next Panel (linux/${GOARCH}, version=${VERSION})..."

  if [ "$ACTION" = "upgrade" ]; then
    if [ ! -f "/etc/systemd/system/${SERVICE_NAME}.service" ]; then
      log_warn "未检测到现有服务 ${SERVICE_NAME}.service，将执行完整安装流程"
      ACTION="install"
    fi
  fi

  download_and_install_artifacts

  if [ "$ACTION" = "install" ]; then
    write_env_and_service
    systemctl restart "${SERVICE_NAME}.service"
  else
    systemctl daemon-reload
    systemctl restart "${SERVICE_NAME}.service"
    log_ok "已原地升级并重启 ${SERVICE_NAME}.service（数据、证书与环境变量已原样保留）"
  fi

  sleep 1
  if ! systemctl is-active --quiet "${SERVICE_NAME}.service"; then
    log_err "${SERVICE_NAME}.service 启动失败，最近日志如下："
    journalctl -u "${SERVICE_NAME}.service" -n 30 --no-pager >&2 || true
    exit 1
  fi

  print_summary
}

main
