# Lite-Plus Next

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/xiaoyonghaoe/lite-plus-next)](https://github.com/xiaoyonghaoe/lite-plus-next/releases)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](https://react.dev/)

**Lite-Plus Next（v2.0）** 是一款面向多节点运维与自建线路管理的一体化面板系统：采用 **纯 Go（`CGO_ENABLED=0`）单二进制架构 + React 19 TypeScript 管理端 + Cloudflare Worker 边缘层**，内置双代理内核（`sing-box` + `xray-core`）、非 root 最小权限探针、自动化伪装站与证书签发、边缘探针墙、只读订阅分发与隔离式 SSH 2FA 应急敲门。

---

## 核心特性

- **双内核协同**：原生嵌入 `sing-box` 与 `xray-core`，支持跨内核路由校验、同节点防端口撞车校验、虚拟入站权密分离与就地改名不断网。
- **非 root 探针沙箱**：节点探针（`lite-agent`）以专用无登录账号 `lite-agent` 运行，仅授予 `CAP_NET_ADMIN` / `CAP_NET_RAW` / `CAP_NET_BIND_SERVICE` 3 项能力，与主控通过单条多路复用 `WSS` 长连接通信，节点侧不存放任何 Cloudflare Token。
- **伪装站与证书自动化**：支持内置多套模板及**自定义 ZIP 模板上传**，自动同步至节点回环伪装站；集成 Cloudflare DNS-01 ACME 异步签发与自动续期。
- **Cloudflare Worker 边缘层**：原生兼容 **CF-Server-Monitor (CFSM)** 探针协议并内置 **LuminaPlus** 主题，支持**纯在线 `theme_url` 动态代理 + Edge Cache 缓存**、自动读取 `sub_path` 的只读用户订阅分发，以及双 KV 物理隔离的 SSH TOTP 2FA 应急敲门。
- **监控、通知与成本中心**：节点在线/离线防抖检测、延迟异常与回程切线探测、Telegram Bot 告警推送、实付消费流水与月/季/年续费计算。
- **AI 友好 CLI**：配套 `lite-ctl` 命令行工具，支持 `--json` 与 `--dry-run`。

---

## 一、一键安装（推荐）

支持 **Linux `amd64` / `arm64`**（systemd 系统），脚本会自动从 [GitHub Releases](https://github.com/xiaoyonghaoe/lite-plus-next/releases) 下载对应架构的预编译产物并校验 `SHA256`。

### 1.1 安装主控面板（`lite-panel`）

```bash
# 默认安装（内置 HTTPS 自签证书 + 自动生成并持久化随机高位端口 20000-59999）
curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-panel.sh | sudo bash
```

指定固定端口与域名安装：

```bash
curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-panel.sh | sudo bash -s -- \
  --port 27902 \
  --domain panel.example.com
```

升级与卸载主控面板：

```bash
# 原地升级到最新版本（保留 /opt/lite-plus-panel/data、证书及 /etc/lite-plus-panel/panel.env）
curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-panel.sh | sudo bash -s -- --upgrade

# 卸载服务与二进制（保留数据目录；附加 --purge 一并清除数据）
curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-panel.sh | sudo bash -s -- --uninstall
```

<details>
<summary>主控安装脚本常用参数</summary>

| 参数 | 说明 | 默认值 |
|---|---|---|
| `--version <ver>` | 指定发布版本（如 `v2.0.0`） | `latest` |
| `--port <port>` | 固定监听端口；不填则启用 `LITE_RANDOM_PORT=true` 持久化随机高位端口 | 随机高位端口 |
| `--domain <domain>` | 面板 HTTPS 域名（写入 `LITE_TLS_DOMAIN`） | 空 |
| `--ip <public_ip>` | 服务器公网 IP（自动探测并写入证书 SAN） | 自动探测 |
| `--panel-url <url>` | 对外基础 URL（用于面板生成探针安装命令） | 自动推导 |
| `--no-tls` | 关闭内置 HTTPS（仅前方已有反代时使用） | 启用 HTTPS |
| `--dir <path>` | 数据与前端静态资源目录 | `/opt/lite-plus-panel` |
| `--github-proxy <prefix>` | GitHub 下载镜像前缀（如 `https://ghfast.top/`） | 无 |
| `--upgrade` | 原地升级二进制与前端资源并重启服务 | - |
| `--uninstall [--purge]` | 卸载服务（`--purge` 同时删除数据目录） | - |

</details>

> 首次安装完成后，打开终端输出的 `https://<IP或域名>:<端口>` 在浏览器完成管理员初始化，并在云服务器防火墙 / 安全组放行对应 TCP 端口。

---

### 1.2 安装节点探针（`lite-agent`）

先在主控面板 **服务器 / 节点管理 → 新增节点** 中创建节点并获取专属 `AGENT_TOKEN`（也可直接复制面板内生成的安装命令）。

使用本仓库独立脚本安装：

```bash
curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-agent.sh | sudo bash -s -- \
  --panel https://panel.example.com:27902 \
  --token <YOUR_AGENT_TOKEN>
```

> 若主控使用自签 HTTPS 证书，请附加 `--ignore-cert`；若在容器环境或不想自动配置 BBR/sysctl/swap 调优，请附加 `--no-tuning`。

升级与卸载节点探针：

```bash
# 原地升级到最新版本（自动保留现有连接配置与数据，无需重填 --panel 和 --token）
curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-agent.sh | sudo bash -s -- --upgrade

# 卸载探针（保留 /opt/lite-plus-agent；附加 --purge 一并清理）
curl -fsSL https://raw.githubusercontent.com/xiaoyonghaoe/lite-plus-next/main/scripts/install-agent.sh | sudo bash -s -- --uninstall
```

<details>
<summary>探针安装脚本常用参数</summary>

| 参数 | 说明 | 默认值 |
|---|---|---|
| `--panel <url>` | 主控面板地址（如 `https://panel.example.com:27902`） | 必填（安装时） |
| `--token <token>` | 节点专属 Agent Token | 必填（安装时） |
| `--version <ver>` | 指定发布版本（如 `v2.0.0`） | `latest` |
| `--ignore-cert` | 跳过主控自签 TLS 证书校验 | 关闭 |
| `--no-tuning` | 跳过 BBR / sysctl / journald / swap 系统调优 | 开启调优 |
| `--no-fw-install` | 跳过自动检查与安装 `nftables` / `setcap` 依赖 | 自动检查安装 |
| `--dir <path>` | 探针运行数据目录 | `/opt/lite-plus-agent` |
| `--cf-access-id=<id>` | Cloudflare Access Client ID（主控套 CF Access 时使用） | 空 |
| `--cf-access-secret=<sec>` | Cloudflare Access Client Secret | 空 |
| `--github-proxy <prefix>` | GitHub 下载镜像前缀 | 无 |
| `--upgrade` | 原地升级二进制并重启服务 | - |
| `--uninstall [--purge]` | 卸载探针服务（`--purge` 同时删除数据） | - |

</details>

---

## 二、Cloudflare Worker 边缘探针与订阅配置

`cf-worker/` 目录基于 **Cloudflare Workers + Static Assets + Workers KV** 构建，承载三大边缘能力：
1. **公开探针墙**（`/`）：只读展示节点状态，支持内置 `LuminaPlus` 与任意在线 GitHub `theme_url` 动态切换（零重新部署）。
2. **只读用户订阅分发**（`/<sub_path>/<token>`）：自动从 KV 读取面板设置的订阅前缀，支持客户端 UA 识别与只读落地页。
3. **隔离式 SSH 2FA 应急敲门**（`/<probe_admin_uuid>`）：物理隔离在独立的 `SSH_SECRET_KV` 中，边缘校验 TOTP + 防重放。

### 2.1 创建双隔离 KV 命名空间

登录 [Cloudflare Dashboard](https://dash.cloudflare.com/) → **存储和数据库 → Workers KV** → **创建命名空间**，分别创建并记录各自的 **Namespace ID** 与右侧的 **Account ID**：

- `lite-next-public-kv`（对应 `PUBLIC_KV`，存放公开探针与订阅缓存）
- `lite-next-ssh-secret-kv`（对应 `SSH_SECRET_KV`，存放 SSH 2FA 密钥与敲门队列，可选）

> **安全红线**：`PUBLIC_KV` 与 `SSH_SECRET_KV` 严禁指向同一个命名空间。

### 2.2 通过 Git 部署 Worker（Cloudflare Workers Builds）

进入 **计算（Workers）→ Workers 和 Pages → 创建应用程序 → 从现有 Git 存储库导入**，选择本仓库（或你的 Fork），按以下参数配置：

| 配置项 | 填写值 | 说明 |
|---|---|---|
| **项目名称** | `lite-plus-next` | 若改为其他名称，请在下方构建变量中设置同名 `WORKER_NAME` |
| **根目录（Root directory）** | `cf-worker` | **必填**（展开路径/高级选项） |
| **构建监视路径（Watch paths）** | `cf-worker/**` | **强烈推荐**：仅 `cf-worker/` 变更时触发重部署，改后端/前端代码不会重复部署 Worker |
| **构建命令（Build command）** | `node -v` | Cloudflare 表单要求非空；Worker 源码由 Wrangler 直接打包，无需额外编译步骤 |
| **部署命令（Deploy command）** | `node scripts/deploy.mjs` | 自动把构建变量注入 KV 绑定并执行 `npx wrangler deploy`，防止重部署覆盖 KV 绑定 |
| **预览命令（Preview command）** | `node scripts/deploy.mjs preview` | PR / 分支预览部署 |

在同页面 **构建变量（Build variables）** 中添加：

| 变量名 | 值 | 必填 |
|---|---|---|
| `PUBLIC_KV_ID` | `lite-next-public-kv` 的 Namespace ID | **必填** |
| `SSH_SECRET_KV_ID` | `lite-next-ssh-secret-kv` 的 Namespace ID | 启用 SSH 2FA 时必填 |
| `WORKER_NAME` | 自定义 Worker 项目名称（非 `lite-plus-next` 时填写） | 可选 |

点击 **部署**，完成后可在 Worker **设置 → 域和路由** 绑定自定义域名（例如 `status.example.com`）。

### 2.3 在主控面板关联 Cloudflare KV 与在线主题

1. 在 Cloudflare **个人资料 → API 令牌 → 创建令牌**，授予最小权限：**账户 → Workers KV 存储 → 编辑（Edit）**。
2. 进入主控面板 **设置与 CF 集成 → CF Edge / 探针与订阅分发**：
   - **订阅分发模式**：选择 `Cloudflare KV 边缘分发`
   - **订阅公开基础地址**：填入 Worker 域名（如 `https://status.example.com`，末尾不带 `/`）
   - **订阅路径前缀（`sub_path`）**：任意自定义前缀，保存后自动同步写入 `probe:meta.sub_path`
   - **Public KV**：填入 Account ID、Public KV Namespace ID 与 API Token
   - **SSH 隔离 KV（可选）**：填入隔离 KV Namespace ID、API Token，生成 `probe_admin_uuid` 与 TOTP 密钥并推送
3. 进入主控面板 **边缘探针与主题 → CFSM 探针与主题库**：
   - 可直接在主题商店加载版本切换主题，或输入任意 `https://github.com/<owner>/<repo>/tree/<commit或分支>`；
   - 支持配置透明毛玻璃与自定义桌面/移动端壁纸，保存后实时同步到 KV，**全程无需重新部署 Worker**。

> 更详细的排错与本机 `wrangler` 手动部署说明见 [`docs/CLOUDFLARE_WORKER_DEPLOY.md`](docs/CLOUDFLARE_WORKER_DEPLOY.md)。

---

## 三、Docker / Docker Compose 部署

每次发布 `v*` Tag（或在 GitHub Actions 手动触发 **Build and Push Multi-Arch Docker Images**）会自动构建并推送 `linux/amd64` 与 `linux/arm64` 双架构镜像至 GHCR：

- 主控面板：`ghcr.io/xiaoyonghaoe/lite-plus-next-panel:latest`
- 节点探针：`ghcr.io/xiaoyonghaoe/lite-plus-next-agent:latest`

### 3.1 直接拉取预构建镜像启动

```bash
# 拉取并启动主控面板（数据持久化在 ./lite-panel-data，映射宿主机 28888 -> 容器 8080）
docker run -d \
  --name lite-panel \
  --restart unless-stopped \
  -p 28888:8080 \
  -v "$(pwd)/lite-panel-data:/data" \
  ghcr.io/xiaoyonghaoe/lite-plus-next-panel:latest

# 拉取并启动节点探针（请先在面板创建节点获取 LITE_AGENT_ENDPOINT 与 LITE_AGENT_TOKEN）
docker run -d \
  --name lite-agent \
  --restart unless-stopped \
  --network host \
  --cap-drop ALL \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add NET_BIND_SERVICE \
  -e LITE_AGENT_ENDPOINT="wss://<你的面板地址>/api/agent/ws" \
  -e LITE_AGENT_TOKEN="<节点 Token>" \
  -v "$(pwd)/lite-agent-data:/opt/lite-plus-agent" \
  ghcr.io/xiaoyonghaoe/lite-plus-next-agent:latest
```

### 3.2 本地源码构建与 Docker Compose

仓库内置多阶段构建的 [`Dockerfile`](Dockerfile)、[`Dockerfile.agent`](Dockerfile.agent) 与 [`docker-compose.yml`](docker-compose.yml)：

```bash
git clone https://github.com/xiaoyonghaoe/lite-plus-next.git
cd lite-plus-next

# 仅启动主控面板（默认映射 28888 -> 8080）
docker compose up -d --build lite-panel
```

> 若需在 `docker-compose.yml` 中一并启动示例探针容器，请先在面板创建节点并在 `.env` 中配置 `LITE_AGENT_1_TOKEN` / `LITE_AGENT_2_TOKEN`。

---

## 四、从源码编译

### 4.1 环境要求

- **Go**: `1.26.0` 或更高版本（项目纯 Go 构建，全程 `CGO_ENABLED=0`）
- **Node.js**: `18.20+` 或 `20+`（用于构建 `web/` 前端管理端）
- **Make**（可选，也可直接执行 `go build` / `npm` 命令）

### 4.2 编译本机全部二进制与前端

```bash
git clone https://github.com/xiaoyonghaoe/lite-plus-next.git
cd lite-plus-next

# 1. 编译 Go 二进制产物（输出至 ./bin/）
make build-bins
# 等价手动命令（注意 lite-agent 必须携带 with_utls,with_quic,with_gvisor 才能支持 REALITY / Hysteria2 / TUIC）：
# CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/lite-panel ./panel/cmd/lite-panel
# CGO_ENABLED=0 go build -trimpath -tags with_utls,with_quic,with_gvisor -ldflags="-s -w -X github.com/sagernet/sing-box/constant.Version=1.14.3" -o bin/lite-agent ./agent/cmd/lite-agent
# CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/lite-ctl   ./cmd/lite-ctl

# 2. 编译前端 SPA（输出至 ./web/dist/）
cd web
npm ci
npm run build
cd ..
```

### 4.3 交叉编译 Linux 生产产物（`amd64` / `arm64`）

```bash
mkdir -p dist

# Linux amd64（lite-agent 必须带 -tags with_utls,with_quic,with_gvisor）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/lite-panel-linux-amd64 ./panel/cmd/lite-panel
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -tags with_utls,with_quic,with_gvisor -ldflags="-s -w -X github.com/sagernet/sing-box/constant.Version=1.14.3" -o dist/lite-agent-linux-amd64 ./agent/cmd/lite-agent
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/lite-ctl-linux-amd64   ./cmd/lite-ctl

# Linux arm64
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/lite-panel-linux-arm64 ./panel/cmd/lite-panel
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags with_utls,with_quic,with_gvisor -ldflags="-s -w -X github.com/sagernet/sing-box/constant.Version=1.14.3" -o dist/lite-agent-linux-arm64 ./agent/cmd/lite-agent
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/lite-ctl-linux-arm64   ./cmd/lite-ctl

# 打包前端静态资源与生成 SHA256 校验清单
COPYFILE_DISABLE=1 tar -czf dist/lite-web-dist.tar.gz -C web/dist .
(cd dist && sha256sum * > checksums.txt)
```

### 4.4 本地运行与全量验证

```bash
# 本地开发启动主控（监听 127.0.0.1:8080，数据保存在 ./data）
LITE_DATA_DIR=./data LITE_STATIC_WEB_DIR=./web/dist ./bin/lite-panel

# 运行全量 Go 单测 + 前端类型/构建检查 + Cloudflare Worker 单测
make verify
```

---

## 五、命令行工具 `lite-ctl` 使用指南

`lite-ctl` 是配套的运维与 AI 友好命令行工具（通过 `install-panel.sh` 安装面板时会自动安装至 `/usr/local/bin/lite-ctl`，也可从 Releases 单独下载）。它既可用于终端脚本批量运维、Docker 健康检查、旧版订阅迁移，也专为 AI Agent 自动化调用设计（全局参数可放在命令前后任意位置，支持 `--json`、`--json-file`、`--dry-run` 与 `--idempotency-key`）。

### 5.1 全局参数与环境变量

| 参数 | 对应环境变量 | 说明 |
|---|---|---|
| `--server` / `--panel <URL>` | `LITE_SERVER` / `LITE_PANEL_URL` | 主控面板地址（默认 `http://127.0.0.1:8080`） |
| `--token <TOKEN>` | `LITE_TOKEN` / `LITE_API_TOKEN` | 在面板「AI 与 API 令牌」生成的 Bearer Token |
| `--ca-cert <PATH>` | `LITE_CA_CERT` | 指定主控自签 CA 证书路径 |
| `--insecure-tls` | `LITE_INSECURE_TLS=true` | 跳过 HTTPS 自签证书校验 |
| `--json` | - | 输出紧凑单行 JSON（适合管道与 AI/脚本解析） |
| `--json-file <PATH\|->` | - | 从文件或标准输入（`-`）读取复杂 JSON 请求体 |
| `--dry-run` | - | 仅执行参数校验与冲突预检，不落库不生效 |
| `--idempotency-key <KEY>` | - | 幂等键，防止脚本重试导致重复写入 |

> 建议在终端先导出环境变量，后续命令即可省略 `--server` 与 `--token`：
> ```bash
> export LITE_SERVER="https://panel.example.com:27902"
> export LITE_TOKEN="<你的_API_TOKEN>"
> ```

### 5.2 全部子命令一览

| 命令 | 功能说明 | 常用参数 |
|---|---|---|
| `lite-ctl version` | 查看 CLI 版本 | `--json` |
| `lite-ctl health` | 检查主控面板健康状态与在线节点数（容器 `HEALTHCHECK` 亦使用此命令） | `--server` |
| `lite-ctl auth whoami` | 查看当前 Token 的身份、权限范围与有效期 | `--token` |
| `lite-ctl servers list \| get <uuid>` | 列出全部受管节点或查询单个节点详情 | `--search` `--tag` `--region` |
| `lite-ctl inbounds list \| upsert` | 查询或创建/更新节点代理入站（自动校验同节点端口冲突与协议合规） | `--id` `--node` `--name` `--protocol` `--core` `--port` `--security` `--transport` `--dry-run` |
| `lite-ctl outbounds list \| upsert \| probe` | 查询/创建/更新出站，或发起真实协议的 `204 + TCP` 端到端延迟探测 | `--id` `--tag` `--protocol` `--address` `--port` `--node` `--test-url` `--timeout` |
| `lite-ctl routes list \| upsert \| test` | 查询/创建/更新分流路由规则，或对指定域名/IP/端口做离线路由命中测试 | `--id` `--name` `--target-outbound` `--node` `--inbound` `--target` `--port` `--network` `--user` |
| `lite-ctl users list \| grant` | 列出代理用户，或为用户授权 / 撤销 / 替换入站访问权限 | `--user-id` `--action grant\|revoke\|replace` `--inbound-id` `--virtual-inbound-id` |
| `lite-ctl stats query` | 查询 3 档时间范围节点流量统计与 Top-20 根域名访问统计 | `--range 1d\|3d\|7d` `--window 30m\|24h\|7d` `--node` `--user` `--domain` |
| `lite-ctl billing renewal-plan` | 按北京时间自然月计算节点续费账单计划与汇率折算 | `--month YYYY-MM` `--currency CNY\|USD` |
| `lite-ctl alerts list` | 查看近期告警事件记录（离线、延迟异常、回程切线、到期等） | `--kind` `--limit` |
| `lite-ctl firewall rule` | 创建 / 更新 / 删除节点 nftables 端口防火墙规则 | `--operation create\|update\|delete` `--node` `--rule-id` `--action allow\|deny` `--protocol tcp\|udp\|both` `--port` `--source` `--stack v4\|v6` `--priority` `--comment` |
| `lite-ctl ssh toggle` | 临时放行或关闭节点 SSH 端口（内核级 TTL 到期自动收回） | `--node` `--action open\|close` `--scope my_ip\|all` `--client-ip` `--ttl 1800` |
| `lite-ctl audit list` | 查询面板结构化操作审计日志 | `--actor-type ai\|admin\|system\|cf_edge` `--action` `--status ok\|denied\|error` `--limit` `--offset` |
| `lite-ctl migrate-legacy-subs` | 只读读取旧版 `lite.db`，无损迁移老用户订阅 Token 与 `sub_path`（可选同步至 CF KV） | `--legacy-db` `--legacy-key` `--target-db` `--master-key-file` `--sync-cf-kv` `--dry-run` |
| `lite-ctl seed-demo-nodes` | 本地 Docker Compose 联调时幂等注册演示节点 | `--db` `--master-key-file` `--agent1-token` `--agent2-token` |

### 5.3 常用示例

```bash
# 1. 检查主控在线状态与当前 API Token 身份
lite-ctl health --json
lite-ctl auth whoami

# 2. 按地区筛选节点并查看最近 7 天流量及 Top-20 域名
lite-ctl servers list --region JP
lite-ctl stats query --range 7d --window 24h

# 3. 对出站执行真实协议 204 延迟探测
lite-ctl outbounds probe --id <OUTBOUND_ID> --node <NODE_UUID> --timeout 8

# 4. 离线测试某域名在指定节点会命中哪条分流规则
lite-ctl routes test --node <NODE_UUID> --inbound <INBOUND_ID> --target google.com --port 443 --network tcp

# 5. 预检（--dry-run）为指定节点开放 30 分钟临时 SSH 访问（仅放行本机 IP）
lite-ctl ssh toggle --node <NODE_UUID> --action open --scope my_ip --client-ip 203.0.113.10 --ttl 1800 --dry-run

# 6. 查看下月节点续费账单与近期 AI/管理员审计记录
lite-ctl billing renewal-plan --currency CNY
lite-ctl audit list --actor-type ai --limit 20
```

---

## 六、项目结构

```text
lite-plus-next/
├── scripts/               # 一键安装脚本（install-panel.sh / install-agent.sh）
├── panel/                 # Go 主控面板后端（SQLite、Auth、节点/路由/用户/订阅、监控、成本、TG、CF 同步）
├── agent/                 # Go 非 root 探针（sing-box + xray-core、回环伪装站、nftables 防火墙、探针采集）
├── shared/                # Go 共享协议契约（WSS 帧、RPC、Crypto/HKDF、Geo 规则）
├── cmd/lite-ctl/          # AI 友好 CLI 工具
├── web/                   # React 19 + TypeScript + Vite 管理端 SPA
├── cf-worker/             # Cloudflare Worker 边缘探针 / 只读订阅 / SSH 2FA
├── docs/                  # 技术规格书与部署文档
└── .github/workflows/     # GitHub Actions 自动构建与 Release 发布
```

## 相关文档与协议

- Cloudflare Worker 部署与排错指南：[`docs/CLOUDFLARE_WORKER_DEPLOY.md`](docs/CLOUDFLARE_WORKER_DEPLOY.md)
- 产品与技术规格书：[`docs/CORE_FEATURES_SPEC.md`](docs/CORE_FEATURES_SPEC.md)
- 开源协议：[MIT License](LICENSE)
