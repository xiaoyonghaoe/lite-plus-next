# Lite-Plus 全栈面板功能全景总结与项目重构任务清单

> **生成时间**：2026-12-19  
> **覆盖仓库**：
> - 后端控制面：`Lite-Plus`（Go `1.26.10` / Gin / GORM / SQLite + MetricStore）
> - 节点探针与代理数据面：`Lite-Plus-agent`（Go `1.26.10` / 嵌入式 `sing-box v1.14.3` + `xray-core v26.6.27` / nftables）
> - 管理端前端：`Lite-Plus-web`（React `19.1` / Vite `6.3` / MUI v9 / Tailwind v4 / TypeScript `5.8`）
> - 规则源编译器：`geo-rules`（Go `1.24` / GitHub Actions 自动构建 `.dat` / `.srs` / `Country.mmdb` / Shadowrocket）
>
> **文档目标**：作为**全项目重构前的基线规格说明书**，精确还原当前系统的全部功能、协议矩阵、数据模型、前后端边界、已发现的 Bug 与技术债，并提供按阶段拆解的可执行重构任务清单。

---

## 目录

1. [系统整体架构与核心概念澄清](#1-系统整体架构与核心概念澄清)
2. [模块一：代理节点管理（NodeMgt）全量功能拆解](#2-模块一代理节点管理nodemgt全量功能拆解)
3. [模块二：VPS 探针监控、网络诊断与主机安全](#3-模块二vps-探针监控网络诊断与主机安全)
4. [模块三：成本中心与账单/续费管理](#4-模块三成本中心与账单续费管理)
5. [模块四：认证安全、通知引擎、外观主题与系统运维](#5-模块四认证安全通知引擎外观主题与系统运维)
6. [模块五：前端（Lite-Plus-web）页面路由与数据层](#6-模块五前端lite-plus-web页面路由与数据层)
7. [模块六：数据库与存储架构全表清单](#7-模块六数据库与存储架构全表清单)
8. [全栈技术债、确认 Bug 与重构痛点汇总](#8-全栈技术债确认-bug-与重构痛点汇总)
9. [全项目重构任务清单（分阶段 Checklist）](#9-全项目重构任务清单分阶段-checklist)

---

## 1. 系统整体架构与核心概念澄清

### 1.1 四仓协作拓扑

```mermaid
flowchart LR
    subgraph ClientSide["用户与管理员"]
        Admin["管理员浏览器\n(Lite-Plus-web SPA)"]
        Visitor["访客浏览器\n(公开状态墙主题)"]
        ProxyClient["代理客户端\n(Mihomo/Clash/sing-box/\nShadowrocket/Surge/Loon/Stash)"]
    end

    subgraph ControlPlane["控制面 Lite-Plus"]
        API["Gin HTTP + JSON-RPC 2.0\n(/api/*, /api/rpc2)"]
        SubHTTP["订阅分发引擎\n(sub / subtpl / subhttp)"]
        MainDB[("主库 SQLite\nlite.db")]
        MetricDB[("指标库\nSQLite V4-V9 / MySQL / PG")]
    end

    subgraph Edge["外部规则与边缘分发"]
        GeoRepo["geo-rules (GitHub)\nmanifest.json + .dat/.srs/.mmdb/.list"]
        CFKV["Cloudflare KV + Pages\n(可选订阅边缘缓存)"]
    end

    subgraph DataPlane["被控节点 Lite-Plus-agent"]
        Reporter["HTTP Keep-Alive RPC 轮询\n(/api/clients/v2/rpc)"]
        Core["嵌入式双代理内核\nsing-box v1.14.3 + xray-core v26.6.27"]
        FW["主机防火墙 & 动态防护\nnftables / iptables / ufw / firewalld / netsh"]
        Monitor["探针采集 / Ping / 回程 Traceroute"]
    end

    Admin -->|"HTTP/WS JSON-RPC2 + REST"| API
    Visitor -->|"主题渲染 + WS /api/clients"| API
    ProxyClient -->|"拉取订阅 / 分享页"| SubHTTP
    ProxyClient -->|"边缘拉取订阅"| CFKV
    SubHTTP -->|"增量推送 sub:<token>"| CFKV
    GeoRepo -->|"定时拉取 manifest & .srs"| API
    GeoRepo -->|"SHA256 校验下载 .dat/.srs"| Core
    Reporter <-->|"纯 HTTP Keep-Alive JSON-RPC2\n(gzip + 事件捎带 + ACK)"| API
    API --- MainDB
    API --- MetricDB
    Reporter --- Core
    Reporter --- FW
    Reporter --- Monitor
```

### 1.2 关键架构概念澄清（重构前必看）

1. **服务端代理内核 vs 订阅客户端目标（勿混淆）**：
   - **服务端（入站/出站/路由运行内核）**：**仅支持 2 个嵌入式内核**——`xray`（`xray-core v26.6.27`）和 `sing-box`（`sing-box v1.14.3`），编译进单一静态 Agent 二进制中（`CGO_ENABLED=0 -tags with_quic,with_utls`）。
   - **Mihomo（Clash Meta）、Clash、Stash、Loon、Surge、Surge Mac、Shadowrocket**：**全部只是订阅渲染输出目标（Client Target）**，不是服务端运行内核。
2. **Agent 通信协议**：
   - 面板与 Agent 之间**没有使用 WebSocket 或 gRPC**，而是采用**纯 HTTP Keep-Alive JSON-RPC 2.0**（`POST /api/clients/v2/rpc`），支持 `gzip` 请求压缩及 WAF/网关异常自动降级为非压缩；面板通过 `agent.report` 的响应体捎带下发最多 8 条控制事件（`Events`），并用 512 容量的去重环防止重复执行。
3. **前端定位与边界**：
   - `Lite-Plus-web` 仅包含**单管理员后台 SPA**（通过 Go `embed.FS` 挂载在 `/system-assets/`）与安装向导 `/install`。
   - **公开探针状态墙**不属于 `Lite-Plus-web`，而是由 Go 后端加载的外部可安装主题（`./data/theme`）。
   - **没有独立的终端代理用户登录门户**：代理用户仅通过订阅 URL 或 HTML 分享页（`?view=share`）查看用量与导入节点。
4. **已移除的历史运维能力**：
   - WebSSH 终端、批量远程命令执行（Exec）、计划任务（Schedules）、MCP 协议支持已从后端与 Agent 运行时**彻底禁用/剥离**（`allow_remote_management` 强制为 `false`），但数据库中仍残留 10 张表、前端仍残留 ~1.22 万行不可达死代码。

---

## 2. 模块一：代理节点管理（NodeMgt）全量功能拆解

### 2.1 服务端双内核支持矩阵

| 维度 | `xray` (`xray-core v26.6.27`) | `sing-box` (`v1.14.3`) |
|---|---|---|
| **默认归属协议** | `vless`, `vmess`, `trojan`, `shadowsocks`, `http`, `socks` | `hysteria2`, `tuic`, `anytls` |
| **强制内核绑定** | 无（均可手动切换至 `sing-box`） | `anytls`（入站/出站强制）、`hysteria2`/`tuic`（出站强制，入站默认） |
| **裁剪保留模块** | dispatcher, dns/fakedns, geodata, log, observatory, policy, proxyman, reverse, router, stats, json loader, 全代理协议与传输（剔除 commander/metrics/CLI/YAML/TOML） | direct, socks, http, mixed, ss, snell, vmess, trojan, naive, shadowtls, vless, **自定义 `trackedAnyTLSInbound`**, hy/hy2, tuic, v2rayquic, selector/urltest/bridge/block/tor/ssh, DNS 传输（剔除 TUN/gVisor/tproxy/redirect/Tailscale/WG/ClashAPI/ACME） |
| **中转链限制** | `xray` 源入站**不可**转发至 `hysteria2`/`tuic`/`anytls` 落地（`chain_core_mismatch`） | 可转发至任意受支持落地 |
| **热重载能力** | 仅用户变更且**无 `virtual_tags`** 时支持 `UserManager` 动态增删用户不掉线；有 `virtual_tags` 或结构变化需全量重启 | 仅 `identityFront` 模式支持无感热更；**Reality/Hy2/TUIC/AnyTLS/Trojan/SS/virtual_tags 增删用户均触发全量重启** |

---

### 2.2 入站（Inbound）协议、传输、安全与高级参数全矩阵

#### A. 入站协议支持表

| 协议 | 默认内核 | 支持内核 | 默认传输 | 默认安全 | 监听协议 | 特殊机制与当前限制 |
|---|---|---|---|---|---|---|
| `vless` | `xray` | `xray`, `sing-box` | `tcp` | `none` | TCP | 默认入站协议；支持 `flow`（`xtls-rprx-vision` / `xtls-rprx-vision-udp443`，sing-box 分享时归并为 `xtls-rprx-vision`）；支持 TLS 与 REALITY |
| `vmess` | `xray` | `xray`, `sing-box` | `tcp` | `none` | TCP | 订阅固定输出 `aid: 0`、`cipher: "auto"` |
| `trojan` | `xray` | `xray`, `sing-box` | `tcp` | `tls` | TCP | 使用用户凭证密码认证；支持 TLS 与 REALITY |
| `shadowsocks` | `xray` | `xray`, `sing-box` | `tcp,udp` (`ss_network`) | `none` | TCP / UDP / 双协议 | 默认 `2022-blake3-aes-128-gcm`；`2022-*` 自动生成 16B/32B Base64 `ss_password`；强剥离 `reality`/`tcp_header`；**Xray 端采用 Go splice 前置 + `acceptProxyProtocol` 绕过 Xray SS2022 `CLOSE-WAIT` 泄漏** |
| `hysteria2` | `sing-box` | `sing-box` | `quic` | `tls` | UDP | 分享与转发链剥离 `fingerprint`；支持 `udp_fragment` |
| `tuic` | `sing-box` | `sing-box` | `quic` | `tls` | UDP | 同时使用 `uuid` + `password`；剥离 `fingerprint`；支持 `udp_fragment` |
| `anytls` | `sing-box` | `sing-box` | `tcp` | `tls` | TCP | 强锁 `sing-box` + `tcp` + `tls`；支持 `anytls_keepalive`（默认 `"30,30,0"`）；Agent 侧用自定义 `trackedAnyTLSInbound` 解决热重载后空闲连接池不关闭 Bug |
| `http` | `xray` | `xray`, `sing-box` | `tcp` | `none`（可选 `tls`） | TCP | 支持静态 `accounts`（空时自动生成 8位账号/12位密码）与 `allow_transparent` |
| `socks` | `xray` | `xray`, `sing-box`（另含 `mixed`） | `tcp` | `none` | TCP | Agent/订阅/链均支持，但**后端 `inboundUpsert` 仅对 `http` 保存 `accounts`**（遗漏 `socks`） |
| `wireguard` | — | **不支持** | — | — | — | 面板与 Agent 均未实现 |

#### B. 传输层（Transport）支持清单

| 传输类型 | 参数字段 | 备注 |
|---|---|---|
| `tcp`（别名 `raw`） | `tcp_header` (`none`/`http`), `tcp_host`, `http_path` (默认 `/`) | `shadowsocks` 与 `http` 协议不生成 `tcp_header` |
| `ws` | `ws_path` (默认 `/`), `ws_host` | 同时写入 `host` 与 `headers.Host` |
| `grpc` | `grpc_service` (默认 `gun`), `grpc_multi` (`multiMode`) | Xray 与 sing-box 均支持 |
| `httpupgrade` | `http_path` (回退 `ws_path`→`/`), `http_host` (回退 `ws_host`) | Xray 与 sing-box 均支持 |
| `xhttp`（SplitHTTP） | `http_path` (默认 `/`), `http_host`, `http_mode` (`auto`/`packet-up`/`stream-up`/`stream-one`) | 仅 Xray 入站原生支持；旧版 `sub.RenderClash` 会错误降级为 `ws-opts` |
| `quic` | 仅作为 `hysteria2`/`tuic` 默认标识 | 不支持作为 VLESS/VMess 通用传输；不支持 `mKCP` / `H2` |

#### C. 安全层（Security / TLS / REALITY）与证书体系

- **`none`**：明文。
- **`tls`**：
  - 绑定 `cert_id`，配置 `tls_domain`、`sni`、`alpn`（逗号分隔）、`fingerprint`（uTLS 客户端指纹：`edge`/`chrome`/`firefox`/`safari`/`ios`/`qq`/`random`）。
  - **三种证书来源**：
    1. `acme`：Agent 生成 RSA-2048 私钥与 CSR（`needCSR`）→ 面板调 Cloudflare DNS-01 向 Let's Encrypt `acme-v02` 签发 → 下发证书链（`applyCert`）。
    2. `root`：面板统一签发根通配符证书（`domain` + `*.domain`，私钥 AES-GCM 密文落库），分发给任意节点并绑定子域名 `share_domain`。
    3. `file`：绑定节点本地 `cert_path` / `key_path`，Agent 每分钟检查叶子证书 SHA256 指纹，变动时自动热重载并回传元数据。
  - **自动续期**：每 15 分钟检查，到期前 30 天内自动续期（失败退避 6h，Pending 重试 24h）。
- **`reality`**：
  - 自动强制 `transport = "tcp"`，默认 `reality_dest = "addons.mozilla.org:443"`、`fingerprint = "chrome"`，自动生成 X25519 密钥对（私钥数据库 AES-GCM 加密）及 4 字节 Hex `reality_short_id`；支持 `reality_server_names`（多 SNI）、`spider_x`。
  - **在线握手探测（`nodemgt.reality.probe` / `RealityProbeBox`）**：支持从目标探针节点发起真实 TCP+TLS1.3+H2 握手探测，内置 8 个常用预设目标批量扫描，返回 RTT、TLS 版本、ALPN、证书 SAN 与有效期。

#### D. 入站高级控制项

- **流量嗅探（Sniffing）**：`sniffing`、`dest_override`（默认 `http,tls,quic`）、`route_only`；**当 `security == "reality"` 或 `flow` 含 `vision` 时强制开启 `route_only = true`**。
- **UDP 分片（`udp_fragment`）**：仅在 `core == "sing-box"` 且入站监听 UDP（`hysteria2`/`tuic`/含 UDP 的 `shadowsocks`）时生效，默认 `false`。
- **监听栈（`stack`）与双栈折叠**：支持 `ipv4`（默认）、`ipv6`、`dual`，校验节点实际公网 IP；Agent 侧探测内核双栈套接字重叠能力自动折叠监听地址。
- **订阅分享策略（`share_strategy`）**：`node`（默认：优先证书/自定义域名，回退节点 IP）、`listen`、`other`（自定义 `public_host` + `public_port`）、`none`（排除出订阅）。
- **订阅排序（`sort_index`）**：支持手动填值与原子上下移动（`nodemgt.inbound.reorder`），决定列表与订阅节点顺序。
- **端口防火墙联动（`firewall_allow` + `firewall_allow_nodes`）**：开启后自动在目标节点下发端口放行规则；若指定了 `firewall_allow_nodes`（白名单节点 UUID 列表），则仅放行这些中转节点的 IP，并自动追加一条该端口的兜底 `DENY` 规则（落地机隔离必备）。
- **单 IP 最大 TCP 并发连接数（`max_conns_per_ip`）**：默认 **`50`**，填 **`0` 不限制**（不拦截 UDP）。面板将其编译为 `liteplus_protection` 的 `enforce` 策略（`id: inb-<inboundID>`），通过 nftables `ct count over N` 拦截新 SYN 连接。*(注意：落地机若保留默认 50，会被中转机单一出口 IP 瞬间打满丢包，必须设为 0！)*

---

### 2.3 虚拟入站（Virtual Inbounds / `virtual_tags`）

允许单个物理入站在**同一端口**派生出多个逻辑隔离的虚拟入站，无需多开端口或重复配置 TLS/REALITY：

- **标识规范**：
  - 虚拟入站 ID：`<baseInboundID>#<tag>`
  - 内核鉴权用户键：`<userID>@<tag>`
- **标签校验规则（面板与 Agent 双端重复实现）**：
  - 仅允许 **1～24 字节 ASCII 字母、数字、`-`、`_`**（不支持中文）。
  - 大小写不敏感去重，保留首次出现的大小写。
  - **当前痛点**：不合法标签在保存时被**静默丢弃**而不提示报错，且前端未校验 `#` 字符。
- **确定性凭证派生（无需额外存密）**：
  - **密码**：`Base64RawURL(HMAC-SHA256("liteplus:vinb:v1:" + inbID + ":" + tag, baseSecret)[:18])`（24 字符 URL 安全串）。
  - **UUID**（VLESS/VMess/TUIC）：RFC 4122 UUIDv5（`SHA1("liteplus:vinb:uuid:v1:" + inbID + "\0" + tag + "\0" + baseUUID)`）。
  - **用户名**（HTTP/SOCKS）：`<baseUser>-<tag>`。
  - **SS-2022**：先派生虚拟密码，再按入站密码与 cipher 生成 SS-2022 分享密码。
- **全链路联动**：
  - **授权（Grant）**：`Grant.InboundID` 独立存 `<id>` 或 `<id>#<tag>`，物理与虚拟入站可独立授权。
  - **路由**：路由规则可绑定 `<id>#<tag>`，Agent 自动编译为按 `auth_user`（sing-box）或 `user`（Xray）隔离的路由规则，实现同一端口下不同虚拟标签走不同落地（例如默认直连、`home` 走洛杉矶家宽、`chi-home` 走芝加哥家宽）。
  - **统计**：流量与域名统计按 `<id>#<tag>` 独立记账，前端展示为 `<入站名> [<tag>]`。
  - **订阅**：按用户被授权的虚拟标签分别生成节点，命名格式 `<入站名> - <tag>`。

---

### 2.4 出站、策略组与中转转发链（Outbounds / HA / Forward Chains）

#### A. 出站（Outbound）
- **内置虚拟目标**：`direct`、`block`（保留名，禁止自定义出站重名）。
- **支持协议**：`freedom`（默认）、`vless`、`vmess`、`trojan`、`shadowsocks`、`hysteria2`、`tuic`、`anytls`、`http`、`socks`；外加系统内部生成的 `failover` / `urltest` 策略组出站。
- **快捷创建**：支持从已有入站一键填充字段（`source_inbound_id`），或直接粘贴分享链接一键解析（`vless://`, `vmess://`, `trojan://`, `ss://`, `socks://`, `http://`, `hy2://`, `tuic://`, `anytls://`）。
- **多节点出站**：单条出站记录可通过 `node_uuids` 同时下发到多台节点（此时禁用单节点专属的 `via_outbound` 链式代理），并校验同一节点下 Tag 不重名、跨节点路由所选出站必须覆盖路由的全部节点。

#### B. 路由级高可用策略组（Route HA）
- 支持策略：`none` / `failover`。
- 当开启 `failover` 时，自动在对应节点生成隐藏托管出站（`route_managed: true`, `protocol: "failover"`, `interval: "1m"`），支持配置 `backup_outbound_id` 及 `backup_direct` / `fallback_direct`，删除或切换策略时自动回收托管出站。

#### C. 中转转发链（Forward Chain：Transit → Landing）
- **核心模型**：`ForwardChain` + `ForwardLanding`（落地入站列表）+ `ForwardLink`（源入站绑定）。
- **三种策略**：
  - `none`：1 个落地入站，一对一托管直转。
  - `failover`：主备故障转移（1 落地 + `backup_direct`，或 2 落地 + 可选 `fallback_direct`）。
  - `urltest`：≥2 个落地自动测速选优（`https://www.gstatic.com/generate_204`，`interval: 1m`）+ 可选 `fallback_direct`。
- **底层双内核编译方式**：
  - **sing-box**：编译为 `urltest` 出站（`urltest` 容差 50ms，`failover` 容差 10000ms；带兜底直连时再包一层容差 30000ms 且 `interrupt_exist_connections: true` 的外层 `urltest`）。
  - **Xray**：编译为 `routing.balancers`（`leastPing` 或 `leastLoad` 给备用成员设 `cost: 1e12`）+ `observatory` 探活。
- **自动编排与防呆**：
  - 自动维护共享隐藏中继用户 `__relay__`（自动签发凭证、授权所有落地入站、屏蔽其订阅）；
  - BFS 环路检测（防多跳死循环）、防源=落地、防源入站与手动路由/出站冲突、防 Xray→Hy2/TUIC/AnyTLS 跨内核不兼容；
  - 落地入站修改时自动联动重算并重推所有相关中转链。

---

### 2.5 路由规则、路由测试器与 Geodata（`geo-rules`）

#### A. 路由匹配能力
- 规则按 `priority ASC, created_at ASC` 排序执行；单条规则支持多节点与多入站（含虚拟入站 `#tag`），下发快照时自动按节点展开。
- **匹配条件（非空字段间为 AND 关系）**：
  - `domain`：`geosite:<code>`、`full:<域名>`、`keyword:<关键词>`、`regexp:<正则>`、`domain:<后缀>` 或裸后缀。
  - `ip`：`geoip:private`、`geoip:<code>`、CIDR 网段、精确 IP。
  - `network`：`tcp` / `udp` / `tcp,udp`。
  - `protocol`：`http` / `tls` / `quic` / `bittorrent`。
  - `port`：单端口或 `lo-hi` 范围列表。
  - `source`：源 IP/CIDR（已落库并下发，但**路由测试器当前未评估此字段**）。
- **当前缺失**：不支持在路由规则中直接按 `user` 匹配（需通过虚拟入站实现）；无服务端自定义 DNS 服务器/DNS 分流/FakeIP 配置界面（仅支持节点级出站 IP 栈 `dual`/`ipv4`/`ipv6`/`prefer_ipv4`/`prefer_ipv6`）。

#### B. 路由命中测试器（`nodemgt.route.test`）
- 面板内嵌纯 Go 二进制 `.srs` 解析求值器（支持 `SRS` 魔数 + zlib + 前缀树 + IP 区间集合 + 最多 8 层逻辑运算），输入节点、入站（含虚拟入站）、可选用户（联动校验用户授权）、目标域名/URL/IP、端口、协议，输出完整规则评估轨迹、最终出站、DNS 解析 IP 与告警。*(局限：DNS 解析在面板本机执行，非目标节点执行。)*

#### C. `geo-rules` 单一数据源规则体系
- **严格单一源**：无内置第三方回退源，全部来自自建 GitHub 仓库 `geo-rules` 的 `manifest.json`（Schema v1）。
- **同步生成 4 种严格一致格式（`strict_parity: true`，自动剔除正则规则、压缩重叠后缀与相邻 CIDR、DAG 解决 `include`/`exclude` 交叉死区）**：
  1. Xray：`dat/geosite.dat`、`dat/geoip.dat`
  2. sing-box：`srs/{geosite,geoip}/<code>.srs`（当前 CI 用 `sing-box 1.12.22` 编译）
  3. MaxMind：`Country.mmdb`（供 Shadowrocket / Mihomo 使用）
  4. Shadowrocket：`shadowrocket/{geosite,geoip}/*.list`、`domainset/*.txt`（省 iOS 内存）、模板渲染的完整 `shadowrocket.conf`
- **内置 21 个 Geosite + 4 个 GeoIP 规则**（含 `netbird`, `lan`, `wechat`, `tencent`, `advertising`, `openai`, `claude`, `gemini`, `copilot`, `ai`, `youtube`, `disney`, `netflix`, `emby` [含 `ppemby.com`], `crypto` [含 Bybit/AiCoin/long.xyz], `binance`, `okx`, `apple`, `google`, `microsoft`, `telegram`, `cn`, `geolocation-!cn` 等）。
- **发布与刷新**：每日 04:00 CST 自动构建，基于 `content_sha256` 差异门控，以 orphan commit 推 `release` 分支 + 不可变 Tag `r-YYYY.MM.DD-HHMM`（滚动保留 90 个）+ 主动刷新 jsDelivr CDN。面板每 30 分钟检测版本变化并推送到相关节点，Agent 流式下载并严格校验 SHA256（另每 12 小时巡检刷新超过 7 天的本地文件）。

---

### 2.6 订阅引擎与分发体系

#### A. 双渲染管线与客户端目标矩阵
- **新模板引擎（`nodemgt/subtpl`，基于 `proxyparser`/`substore v0.4.0`）**：支持按 `?target=` 或 User-Agent 自动识别，套用 3 级模板（单订阅绑定 → 套餐绑定 → 全局默认 → 内置极简模板）。
- **旧直出管线（`nodemgt/sub`）**：显式传 `?format=` 时绕过模板直接输出裸节点列表。

| 规范目标（`target`） | 兼容别名 | 模板类型 | UA 自动识别关键词（按优先级） | Content-Type |
|---|---|---|---|---|
| `loon` | `loon` | `loon` | `loon/`, `loon ` | `text/plain` |
| `surge-mac` | `surgemac` | `surge` | `surge mac`, `surgemac`, `surge-mac` | `text/plain` |
| `surge` | `surge` | `surge` | `surge/`, `surge ` | `text/plain` |
| `stash` | `stash` | `clash` | `stash/`, `stash ` | `text/yaml` |
| `sing-box` | `singbox` | `sing-box` | `sing-box`, `singbox`, `sfa/`, `sfi/`, `sfm/`, `karing`, `hiddify`, `nekobox`, `nekoray` | `application/json` |
| `v2ray` | `xray`, `v2rayn`, `base64`, `shadowrocket` | 无模板（Base64 URI） | `shadowrocket`, `v2ray`, `v2rayn`, `v2rayng`, `happ/`, `streisand`, `foxray`, `v2box` | `text/plain` |
| `mihomo` | `clashmeta`, `clash-meta` | `clash` | `mihomo`, `clash.meta`, `clashmeta`, `clash-verge`, `flclash`, `clashmi`, `clash-nyanpasu`, `sparkle` | `text/yaml` |
| `clash` | `clash` | `clash` | `clash/`, `clash `, `clashx` | `text/yaml` |

- **协议按目标逐条过滤**：逐一测试每个节点在目标客户端的兼容性（如 Surge 不支持 `AnyTLS + REALITY`），不支持的自动剔除并输出 `Warnings`，若全被剔除则自动回退 `DIRECT`。
- **模板安全与校验**：上传模板上限 1 MiB，自动剥离内嵌节点凭证并禁用 `proxy-providers` / `[Remote Proxy]`，渲染后校验策略组与规则引用完整性。
- **外部节点聚合（`ExtraLinks`）**：支持给用户追加单条外部节点链接或远程上游订阅（带名称前缀、到期时间、SSRF 内网 IP/回环/CGNAT 拦截、6s 超时、2 MiB 上限、singleflight + 5m 缓存 + 故障陈旧兜底）。

#### B. 分发方式与 HTTP 响应头
- **两种互斥分发模式**：
  1. **本地监听 / 主路由挂载**：`sub_listen_port == 0` 挂主路由ランダム 8 位 Hex 路径；`> 0` 起独立 Gin 端口（可选复用面板 HTTPS 证书）。浏览器访问自动呈现美观 HTML 分享页（配额条、到期时间、协议统计、各客户端一键导入/复制）。
  2. **Cloudflare KV 边缘分发**：按 `sub:<token>` 批量（1000/批）写入 KV。基于内容哈希即时触发 + 流量变化阈值（默认 10 MB）+ 最长陈旧间隔（默认 60m）智能防抖同步。*(局限：当前快照仅写入 `raw`、`clash`[mihomo]、`json`[sing-box]，尚未包含 `surge`/`loon`/`stash`。)*
- **响应头**：支持 `Profile-Title`（Base64）、`Content-Disposition`、`Subscription-Userinfo`（**当前 `upload` 恒为 0，`download` 为总已用流量**）、`X-Subscription-Client`；**尚未支持 `Profile-Update-Interval`**。

---

### 2.7 用户、套餐、配额、限速与 Agent 数据面执行架构

- **用户与套餐**：支持按用户独立配置过期时间、月度流量重置日（0–31）、限速（`rate_limit_bps`）、同时在线设备/IP 上限（`device_limit`）、总流量配额（`quota_bytes`）；修改套餐自动联动在用用户的到期时间与限速。*(注：`SharedPool` 共享流量池字段已建表，但计费逻辑未实现。)*
- **跨节点配额同步与防重记**：Agent 每 15s 持久化 `pending-usage.json` 并上报 `nodemgt.usage`，面板基于 `SHA256(node:batch:user)` 写 `QuotaLedger` 去重并在下次快照回传 `acked_usage_ops`；当某用户流量耗尽或每跨过 10% 档位时，面板主动推送 `syncQuota` 到该用户授权的**其他节点**。
- **在线 IP 与设备限制**：Agent 每 15s 上报活跃公网 IP（45s 鲜度窗口），面板支持查看历史在线 IP 与一键清空（下发 `clearUserIPs`）。
- **多维流量与域名统计**：全局开关控制（关闭时零开销），Agent 端按连接原子累加（每 64 KiB / 2s / 断连冲刷），支持 eTLD+1 根域名归一化，面板侧单协程批量入库并自动 3 级滚动聚合（`5m` 留 30m → `30m` 留 24h → `1d` 留 7d，单桶保留 Top-20 域名）。
- **Agent 侧三种流量拦截数据路径（重构重点！）**：
  1. **Identity Front（Go 前置层）**：用于 `socks`/`http`/非 Reality 非 Vision 的 `vless`，Go 直接监听公网端口完成认证、限速、配额、IP 限制后转发给回环内核。
  2. **Policy Exit（sing-box 回环 SOCKS5 桥接）**：用于 sing-box 的 `coreOwnedTLS` 入站（VLESS Reality / Vision / AnyTLS），为每个 `(用户, 出站)` 生成回环 SOCKS5 出站绕回 Go 层计费，遇复杂出站时再二次回环弹回 sing-box（**2 次回环拷贝 + $O(U \times O)$ 规则膨胀**）。
  3. **In-Core Tracker / 运行时内存补丁**：sing-box 其余协议通过 `Router.Tracker` 拦截；**Xray 则使用 `reflect` + `unsafe.Pointer` 强改未导出字段 `inst.features` / `mux.dispatcher` / `workers[i].proxy`** 并禁用零拷贝 `splice(2)`（`CanSpliceCopy = 3`）。

---

## 3. 模块二：VPS 探针监控、网络诊断与主机安全

### 3.1 系统探针与流量账本
- **采集指标（21 项内置指标）**：CPU、多 GPU（利用率/显存/温度，支持 `nvidia-smi` 与 AMD `rocm-smi`/sysfs）、内存（Linux 默认仿 htop 扣除 Cache/Buffers，可选包含 Cache）、Swap、Load 1/5/15、磁盘（自动去重 ZFS 与 Btrfs subvolume/qgroup）、实时上下行速率、累计总流量、TCP/UDP 连接数（Linux 直读 `/proc/net/*`）、进程数、Uptime、公网 IPv4/IPv6（支持 7+4 外部探针或本地 NIC 直读）及 GeoIP 归属地（`ipinfo`/`mmdb`/`ip-api`/`geojs`）。
- **自适应心跳**：有管理员活跃/WS 在线/待下发事件时 **3s** 上报，无人值守自动降频至 **15s**（可配 5s～5m），Presence 离线判据动态随心跳拉长（`max(35s, 3*interval+10s)`）避免误报。
- **跨重启流量不丢与人工校准**：
  - Agent 侧每 2s 采样、每 10 分钟与退出时原子落盘 `net_static.json`（保留 31 天），精准按月重置时刻切割周期；
  - 面板侧维护独立日账本 `traffic_daily_ledgers`（不随短期时序监控数据过期）及可审计的 `traffic_calibration_adjustments` 人工校准差额，支持 `sum`/`max`/`min`/`up`/`down` 5 种限额统计口径。

### 3.2 Ping 监控与丢包/延迟异常告警
- 支持 `icmp`（`pro-bing`）、`tcp`、`http` 三类探测（带 >1000ms 高延迟重试与 TCP 重传尖峰过滤）。
- **丢包告警**：滑动窗口丢包率超阈值且满足最小样本数触发，带冷却时间与恢复通知。
- **延迟异常告警**：支持**固定上下限阈值**或**自适应 EWMA 基线**（0.9/0.1 指数平滑，24h 预热，告警期冻结基线，±% 偏离触发，80% 窗口覆盖率确认）。

### 3.3 回程线路监测（Return Route）与大陆阻断（被墙）判定
- **内置纯 Go 原始 ICMP/ICMPv6 Traceroute**：支持电信/联通/移动三网 IPv4/IPv6（默认 30 跳，每跳 900ms），全局串行防互扰。
- **三级 ASN/线路识别**：本地签名 JSON（每 2s 热加载）→ 远端 BGP 前缀库（每 2h 从 GitHub 自动拉取）→ 实时查询降级链（Team Cymru DNS TXT → RIPEstat → BGPView，8192 条缓存），识别 `CMIN2`/`CMI`/`CMNET`/`CN2 GIA`/`CN2 GT`/`163`/`CUG VIP`/`CUG 优化`/`9929`/`4837`。
- **切线/恢复状态机**：连续 `switch_confirm` 次（默认 2）非预期线路触发一次 `switch` 通知；连续 `recovery_confirm` 次（默认 3）恢复预期线路触发一次 `recovery` 通知（不再重复刷屏）。
- **大陆可达性（疑似被墙）联合判定**：结合 Traceroute 末端跳数/TTL 锚点截断特征 + 关联 Ping 任务 ≥90% 丢包率，综合输出节点级 `normal`/`observing`/`suspected_blocked`/`recovering`/`undetermined` 状态并推送告警。
- **回程模板**：支持模板化管理与新增服务器自动套用（`apply_to_new`）。

### 3.4 主机防火墙与动态服务防护（Firewall & Protection）
- **静态主机防火墙（`firewall/`）**：
  - Linux 自动识别优先级：`ufw` → `firewalld` → `iptables`（检测到宿主已有规则时优先）→ `nftables`（`table inet liteplus`, priority `-150`）→ `iptables`；Windows 支持 `netsh advfirewall`（中英文输出兼容）。
  - 支持禁 Ping（规则层实现，免 root sysctl）、默认拒绝入站（自动探测并保护 SSH 端口）、扫描并接管宿主机存量规则（`snapshot`/`adopt`）。
  - **防失联看门狗**：每次应用后 6s 内探测面板连通性，断联则自动回滚至修改前快照；支持开机 systemd 持久化（`lite-plus-firewall.service`）与每 3s 规则防篡改自愈。
- **动态防护（`protection/`，Linux nftables 专属）**：
  - 独立表 `table inet liteplus_protection`（hook priority **`-200`**，早于静态防火墙；支持 `ban4`/`ban6` 超时封禁集与 `wl4`/`wl6` 白名单集；放行 `ct direction reply` 同时能掐断已建立的恶意入站连接）。
  - **网络层规则**：按端口配置 SYN 速率限制（`syn_rate`/`syn_burst`）与单 IP 并发 TCP 连接数限制（`conn_limit`），支持 `observe`（仅计数）与 `enforce`（丢包）。
  - **日志层防爆破/防扫路径**：实时解析 `caddy_json`、`nginx_combined`、`nginx_json`、`sshd`（文件 tail 或 `journald`），触发高频请求或敏感路径扫描自动封禁。
  - **跨节点防护组**：同组内任意节点封禁/解封 IP 后，面板自动同步至组内全部节点。

---

## 4. 模块三：成本中心与账单/续费管理

- **高精度财务内核**：所有金额以 `int64` 微元（`1,000,000 = 1.000000`）落库，全程使用 `math/big.Rat` 精确分数运算 + 半入舍入，杜绝浮点误差；支持任意 ISO 4217 货币与旧符号归一化，前端全局切换 `CNY` / `USD` 展示。
- **汇率快照**：每 6 小时从 Frankfurter API 拉取基准 USD 汇率并生成不可变快照，记录鲜度状态（`latest` / `cached` / `expired` / `unavailable`）；服务器每次修改价格/周期均写入不可变 `BillingPriceVersion` 锁定历史汇率。
- **每日计提与不可变总账**：
  - 每日 `00:10 CST` 自动按纳秒占比计提昨日基础月摊费用（幂等 `entry_key`）。
  - 支持手工录入 3 类附加费（`traffic_reset` 流量重置、`ip_change` 换 IP、`one_time` 一次性费用）与非破坏性红冲作废（`VoidEntry` 生成负向 `reversal` 记录）。
- **每 T 流量单价（`PricePerTBCNY`）**：按 `(月均人民币价格 × 1024⁴) / 流量上限字节` 计算并在服务器总览表直接展示。
- **下月/指定月续费账单计算器（`renewal-plan`）**：
  - 支持按自然月顺延 + **月末截断规则**（如 12月29日 → 2月28日 → 3月29日），覆盖当月及未来 12 个月。
  - 默认勾选全部待续费机器，支持前端逐台取消勾选不续费机器（按月持久化在 `localStorage`），实时重算应付总额、原全额、节省金额与各原币种明细。
- **自动续费与到期提醒**：每分钟检查开启 `auto_renewal` 且**当前在线**的到期机器，乐观锁推进到期日并通知；每日 09:00 CST 按提前天数（默认 7 天）汇总推送到期提醒。

---

## 5. 模块四：认证安全、通知引擎、外观主题与系统运维

### 5.1 认证、加密与安全防线
- **四级身份优先级**：Site API Key（`Bearer`，禁止调用敏感账号/2FA/Passkey/备份/HTTPS/Token 查看等接口）→ 管理员 Session Cookie（数据库仅存 `HMAC-SHA256` 哈希，支持滑动续期与闲置自动登出）→ Agent Client Token（支持 `previous_token` 零停机轮换）→ 访客（受 `private_site` 与 `temp_key` 控制）。
- **密码与防爆破**：Argon2id（`m=32MB, t=3, p=1`）+ 全局单槽信号量防低配 VPS 并发哈希 OOM；`(IP, username)` 3 分钟 5 次失败限流。
- **多因素认证与无密码登录**：
  - TOTP 2FA（AES-256-GCM 加密存储 + 单调递增 `two_factor_counter` 防 30s 重放）；
  - 完整 FIDO2 / WebAuthn Passkey（支持可发现登录、多设备管理、敏感操作步进确认、防最后登录方式锁死）；
  - OAuth2 / OIDC：内置 `github`、`generic`、`qq`（支持登录与绑定解绑）；
  - 敏感操作二次验证：查看/轮换节点 Token、关闭 2FA、操作防火墙及联动入站需额外验证密码/2FA/Passkey。
- **独立审计日志**：4 语言结构化事件字典落库 `logs` 表（保留 30 天），支持可选访客审计。

### 5.2 通知引擎与全部 23 个后台任务
- **8 种通知通道**（全走 Happy Eyeballs IPv6 优先 HTTP 客户端）：`telegram`、`email`（SMTP）、`bark`、`webhook`（自定义方法/头/模板）、`serverchan3`、`serverchanturbo`、**`Javascript`（内置 Goja ES6 沙箱，支持 `fetch`/`xhr`，可扩展钉钉/企微/Discord/飞书/Gotify 等任意通道）**、`empty`。
- **精细路由与聚合**：14 种告警事件可独立路由到不同通道；支持全局消息模板与 1–3600s 告警聚合（Digest）防多机同时掉线轰炸；Alert Center 支持统一查看活跃告警并临时/永久静默。
- **23 个定时/常驻后台任务**：包含动态 `ping:<interval>`、`return-route:<id>`、`load-notification:<interval>`、`ping-loss-notification`（15s）、`metrics:compact`（10s 轮转压缩）、`notifier:traffic`（1m）、`notifier:renewal`（1m）、`notifier:expire`（每日 09:00）、`traffic-report-{daily,weekly,monthly}`、`traffic-ledger-maintenance`（1h）、`billing:fx-refresh`（6h）、`billing:accrue`（每日 00:10）、`records:cleanup`（30m）、`nodemgt:cert-renew`（15m）、`nodemgt:geo-sync`（30m）、`exec-event-timeout`（30s）、`nodemgt-dispatch`（15s）、`return-route-rules`（2s/2h）、`theme-auto-update`、`metric-cleanup`、`nodemgt-stats-writer`、`metric-report-batcher`（3s）、`cloudflared` 守护进程。

### 5.3 外观主题、备份恢复、自更新与部署
- **主题与市场**：支持 `managed`（声明式表单配置）、`raw`、`redirect` 三种主题；内置主题市场源管理、GitHub Proxy 下载、Zip 导入与定时自动更新；支持自定义站点名、Favicon、Head/Body HTML、动态 PWA Manifest 与服务端渲染的 `/api/mjpeg_live` 实时状态流。
- **反向代理集成**：内置 HTTPS 监听（支持热重载与复用 Root 证书）+ Cloudflare Tunnel（`cloudflared`）托管启停。
- **两阶段事务备份与恢复**：
  - 导出支持 `full`（全量含 `metrics.db`）与 `config`（纯配置，剔除日志/会话/流水），基于 SQLite 在线快照 API 避免损坏锁；
  - 恢复支持最大 4 GiB 分片上传，重启时执行目录原子交换 + `PRAGMA quick_check` + TOTP 解密校验 + 启动失败自动回滚；升级版本时自动创建 `upgrade-*.zip` 保底备份。
- **部署与自调优**：
  - 面板 `install-lite.sh` 支持 systemd Linux 与 OpenWrt/procd，含独立 `_self-update-helper` 健康探活与自动回滚；
  - Agent `install.sh` 支持 4 大 OS / 多 init 系统，默认创建非 root 用户 `lite-agent` + `CAP_NET_ADMIN/RAW/BIND_SERVICE`，自动执行安全系统调优（journald 50M 限额、≤2G 内存自动建 1G Swap、按内存分档调优 TCP 缓冲与 `fq+bbr`），运行时关闭 THP、动态调节 `GOGC=50` 与低内存 `GOMEMLIMIT`；内建从旧 `komari`/`lite-agent` 自动迁移重定位（`relocate/`）。*(注：Agent 在线自动更新在此 fork 中已写死禁用。)*

---

## 6. 模块五：前端（`Lite-Plus-web`）页面路由与数据层

### 6.1 技术栈与工程结构
- **框架**：React 19.1 + Vite 6.3 + TypeScript 5.8（`strict: true`）+ React Router v7 + MUI Material v9 + Tailwind CSS v4 + Recharts + `@dnd-kit` + `sonner` + `i18next`（4 语言各 4,125 行）。
- **构建产物**：默认 `VITE_SYSTEM_UI_BUILD=1` 输出至 `/system-assets/`（禁用 PWA 以适配 Go `embed.FS`），总包体积约 `5.4 MB`（入口 `entry-index` 764 KB，Recharts 374 KB，单体 `nodemgt/index` 268 KB）。
- **网络与状态层**：无 Redux / Zustand / TanStack Query；使用 11 个 React Context + 模块级单例缓存 + 自定义 `RPC2Client`（WS 优先、断线降级 HTTP POST，15s 心跳），搭配 5s 轮询 `common:getNodesLatestStatus` 刷新实时探针数据。

### 6.2 活跃页面与路由总表

| 侧边栏分组 | 路由 | 页面文件 | 代码行数 | 核心功能摘要 |
|---|---|---|---:|---|
| 安装向导 | `/install` | `pages/install.tsx` | 1,125 | 首次初始化管理员、外部指标库 DSN、备份恢复 |
| 存储迁移 | `/admin/update/storage-v4` | `pages/admin/update_storage_v4.tsx` | 269 | SQLite 指标库升级进度轮询与重试 |
| 仪表盘 | `/admin`, `/admin/dashboard` | `dashboard.tsx` + `DashboardPanels.tsx` | 2,308 | 可拖拽 12 列网格，**17 个可配置模块**（状态/30天流量/存储/成本/资源排行/延迟抖动丢包排行/趋势图/回程/告警/续费日历等） |
| 服务器管理 | `/admin/servers` | `pages/admin/index.tsx` | **4,380** | 拖拽跨页排序、6 大弹窗（一键部署/在线配置推送、编辑、账单、流量校准、轮换 Token、删除） |
| 服务器详情 | `/admin/servers/:uuid` | `NodeDetailPage.tsx` + `NodeUsageStats.tsx` | 2,328 | 概览、内联账单与 3 类附加费录入、实时与历史 Recharts 监控及每日流量柱状图 |
| 成本中心 | `/admin/billing` | `billing.tsx` + `BillingRenewalPlanTab.tsx` | 1,806 | 4 标签（总览/每T单价/趋势、**下月续费计算器**、月度账单、年度账单）+ 明细红冲弹窗 |
| 告警中心 | `/admin/notification/center` | `notification/center.tsx` | 444 | 全类型活跃告警聚合与静默操作 |
| 监控 → Ping | `/admin/ping` | `pingTask*.tsx` | 1,216 | 任务视图（拖拽排序）与服务器绑定视图 |
| 监控 → 回程 | `/admin/return-route` | `returnRoute.tsx` | **3,542** | 5 标签（任务、服务器矩阵、变更记录、模板、规则参考）+ 批量编辑 |
| **节点管理** | `/admin/nodemgt/{10子路由}` | `nodemgt/index.tsx` (+12 文件) | **11,702** | **10 大功能页**：概览、流量统计/域名热力图、入站（5标签表单+Reality探测+虚拟标签）、转发链、出站、路由（规则+路由测试+Geodata源）、用户（4标签+在线IP）、套餐、订阅（列表+CF KV/本地监听+模板）、证书（节点证书+根通配符） |
| 防火墙 | `/admin/remote-management/firewall` | `firewall.tsx` + `protection/*` | 3,416 | 二次鉴权门禁；静态规则快照/接管/编辑 + 动态防护（策略/日志源/封禁记录/白名单/同步组/预检） |
| 通知配置 | `/admin/settings/notification`, `/admin/notification/{offline,load,traffic-report,ping-loss,general}` | 6 个页面 | 4,902 | 通道管理、离线/负载/流量报表/丢包延迟/通用提醒配置 |
| 外观主题 | `/admin/settings/theme`, `/admin/market/themes`, `/admin/theme_{managed,raw}` | 4 个页面 | 2,190 | 主题启停/导入/自动更新、托管表单/源码配置、主题市场 |
| 系统设置 | `/admin/settings/{site,dashboard,reverse-proxy,metrics,account-security,general}` | 6 个页面 (+2 嵌入) | 7,758 | 站点/备份恢复、仪表盘编排、HTTPS & Cloudflared、数据留存/迁移/VACUUM、账号安全（2FA/Passkey/OAuth/API Key/会话）、通用/GeoIP |
| 审计日志 | `/admin/logs` | `log.tsx` | 434 | 分页筛选审计流水 |
| **已禁用死路由** | `/terminal`, `/admin/exec`, `.../schedules`, `.../mcp`, `.../xtermjs` | 5 组文件 | **12,237** | **全部重定向回 `/admin`，但源码与 `@xterm/*` 依赖仍未清理** |

---

## 7. 数据库与存储架构全表清单

### 7.1 主库（SQLite `./data/lite.db`，当前强绑定 `mattn/go-sqlite3` CGO + `MaxOpenConns(1)`）

| 领域 | 表名清单 | 说明 |
|---|---|---|
| **系统与认证** | `configs`, `users`, `passkey_credentials`, `sessions`, `logs`, `oidc_providers`, `message_sender_providers`, `theme_configurations` | 全局 KV、管理员、Passkey、会话、审计、第三方提供方 |
| **服务器与探针** | `clients`, `client_deployment_profiles`, `ping_tasks`, `traffic_daily_ledgers`, `traffic_cycle_first_days`, `traffic_calibration_adjustments`, `metric_cleanup_jobs` | 节点元信息、配置下发、Ping 任务、日流量账本、校准、异步清理 outbox |
| **告警与通知** | `offline_notifications`, `load_notifications`, `load_notification_states`, `alert_silences`, `traffic_report_notifications`, `ping_loss_notifications` | 离线/负载/静默/报表/丢包延迟状态 |
| **回程监测** | `return_route_tasks`, `return_route_templates`, `return_route_statuses`, `return_route_events`, `return_route_probe_samples`, `return_route_reachability_statuses` | 回程探测、模板、状态、90d 事件、24h 样本、被墙判定 |
| **成本中心** | `billing_price_versions`, `billing_fx_snapshots`, `billing_entries` | 不可变价格版本、汇率快照、微元财务流水 |
| **防火墙与防护** | `client_firewall_intents`, `client_protection_configs`, `protection_groups`, `protection_group_members`, `protection_group_leaves`, `protection_bans`, `protection_revokes`, `protection_upgrade_ops` | 静态规则意图、动态防护配置与跨节点同步组 |
| **代理节点管理** | `nodemgt_inbounds`, `nodemgt_outbounds`, `nodemgt_routes`, `nodemgt_forward_chains`, `nodemgt_forward_landings`, `nodemgt_forward_links`, `nodemgt_users`, `nodemgt_credentials`, `nodemgt_grants`, `nodemgt_plans`, `nodemgt_assignments`, `nodemgt_quota_ledger`, `nodemgt_user_ips`, `nodemgt_subscriptions`, `nodemgt_subscription_templates`, `nodemgt_certificates`, `nodemgt_root_certificates`, `nodemgt_control_commands`, `nodemgt_node_profiles`, `nodemgt_user_extra_links`, `nodemgt_inbound_stats_daily`, `nodemgt_user_domain_stats` | 核心代理管理全套表；另有已废弃未写的死表 `nodemgt_domain_stats_daily` |
| **历史废弃死表** | `clipboards`, `tasks`, `task_results`, `scheduled_execs`, `scheduled_exec_runs`, `mcp_leases`, `mcp_tokens`, `mcp_clients`, `mcp_authorization_requests`, `mcp_operations` | **10 张残余表**：功能已下线但仍在 `AutoMigrate` |

### 7.2 指标库（`metrics.db` SQLite V4–V9 / MySQL / PostgreSQL）
- **SQLite V9 自研压缩块引擎**：`metric_definitions`, `metric_series`, `metric_point_values`（5m 热缓冲）, `metric_point_blocks`（CRC32 + raw-deflate 压缩块）, `metric_rollup_values`（30m 热缓冲）, `metric_rollup_blocks`（含 t-digest 分位数）, `metric_watermarks`（V8 起 `ping_loss` 合并为 `ping_latency` 虚拟序列）。
- **MySQL / PostgreSQL**：`metric_definitions`, `metric_points`, `metric_rollups`, `metric_watermarks`（支持通过 UI 在 SQLite 与外部库间在线迁移）。

---

## 8. 全栈技术债、确认 Bug 与重构痛点汇总

### 8.1 后端（`Lite-Plus`）痛点与 Bug
1. **严重巨型单文件耦合**：`admin.nodemgt.go`（2,776 行）、`nodemgt/store/store.go`（2,352 行）、`chain.go`（1,866 行）、`sub/sub.go`（942 行）将十余个子域混杂在一起。
2. **JSON 字段存关联导致全表扫描**：`node_uuids`、`inbound_ids`、`cert_id`、`chain_id`、`outbound_id` 全塞在 `SettingsJSON`/`RuleJSON` 中，每次查询/删改被迫全表扫描反序列化；`nodemgtSubPreview` 查单条订阅竟调用 `ListSubscriptions()` 解密全表 Token；`nodemgtTemplatePreview` 绕过解密读出密文 Token。
3. **删除节点时虚拟授权泄漏 Bug**：`store/delete_node.go:46` 仅按基础 `inboundIDs` 删 `grants`，**漏删 `<id>#<tag>` 虚拟授权**，且 `usersGrantedElsewhere` 同样忽略 `#tag`；同时漏清理统计表。
4. **安全与鉴权不一致**：
   - `denyAPIKey` 仅拦了部分 `nodemgt` RPC，漏拦 `route.*`/`chain.*`/`user.*`/`plan.*`/`template.*`/`stats.*`/`node.*`；
   - `inboundViewWithLinked`（`admin.nodemgt.go:760`）与 `outboundView`（`L931`）直接明文回传 `ss_password` / `accounts[].pass` / 出站 `password`；
   - 存在**两套独立密钥文件**（`lite-instance.key` 与 `secret.key`）。
5. **校验缺失与功能半成品**：
   - `NormalizeVirtualTag` 仅限 ASCII 且非法值静默丢弃；
   - `inboundUpsert` 未校验 `protocol`/`core` 白名单，且漏存 `socks` 的 `accounts`；
   - `nodemgt.diag.status` 硬编码写死 `xray_version` / `singbox_version` 而非读 Agent 真实上报；
   - `Plan.SharedPool`（共享流量池）、`Profile-Update-Interval` 响应头、订阅 `upload/download` 拆分、CF KV 的 Surge/Loon 输出均未完成；
   - 时区混用（分享页硬编码 `CST`、统计用 `time.Local`、存储用 `UTC`）；
   - `CGO_ENABLED=1` 强依赖 `mattn/go-sqlite3`，交叉编译必须引入 Zig。

### 8.2 探针（`Lite-Plus-agent`）与 `geo-rules` 痛点与 Bug
1. **确认 Bug — `server/reporter.go:264-278` 错误分支错位**：`nodemgt.control` 在运行时未就绪时未调用 `forgetV2Event` 导致事件被永久去重丢弃；而对应的 `forgetV2Event` 日志却误放在 `nodemgt.reality.probe` 分支里。
2. **确认 Bug — CI 失效与仓库名残留**：`.github/workflows/follow-lite-agent.yml:138` 仍测试已删除的 `./terminal/`；`migrate.sh` 与 `build_all.sh` 残留旧仓库名 `nuomiiiii/Lite-Plus-agent`。
3. **高危维护债 — `xray_iplimit.go` 使用 `reflect` + `unsafe.Pointer` 改写 Xray 内部未导出字段**：升级 `xray-core` 极易静默失效，且关闭零拷贝 `splice(2)` 拉高 CPU/内存。
4. **数据面架构分裂 — `policy_front.go`（2,732 行）巨无霸 + sing-box 双重回环**：sing-box 同时维护 `policy_front`、`SOCKS5 policyExit`（造成 $O(U \times O)$ 规则膨胀与二次回环拷贝）和 `Router.Tracker` 三套计费架构，亟需统一为单层零拷贝/最小拷贝架构。
5. **热重载短板**：sing-box 的核心 TLS 协议（Reality/Hy2/TUIC/AnyTLS/Trojan/SS）与含 `virtual_tags` 的 Xray 入站，每次增删改用户都会触发**全量重启断连**。
6. **磁盘写放大与进程开销**：
   - `firewall/protection_log.go:257` 只要日志文件有新行，**每秒**全量重写一次 `protection-state.json`；
   - `firewall/watch.go` 每 **3 秒** fork 一次 `nft`/`iptables` 子进程，且动态防护每次计数采样也 shell 调 `nft`（明明 `go.mod` 里已有 netlink `nftables` 库）；
   - `net_static.json` 硬编码相对路径 `./net_static.json`，与 `AGENT_DATA_DIR` 不一致。
7. **跨仓逻辑复制漂移**：`virtual.go`（凭证派生/标签校验）、`ss.go`（SS2022 密钥）、`geo_rules.go` 在面板与 Agent 间完全复制粘贴。
8. **Geodata 健壮性与版本漂移**：Agent `geostore.go` 下载无重试/退避，单次网络抖动导致整次 `applyConfig` 失败；`geo-rules` CI 用 `sing-box 1.12.22` 编译 `.srs`，落后于 Agent 内嵌的 `v1.14.3`。
9. **冗余依赖膨胀二进制**：内嵌双内核 + 死代码 `update/update.go`（引入 `go-github-selfupdate` / `go-github`）+ `sing-tun`/gVisor/`cronet-go`/gRPC 等冗余依赖。

### 8.3 前端（`Lite-Plus-web`）痛点与 Bug
1. **极端巨型组件**：`nodemgt/index.tsx` **7,861 行**（50+ state、10 路由、13 弹窗全塞一个组件）、`admin/index.tsx` **4,380 行**、`returnRoute.tsx` **3,542 行**、`global.css` **3,304 行**、`account-security.tsx` **2,600 行**。
2. **12,237 行不可达死代码 + 未使用依赖**：`terminal/*`、`mcp.tsx`、`schedules.tsx`、`exec.tsx`、`xtermjs.tsx` 均已重定向禁用，却保留在源码中，`@xterm/*` 仍在 `package.json` 依赖中，`routes.ts` 甚至仍预加载 `xtermjs.tsx`。
3. **表单校验与类型安全薄弱**：全仓 **212 处 `any`**（其中 117 处在 `nodemgt`），表单状态压平为 `Record<string, string>`（用 `"true"`/`"false"` 和 JSON 字符串拼接）；`virtual_tags`、`max_conns_per_ip`、`anytls_keepalive` 均缺乏前端校验与报错提示。
4. **i18n 严重割裂**：新开发的 `nodemgt` 流量统计、域名热力图、Reality 探测、CF KV、路由测试、Geodata 管理大量硬编码中文，完全绕过 `i18next`。
5. **UI 组件体系分裂**：同时混用 MUI `<Tabs>` 与仿 Radix `<Tabs.Root>`（靠 `MutationObserver` 同步指示条），`nodemgt/index.tsx` 又自造了一套 600 行的独立表单/表格组件，`MetricCard` 在 3 处复制粘贴。
6. **零组件/交互测试**：108 个测试全是纯函数单测，无 Vitest/Testing Library/Playwright，核心页面与表单提交 0% 覆盖。

---

## 9. 全项目重构任务清单（分阶段 Checklist）

> **重构策略建议**：采用**「先定契约与数据边界 → 清理死代码与统一共享包 → 分域逐块替换 → 双跑验证」**的渐进式重构路线，避免“大爆炸重写”导致线上代理服务中断。

---

### Phase 0：架构顶层决策与共享契约设计（必须先敲定）

- [ ] **0.1 明确重构后的产品范围与边界**
  - [ ] 决定是否保留“VPS 探针 + 成本中心 + 回程监测 + 代理管理”一体化架构，还是拆分为解耦的模块化单体（Modular Monolith）或独立插件模块。
  - [ ] 决定是否新增**终端代理用户门户**（独立登录查流量/改节点/看订阅）或保持当前“单管理员 + 分享页”形态。
  - [ ] 决定服务端代理内核策略：**继续双内核（`sing-box` + `xray`）**，还是**收敛为单一 `sing-box` 内核**（可减少约一半 Agent 体积与内存，并彻底消除 `xray` 的 `reflect+unsafe` 补丁与 SS2022 CLOSE-WAIT 绕路，需评估是否强依赖 `xhttp`/SplitHTTP）。
  - [ ] 决定主库选型：切换纯 Go SQLite（`modernc.org/sqlite` 去 CGO）或原生支持 PostgreSQL + SQLite 双引擎。
- [ ] **0.2 建立跨仓共享契约包（推荐 Go Workspace / Monorepo 或独立 `shared` module）**
  - [ ] 抽离 `pkg/protocol`：Panel ↔ Agent JSON-RPC 2.0 全部请求/响应/事件结构体（彻底删除废弃的 `exec`/`mcp`/`remote` 协议常量）。
  - [ ] 抽离 `pkg/proxycore`：统一 `virtual.go`（虚拟入站标签校验、HMAC 密码/UUIDv5 派生）、`ss.go`（SS-2022 密钥派生）、`georules.go`（规则前缀解析）、协议/内核/传输枚举白名单，**彻底消灭面板与 Agent 间的复制粘贴漂移**。
  - [ ] 用 OpenAPI 3.1 或 TypeScript Codegen（如 `oapi-codegen` / `ts-to-zod` / ConnectRPC）从 Go 契约自动生成前端类型，消除手写 `any`。

---

### Phase 1：存储层重构与历史债务清理（奠基阶段）

- [ ] **1.1 清理全部废弃模块与死代码**
  - [ ] 后端：移除 10 张废弃表（`clipboards`, `tasks`, `task_results`, `scheduled_execs`, `scheduled_exec_runs`, `mcp_*`）与 1 张废弃统计表（`nodemgt_domain_stats_daily`）及对应 Model/Migration（提供安全降级迁移脚本）。
  - [ ] Agent：删除死代码 `update/update.go`（及 `go-github-selfupdate` 依赖）、`monitoring/unit/net.go` 中的 `Vnstat*` 死结构体、`protocol/v2` 废弃常量；修复 `.github/workflows/follow-lite-agent.yml` 测试命令与 `migrate.sh`/`build_all.sh` 仓库名。
  - [ ] 前端：彻底删除 12,237 行不可达死页面（`terminal/*`, `mcp.tsx`, `schedules.tsx`, `exec*.tsx`, `xtermjs.tsx`）、2 个废弃 Context、移除 `@xterm/*` 依赖及 `routes.ts` 里的 dead preloader。
- [ ] **1.2 关系型数据模型规范化（消除 JSON 关联全表扫描）**
  - [ ] 为 `nodemgt` 建立显式关联表，替换 `SettingsJSON`/`RuleJSON` 中的隐式外键：
    - `nodemgt_inbound_virtual_tags`（或规范 JSON + 显式索引）
    - `nodemgt_outbound_nodes (outbound_id, node_uuid)`
    - `nodemgt_route_nodes (route_id, node_uuid)` & `nodemgt_route_inbounds (route_id, inbound_id)`
    - `nodemgt_inbounds.cert_id` 提升为独立外键列
  - [ ] 修复 `DeleteNode` 与 `DeleteInbound` 的级联清理（包含 `<id>#<tag>` 虚拟授权与对应统计记录）。
  - [ ] 统一全库时间标准为 **UTC 存储 + 展示/报表层显式时区转换**（修复分享页硬编码 CST 与统计 `time.Local` 混用）。
- [ ] **1.3 安全与密钥体系收敛**
  - [ ] 合并 `lite-instance.key` 与 `secret.key` 为**单一主密钥 + HKDF 分用途子密钥**（分别派生 Session HMAC、TOTP 加密、代理凭证加密、Cloudflared Token 加密）。
  - [ ] 统一所有管理接口的 `APIKey` 权限策略（修复 `route.*`/`user.*`/`chain.*` 等遗漏 `denyAPIKey` 的缺口），支持按 Scope 细粒度签发 API Key。
  - [ ] 修复接口回传明文凭证问题（`ss_password`、`accounts[].pass`、出站 `password` 一律脱敏占位符或按需显式二次验证查看）。

---

### Phase 2：Agent 代理数据面与运行时重构（高收益核心）

- [ ] **2.1 立即修复现有线上 Bug**
  - [ ] 修复 `server/reporter.go:264-278` 中 `nodemgt.control` 未就绪时漏调 `forgetV2Event` 的错位分支。
  - [ ] 统一 Agent 状态文件路径全部归口 `AGENT_DATA_DIR`（修复 `net_static.json` 硬编码 `./net_static.json` 与 `nodemgt` 依赖 `--config` 目录的问题）。
  - [ ] 修复 `firewall/protection_log.go` 每秒全量重写 `protection-state.json` 的磁盘写放大（改为内存脏标记 + 30s 定时刷盘 + 退出刷盘）。
- [ ] **2.2 重构代理流量拦截与计费数据面**
  - [ ] **统一 sing-box 拦截层**：废除 `policyExit` 回环 SOCKS5 桥接（消除 $O(U \times O)$ 规则膨胀与二次回环拷贝），将 VLESS Reality/Vision/AnyTLS 与 Hy2/TUIC/SS/Trojan 全部收敛至基于 `Router.Tracker` 的统一单层拦截（IP 限制 + 限速 + 配额 + 域名统计），拆分并大幅瘦身 2,732 行的 `policy_front.go`。
  - [ ] **消除 Xray `reflect + unsafe.Pointer` 侵入补丁**（若保留 Xray）：改为显式接口封装或通过 Xray 官方 API/最小受控包装层，恢复 TCP 零拷贝 `splice(2)`；若收敛为纯 `sing-box` 则直接移除 Xray 依赖与 SS2022 CLOSE-WAIT 绕路。
  - [ ] **解决热重载断连问题**：实现用户变更时的增量更新策略（评估 sing-box 动态用户管理接口或独立鉴权钩子，避免单个用户续费/改配额导致整台节点所有在线连接被掐断，尤其是 AnyTLS 与带 `virtual_tags` 的入站）。
  - [ ] **真实内核版本上报**：Agent 在 `agent.basicInfo` 上报真实编译的 `sing-box` / `xray` 版本号，面板不再硬编码。
- [ ] **2.3 防火墙与动态防护现代化**
  - [ ] 使用纯 Go Netlink（如 `google/nftables` / `sagernet/nftables`）替换每 3 秒 `exec.Command("nft")` 轮询与每 15 秒计数采样，大幅降低低配 VPS CPU 唤醒与 fork 开销。
  - [ ] 落地机/中转机智能防护默认策略：当入站配置了 `firewall_allow_nodes`（仅对白名单中转机开放的落地端口）时，默认 `max_conns_per_ip = 0`（或自动将 `firewall_allow_nodes` 的 IP 写入 `liteplus_protection` 的 `@wl4`/`@wl6` 白名单！），**彻底杜绝本次 `resiux` 落地被 50 并发限流拦死的事故重演**。
- [ ] **2.4 Geodata 下载健壮性**
  - [ ] 为 `nodemgt/geostore` 增加指数退避重试（3 次）+ 镜像回退 + 下载失败不破坏当前运行配置。
  - [ ] Agent 依赖瘦身：剔除未使用的 `sing-tun`/gVisor/`cronet-go`/gRPC/selfupdate 等大体积依赖，降低静态二进制体积与常驻 RSS。

---

### Phase 3：控制面 NodeMgt 业务域重构

- [ ] **3.1 领域拆分（消灭 2,000+ 行巨型文件）**
  - [ ] 将 `web/rpc/jsonrpc/admin.nodemgt.go`（2,776 行）与 `nodemgt/store/store.go`（2,352 行）按领域拆分为独立 Service / Repository / Handler：
    - `inbound`（入站与虚拟入站）
    - `outbound`（出站与多节点部署）
    - `chain`（中转转发链与 HA）
    - `route`（路由规则、路由测试、Geodata 同步）
    - `user`（用户、凭证、授权、在线 IP、套餐、配额账本）
    - `subscription`（订阅、模板、分享页、CF KV）
    - `cert`（节点证书与根通配符证书）
    - `stats`（多维流量与域名统计）
- [ ] **3.2 入站与虚拟入站能力升级**
  - [ ] 明确虚拟入站标签规范：支持 **Unicode/中文标签**（或提供「英文 ID + 中文显示别名」双字段），**非法标签必须返回明确校验错误而非静默丢弃**。
  - [ ] 补全入站协议校验白名单；修复 `socks` 入站无法保存 `accounts` 的 Bug；按需评估新增 `WireGuard` 出站/入站支持。
  - [ ] 补全服务端 **DNS 配置与分流策略**（上游 DoH/DoT/DoQ、国内/国外分流、出站 IP 策略可视化配置）。
  - [ ] 路由规则按需增加 `user` 维度匹配；路由测试器补齐 `source` 规则评估，并支持可选在**目标 Agent 节点本机**执行 DNS 解析与路由模拟。
- [ ] **3.3 用户、配额与统计增强**
  - [ ] 按需补齐 `SharedPool`（共享流量池）计费，或若不需要则直接删除相关废弃字段。
  - [ ] `NodeUser` 拆分记录 `used_up_bytes` / `used_down_bytes`，让订阅头 `Subscription-Userinfo` 展示真实上传/下载量。
  - [ ] 补全审计日志缺失键（`stats.config.set`、`sub.cfkv.sync` 等）。

---

### Phase 4：订阅引擎与 `geo-rules` 升级

- [ ] **4.1 统一单一订阅渲染管线**
  - [ ] 废弃旧版手写 `nodemgt/sub/sub.go` 渲染分支（修复其 `xhttp` 误降级、`extra` 丢失、`AnyTLSKeepalive` 仅在 V2Ray 生效等分裂问题），全格式统一走 `subtpl` 管线。
  - [ ] 补齐响应头 `Profile-Update-Interval`（可配置自动更新小时数）。
  - [ ] 修复 `nodemgtSubPreview` 全表解密查询与 `nodemgtTemplatePreview` 读未解密 Token 的 Bug。
- [ ] **4.2 完善 Cloudflare KV 边缘分发**
  - [ ] 在 `cfKVSnapshot` 中补齐多目标输出（新增 `surge`、`surge-mac`、`loon`、`stash` 或改为按需启用目标列表），让 CF Pages 边缘订阅与面板原生订阅 100% 能力对齐。
  - [ ] 模板引擎内置可选的**开箱即用规则模板预设**（如：国内直连 / AI / 流媒体 / 币圈含非美国节点过滤 / 广告拦截），减少手工维护成本。
- [ ] **4.3 `geo-rules` 同步升级**
  - [ ] 将 `geo-rules/.github/workflows/build-geo.yml` 中的 `SING_BOX_VERSION` 从 `1.12.22` 升级对齐至与 Agent 一致的 `1.14.x`，消除 `.srs` 编译版本漂移风险。

---

### Phase 5：运维监控、成本中心与平台基础设施重构

- [ ] **5.1 解除全局单例强耦合（依赖注入化）**
  - [ ] 改造 `dbcore`、`metricstore`、`agent_runtime`、`pkg/config`、`httpsserver.Default` 等全局包变量，改为由 `App` 容器显式构造并注入接口，提升可测试性与模块隔离度。
- [ ] **5.2 监控、回程与成本中心打磨**
  - [ ] 后端 API 风格统一：厘清 REST 与 JSON-RPC 2.0 的职责边界（建议统一采用单一规范 API 层，避免同一功能同时维护 REST 包装和 RPC 方法）。
  - [ ] 成本中心：评估将“下月续费剔除选择”从前端 `localStorage` 迁移至后端数据库持久化，实现跨设备同步；补齐单服务器按自然月/固定天数计费模式切换与账单 CSV 导出。
  - [ ] 探针运维：评估按需补充节点 IP/流媒体解锁检测、一键测速等独立插件任务。

---

### Phase 6：前端（`Lite-Plus-web`）彻底模块化与工程化

- [ ] **6.1 拆解巨型页面组件**
  - [ ] 将 `src/pages/admin/nodemgt/index.tsx`（**7,861 行**）拆分为 10 个路由级目录模块（`overview/`, `stats/`, `inbounds/`, `forwarding/`, `outbounds/`, `routes/`, `users/`, `plans/`, `subscriptions/`, `certificates/`），每个子页面独立按需懒加载。
  - [ ] 拆分 `src/pages/admin/index.tsx`（4,380 行，将 1,370 行的 `GenerateCommandButton` 等 6 个弹窗独立抽离）、`returnRoute.tsx`（3,542 行）、`account-security.tsx`（2,600 行）、`firewall.tsx`（1,926 行）、`ping_loss.tsx`（1,736 行）。
- [ ] **6.2 状态管理、表单校验与类型安全重构**
  - [ ] 引入 **TanStack Query** 替代手写 11 个 Context + 分散的 `prefetch.ts` / `billing.ts` 单例缓存与原始 `fetch`，统一缓存失效、轮询与错误重试。
  - [ ] 引入 **React Hook Form + Zod** 替代 `FormMap (Record<string, string>)` 字符串拼接表单，为 `virtual_tags`、`max_conns_per_ip`、`anytls_keepalive`、端口、CIDR、域名等提供即时字段级校验与清晰错误反馈。
  - [ ] 开启 ESLint `@typescript-eslint/no-explicit-any: "error"`，清零全仓 **212 处 `any`**，用后端自动生成的强类型接口替代 `[key: string]: any`。
- [ ] **6.3 UI 组件体系与国际化统一**
  - [ ] 统一组件库：彻底淘汰仿 Radix 的 `<Tabs.Root>` 与 `AdminShell` 里的 `MutationObserver` DOM hack，全站统一 MUI v9 组件与主题 Token；删除 `nodemgt/index.tsx` 里自造的 600 行重复表单/表格组件与 3 处重复的 `MetricCard`；精简 3,304 行 `global.css`。
  - [ ] **补齐 i18n**：提取 `TrafficStatsPanel`、`RealityProbeBox`、CF KV、Route Tester、Geodata 等模块中所有硬编码中文到 4 份 locale JSON，并加入 CI 校验禁止硬编码中文文案。
- [ ] **6.4 测试体系建设与包体优化**
  - [ ] 引入 **Vitest + React Testing Library** 覆盖核心表单（入站/虚拟标签/路由/续费计算器）与关键状态流，引入 **Playwright** 建立冒烟 E2E 测试（登录、节点 CRUD、订阅预览、账单计算）。
  - [ ] 配置 Vite `manualChunks`（分离 MUI / Recharts / 公共基础库）将主入口 chunk 从 `764 KB` 降至 `< 300 KB`。

---

## 附录：快速优先级建议（如果你分批推进重构）

| 优先级 | 事项 | 收益 |
|---|---|---|
| **P0（立刻止血）** | 1. 落地机开启 `firewall_allow_nodes` 时自动白名单跳过单 IP 限流（防再次打死落地）；<br>2. 修复 `reporter.go` 错误分支错位与 `protection-state.json` 每秒重写磁盘；<br>3. 修复 `DeleteNode` 虚拟授权泄漏与 `denyAPIKey` 缺口；<br>4. 虚拟标签校验报错 + 支持中文/别名。 | 消除线上稳定性与安全隐患，改动小、见效快 |
| **P1（架构止痛）** | 1. 清理 10 张死表 + 1.2 万行前端死代码；<br>2. 抽离面板与 Agent 共享包（`virtual`/`ss`/`protocol`）；<br>3. 拆分 `nodemgt/index.tsx`（7861 行）与 `admin.nodemgt.go`（2776 行）；<br>4. 关系字段从 JSON 抽回正规外键表。 | 让代码恢复可维护性，为后续重构扫清障碍 |
| **P2（核心重构）** | 1. Agent 统一代理数据面（废除 sing-box 双重回环 SOCKS 桥 + 干掉 Xray `unsafe` 补丁或收敛单内核）；<br>2. 防火墙/防护切纯 Go Netlink；<br>3. 统一单一订阅渲染管线 + CF KV 全目标补齐；<br>4. 前端引入 TanStack Query + RHF/Zod + 清零 `any`。 | 质的飞跃：性能、内存、热重载与开发体验全面升级 |
