# Lite-Plus Next 核心功能与架构最终定稿规格书（v2.0 Clean Spec）

> **更新时间**：2026-12-21  
> **文档定位**：本规格书是全新重写项目（Go 全栈后端 + 非 root 双内核 Agent + React 19 前端 + Cloudflare Pages 边缘端 + `geo-rules`）的**唯一权威产品与技术规格（PRD / Tech Spec）**，已完成前后逻辑一致性审查与所有核心边界定稿，可直接指导 Milestone 1～7 开发实施。
>
> *(注：若需查阅旧代码仓的存量代码债映射，可参考同目录下的 [PANEL_FEATURES_AND_REFACTOR_CHECKLIST.md](file:///Users/xiaoyong/IdeaProjects/managevps/PANEL_FEATURES_AND_REFACTOR_CHECKLIST.md)。)*

---

## 目录

1. [系统定位、核心边界与 Agent 通信协议](#1-系统定位核心边界与-agent-通信协议)
2. [模块一：代理节点管理（NodeMgt）详尽规格](#2-模块一代理节点管理nodemgt详尽规格)
   - [2.1 服务端内核与协议/传输/安全全矩阵](#21-服务端内核与协议传输安全全矩阵)
   - [2.2 入站 ↔ 防火墙联动 & 单 IP 并发限流（核心联动详解）](#22-入站--防火墙联动--单-ip-并发限流核心联动详解)
   - [2.3 虚拟入站（Virtual Inbounds，支持中文 · 权密分离）](#23-虚拟入站virtual-inbounds支持中文--权密分离)
   - [2.4 证书管理（ACME / Root 通配符 / 本地文件）](#24-证书管理acme--root-通配符--本地文件)
   - [2.5 简洁出站、多节点出站与路由指定落地](#25-简洁出站多节点出站与路由指定落地)
   - [2.6 「路由与规则」三标签页：路由规则、GeoData 规则源与命中测试](#26-路由与规则三标签页路由规则geodata-规则源与命中测试)
   - [2.7 用户、凭证、直接配额上限、限速、在线 IP 与多维流量统计](#27-用户凭证直接配额上限限速在线-ip-与多维流量统计)
   - [2.8 零模板统一订阅引擎、外部链接聚合与 CF 端一键多客户端分发](#28-零模板统一订阅引擎外部链接聚合与-cf-端一键多客户端分发)
3. [模块二：主机防火墙与动态服务防护详尽规格](#3-模块二主机防火墙与动态服务防护详尽规格)
4. [模块三：VPS 探针监控、流量账本、Ping 与回程/被墙监测](#4-模块三vps-探针监控流量账本ping-与回程被墙监测)
5. [模块四：成本中心与账单/续费管理详尽规格](#5-模块四成本中心与账单续费管理详尽规格)
6. [模块五：认证安全、通知引擎、仪表盘、主题、反代与备份恢复](#6-模块五认证安全通知引擎仪表盘主题反代与备份恢复)
7. [模块六：重写新增核心功能详尽规格（AI / 出站测速 / CF 探针 / SSH / 自动化建站与安全沙箱）](#7-模块六重写新增核心功能详尽规格ai--出站测速--cf-探针--ssh--自动化建站与安全沙箱)
   - [7.1 AI 原生控制接口（核心 API + 专用 CLI + 精简 MCP）](#71-ai-原生控制接口核心-api--专用-cli--精简-mcp)
   - [7.2 出站延迟与端到端协议连通性探测](#72-出站延迟与端到端协议连通性探测)
   - [7.3 公开探针状态页推送至 Cloudflare KV + CF Pages](#73-公开探针状态页推送至-cloudflare-kv--cf-pages)
   - [7.4 SSH 端口默认白名单与 CF KV + 2FA 临时开门开关](#74-ssh-端口默认白名单与-cf-kv--2fa-临时开门开关)
   - [7.5 CF DNS/DDNS 自动化、自动证书与独立伪装站管理](#75-cf-dnsddns-自动化自动证书与独立伪装站管理)
   - [7.6 Agent 非 root 最小权限与 systemd 沙箱规范](#76-agent-非-root-最小权限与-systemd-沙箱规范)
   - [7.7 权密分离凭证模型与旧订阅链接无缝迁移（定稿）](#77-权密分离凭证模型与旧订阅链接无缝迁移定稿)
8. [全部重写任务清单（Greenfield 模块化实施 Checklist）](#8-全部重写任务清单greenfield-模块化实施-checklist)
9. [附录 A：线上实战运维基线（伪装站防慢连接 / 主控三端口隔离 / 系统与内核调优）](#9-附录-a线上实战运维基线伪装站防慢连接--主控三端口隔离--系统与内核调优)

---

## 1. 系统定位、核心边界与 Agent 通信协议

### 1.1 系统角色划分
- **控制面面板（Panel）**：私密单管理员控制面，负责节点实时监控与详情展示、代理配置编排与 WebSocket 下发、零模板订阅渲染（支持本机 URL 直出或 CF KV 分发）、告警与回程/被墙判定、主机防火墙与防护组编排、成本中心账本，以及 AI CLI/MCP 统一控制入口。
- **被控节点探针（Agent）**：单静态二进制部署在每台 VPS（非 root `lite-agent` 沙箱），内置**双代理内核（`sing-box` + `xray-core`）**、内置轻量双回环伪装 Web Server（`127.0.0.1:8443` HTTPS + `127.0.0.1:8080` 明文 HTTP）、系统探针采集、Ping/ICMP Traceroute/REALITY/出站 204 探测、主机防火墙与 nftables 动态防护执行器。
- **管理端前端（Admin SPA）**：单管理员操作界面（嵌入主控面板），完整查看服务器实时信息与管理所有业务域。
- **Cloudflare 边缘公开端（CF Pages + Functions + CF KV）**：承载脱敏公开探针大屏（**兼容原有 `Lite-Theme` 等公开主题包只读 API 契约**）、可选的边缘订阅分发（单链接一键返回多客户端），以及隐藏路径的 2FA SSH 临时敲门服务端校验。
- **规则源编译器（`geo-rules`）**：独立 GitHub 仓库与每日 CI，统一编译 Xray `.dat`、sing-box `.srs`、MaxMind `Country.mmdb` 与 Shadowrocket `.list`/`.txt`/`.conf`。

### 1.2 服务端内核 vs 客户端目标边界
- **服务端实际运行内核**：仅 **`xray`**（`v26.6.27`）与 **`sing-box`**（`v1.14.3`）。
- **订阅客户端输出目标**：`mihomo`（Clash Meta）、`clash`、`stash`、`loon`、`surge`、`surge-mac`、`sing-box`、`v2ray`（含 Shadowrocket / v2rayN / v2rayNG / Hiddify 等）。**Mihomo 不是服务端内核，仅是客户端订阅格式。**

### 1.3 通信架构定稿（Panel ↔ Agent WebSocket 长连接 + Panel ↔ CF 边缘同步）

重写版彻底告别旧版的定时 HTTP 轮询与事件捎带，按两端特性采用**两段式通信架构**：

| 通信链路 | 传输协议与方向 | 响应延迟 | 适用业务 |
|---|---|---|---|
| **主控面板 ↔ VPS 探针 Agent** | **Agent 主动外连主控的单条多路复用 `WSS`（WebSocket over TLS）双向长连接**（`wss://<panel>/api/agent/ws`） | **毫秒级（1 个 RTT，约 50～200ms）** | 系统指标上报、15s 代理流量/域名/在线 IP 上报、公网 IP 变更秒报、配置下发、防火墙/SSH 临时放行、出站 204 测速、REALITY 偷域名探测、回程/Ping 任务、即时踢线与配额同步 |
| **主控面板 ↔ Cloudflare KV / Pages** | **主控主动发起无状态 HTTPS REST API 推送与定时轮询** | 配置/改密 **2s 防抖即推**；用量 10MB/60m 节流；探针 3m 节流 | 订阅快照 `sub:<token>` 增量推送、公开探针墙 `probe:live/history/meta` 节流推送（默认 3 分钟）、SSH 2FA 敲门队列 `ssh:cmd_queue` 轮询消费（每 10～15 秒） |

#### A. Panel ↔ Agent WebSocket 长连接核心规范
- **鉴权与穿透**：Agent 主动发起出站 `WSS` 连接（`Authorization: Bearer <client_token>`，支持 24h Token 宽限轮换及可选 Cloudflare Access 头 `CF-Access-Client-Id`/`Secret`），VPS 无需开放任何管理端口，天然穿透家宽/动态 IP NAT。
- **统一帧信封与多路复用**：单连接复用全业务消息，帧格式 `{ "type": "...", "request_id": "...", "seq": 123, "ts": 1734690000, "payload": {...} }`：
  - **上行异步事件流（Agent → Panel）**：
    - `metrics.system`：系统指标心跳（按自适应频率：后台活跃 `fast` 1～3s / 空闲 `idle` 10～15s）；
    - `metrics.usage`：每 15s 上报代理流量账本（带 `batch_id`）、Top-30 根域名统计与活跃公网 IP，主控入库去重后回 `ack(batch_id)`；断网期间 Agent 暂存本地 `pending-usage.json`，重连瞬间自动补传防丢账；
    - `event.notify`：状态突变毫秒级秒报（公网 IP 变化自动触发 CF DDNS 与白名单联动、防火墙规则被外部篡改自愈告警等）。
  - **双向同步 RPC（Panel ↔ Agent，通过 `request_id` 关联，统一命名空间）**：
    - 代理与伪装站：`proxy.config.apply`、`proxy.cert.apply`、`proxy.cert.csr`、`proxy.user.revoke`（即时踢线）、`proxy.user.sync_quota`（跨节点 10% 配额同步）、`proxy.user.clear_ips`；
    - 即时诊断：`proxy.outbound.probe`（真实协议 204 + TCP 测速）、`proxy.reality.probe`（偷域名 TLS1.3+H2 探测）、`net.ping`、`net.traceroute`；
    - 主机防火墙与防护：`firewall.apply`、`firewall.snapshot`、`firewall.ssh_temp`（SSH 临时放行集合）、`protection.apply`、`protection.ban`、`protection.group_snapshot`、`agent.config.apply`。
- **优先级写队列与背压保护**：高优先级控制与测速/探测帧优先出队，低优先级系统指标帧在写队列拥塞时丢弃旧采样只发最新值，确保监控上报绝不阻塞测速与控制指令。
- **去重与合并（Coalescing）**：全量配置/防火墙/防护组快照按类型覆盖未发旧帧；Agent 侧维护容量 **512** 的已执行 `request_id` 环形去重表，防断线重传重复执行。
- **心跳保活、在线判定与防惊群重连**：
  - WebSocket 控制帧 Ping/Pong 心跳（默认每 15s 探测、30s 读超时）；断连后经 **15s 防抖宽限** 标记节点离线并触发离线通知与 CF KV 公开探针墙即时刷新；
  - 断线采用 **指数退避 + 随机抖动** 重连（`1s → 2s → 5s → 15s ± 30% jitter`），避免主控重启时几十台 VPS 同时重连引发连接风暴。

---

## 2. 模块一：代理节点管理（NodeMgt）详尽规格

### 2.1 服务端内核与协议/传输/安全全矩阵

#### A. 入站核心基础字段与默认值
| 字段 | 类型与默认值 | 规则与行为 |
|---|---|---|
| `enabled` | `bool`（默认 `true`） | 关闭后不再下发至代理内核；关联的防火墙规则同步置 `enabled=false`；关联的单 IP 并发防护规则被移除 |
| `name`（备注） | `string` | 节点展示名，参与订阅节点命名、防火墙规则注释与统计展示 |
| `node_uuid` | `string` | 所属 VPS 节点；修改所属节点时，自动清理旧节点上的并发防护规则 |
| `protocol` | 枚举（默认 `vless`） | 支持 9 种：`vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`, `anytls`, `http`, `socks`（不支持 `wireguard`） |
| `core` | `xray` / `sing-box` | 默认：`hysteria2`/`tuic`/`anytls` → `sing-box`，其余 → `xray`；`anytls` 强制锁定 `sing-box` |
| `listen` + `stack` | `string` + `ipv4`/`ipv6`/`dual`（默认 `ipv4`） | 通配监听（`""`/`*`/`0.0.0.0`/`::`/`0.0.0.0,::`）按 `stack` 规范化为 `0.0.0.0` / `::` / `0.0.0.0,::`；**保存前强校验目标节点实际拥有对应公网 IPv4/IPv6**，缺失直接拒绝保存；Agent 探测系统双栈套接字重叠能力自动折叠监听 |
| `port` | `1..65535` | 支持随机生成端口 |
| `sort_index` | `int` | 新建自动取 `MAX+1`；支持原子上下重排，决定列表与订阅输出顺序 |
| `share_strategy` | `node`(默认)/`listen`/`other`/`none` | `node`：依次取 `tls_domain` → 证书可用域名 → 节点 IP；`listen`：用监听地址；`other`：强制用自定义 `public_host`；`none`：不进入订阅。可附加 `public_port`（1..65535）覆盖对外端口 |

#### B. 9 种入站协议官方能力与支持配置矩阵（已按 `sing-box` & `Xray-core` 官方文档核对）

> 以下矩阵已逐项核对 **sing-box 官方文档**（`sing-box.sagernet.org/configuration/inbound/`、`shared/tls/`、`shared/v2ray-transport/`）与 **Xray-core 官方文档**（`xtls.github.io/config/inbounds/`、`config/transport.html`），并结合现版 `Lite-Plus` 线上实战约束，作为重写后端校验器与前端动态表单裁剪的唯一权威基线：

| 协议 | 支持内核 | 支持传输层 (`transport` / `network`) | 支持安全层 (`security` / `tls`) | 协议专属配置项与边界约束（核对结论） | 防火墙 TCP 并发限流 |
|---|---|---|---|---|---|
| **`vless`** | `xray`（默认）<br>`sing-box` | • **Xray**：`tcp`(raw) / `ws` / `grpc` / `httpupgrade` / **`xhttp`**（SplitHTTP）<br>• **sing-box**：`tcp` / `ws` / `grpc` / `httpupgrade`（*不支持 `xhttp`*） | • `tcp` 下：`none` / `tls` / `reality`<br>• 非 `tcp` 下：`none` / `tls`（注：Xray 底层 REALITY 亦支持 `xhttp`/`grpc`，但面板默认与 Lite-Plus 一致在选 REALITY 时自动切 `tcp` 保证全客户端兼容） | • **`flow`（设于入站层，授权用户自动继承）**：**仅满足 `VLESS + TCP + (TLS / REALITY)` 时显示并默认选中 `xtls-rprx-vision`**（不需要时可手动改为空）；Xray 额外支持 `xtls-rprx-vision-udp443`，sing-box 自动隐藏 `udp443`；不满足条件自动隐藏并清空<br>• `tcp_header` (`none`/`http`) 仅 `tcp` 模式可用<br>• `decryption` 固定 `"none"`；`sniffing.route_only` 在 `reality` 或 `vision` 下强制锁定 `true` | 适用（TCP） |
| **`vmess`** | `xray`（默认）<br>`sing-box` | • **Xray**：`tcp`(raw) / `ws` / `grpc` / `httpupgrade` / **`xhttp`**<br>• **sing-box**：`tcp` / `ws` / `grpc` / `httpupgrade`（*不支持 `xhttp`*） | • `tcp` 下：`none` / `tls` / `reality`<br>• 非 `tcp` 下：`none` / `tls` | • 固定 `alterId = 0`（AEAD，禁用旧版 MD5）、订阅 `cipher: "auto"`<br>• 支持 `tcp_header`（仅 `tcp`）；**不支持 `flow`**（无 XTLS Vision） | 适用（TCP） |
| **`trojan`** | `xray`（默认）<br>`sing-box` | • **Xray**：`tcp`(raw) / `ws` / `grpc` / `httpupgrade` / **`xhttp`**<br>• **sing-box**：`tcp` / `ws` / `grpc` / `httpupgrade`（*不支持 `xhttp`*） | • 面板限定 **`tls`**（对齐 Lite-Plus 与主流客户端兼容；底层两内核亦接受 `tls.reality`，如需放开须在订阅生成器按客户端兼容过滤） | • 用户密码认证（`password`）；支持回落至本机伪装站（`fallback`）<br>• 支持 `tcp_header`（仅 `tcp`）；**不支持 `flow`** | 适用（TCP） |
| **`anytls`** | **`sing-box`**（强制锁定） | • 固定 **`tcp`**（**不支持** WS / gRPC / HTTPUpgrade / XHTTP / TCP 伪装头） | • 默认 `tls`，**同时支持 `tls` 与 `reality`（偷域名 / 本机伪装站回落）**：核对 sing-box 源码，AnyTLS 入站直接复用共享 `InboundTLSOptions`，因此原生支持标准 TLS 证书与 REALITY 握手 | • 支持 **`anytls_keepalive`**（默认 `"30,30,0"`，下发到 `anytls://` 链接适配 Shadowrocket，留空不下发）<br>• 支持 sing-box 原生 **`padding_scheme`**（可选，留空用内置默认填充策略）<br>• **不支持** `flow`、`udp_fragment`<br>• **热重载刚需**：重载时必须主动关闭所有活跃客户端 TCP 连接池，防止旧会话假死 | 适用（TCP） |
| **`shadowsocks`** | `xray`（默认）<br>`sing-box` | • 监听网络：**`tcp,udp`**（默认）/ `tcp` / `udp`<br>• **无** WS / gRPC / HTTPUpgrade / XHTTP / TCP 伪装头 | • 锁定 **`none`**（协议自带加密，无外层 TLS / REALITY，前端隐藏「安全」标签） | • **多用户 EIH 强约束**：多用户/虚拟入站仅允许 **`2022-blake3-aes-128-gcm`（16B 密钥，默认）** 与 **`2022-blake3-aes-256-gcm`（32B 密钥）**；**禁止多用户选 `2022-blake3-chacha20-poly1305`**（协议不支持 EIH）；传统加密（`aes-256-gcm` 等）多用户仅限 Xray；切换 128↔256 自动按 16B/32B 重生成密钥；Xray 侧 `clients[].method` 必须留空<br>• **`udp_fragment`**：仅 `sing-box` 且监听含 `udp` 时显示<br>• Xray 侧须防止 SS-2022 TCP `CLOSE-WAIT` 泄漏 | 仅当监听含 `tcp` 时适用（`仅 udp` 隐藏） |
| **`hysteria2`** | **`sing-box`**（强制锁定） | • 固定 **`quic` (UDP)**（无 TCP / WS / gRPC / XHTTP） | • 强制 **`tls`**（证书加密；QUIC 不支持 `none` / `reality`，分享与中转剥离 `fingerprint`） | • 用户 `password` 认证；支持 **`udp_fragment`**（默认 `false`）；支持 `masquerade` 指向本机明文伪装站 `http://127.0.0.1:8080`<br>• 可扩展官方原生字段：`up_mbps` / `down_mbps`、`obfs`（salamander） | 不适用（纯 UDP，前端隐藏） |
| **`tuic`** | **`sing-box`**（强制锁定） | • 固定 **`quic` (UDP)**（无 TCP / WS / gRPC / XHTTP） | • 强制 **`tls`**（证书加密；QUIC 不支持 `none` / `reality`，分享与中转剥离 `fingerprint`） | • `uuid` + `password` 双认证；支持 **`udp_fragment`**（默认 `false`）；**不支持回落**<br>• 可扩展官方原生字段：`congestion_control`（`bbr`/`cubic`/`new_reno`）、`zero_rtt_handshake`、`heartbeat` | 不适用（纯 UDP，前端隐藏） |
| **`http`** | `xray`（默认）<br>`sing-box` | • 固定 **`tcp`**（无 WS / gRPC / XHTTP / TCP 伪装头） | • `none`（HTTP）或 `tls`（HTTPS）；**不支持 `reality` 与回落** | • 静态 `accounts`（`{user, pass}`，留空自动生成 8 位账号 / 12 位密码）<br>• **`allow_transparent`**：**仅 `core == "xray"` 时显示与生效**（`sing-box` 无此字段） | 适用（TCP） |
| **`socks`** | `xray`（默认）<br>`sing-box` | • 固定 **`tcp`**（含 SOCKS5 UDP Associate；无 WS / gRPC / XHTTP / TCP 伪装头） | • 锁定 **`none`**（无外层 TLS / REALITY / 回落，前端隐藏「安全」标签） | • 静态 `accounts`（`{user, pass}`，数据库持久化与随机生成），启用 `udp: true` | 适用（TCP） |

#### B2. 双内核回落伪装站精确边界与防踩坑强校验
1. **回落伪装站双回环端口自动匹配（杜绝明文/HTTPS 配错）**：
   - **HTTPS 回落（`127.0.0.1:8443`，未解密 TLS 握手）**：专供 **`AnyTLS + REALITY`**、**`VLESS + REALITY`**、**`VMess + REALITY`**（亦支持填写外部偷域名 `:443`）；
   - **明文 HTTP 回落（`127.0.0.1:8080`，已解密 HTTP 流量）**：专供 **`Trojan + TLS`**（`sing-box` / `xray`）、**`VLESS + TLS`（仅 `xray` 内核）** 与 **`Hysteria2`**（`masquerade: "http://127.0.0.1:8080"`）；
   - **严格禁止/隐藏回落配置**：**`AnyTLS + 普通 TLS`**（`sing-box` 无 `fallback`）、**`VLESS + 普通 TLS`（`sing-box` 内核下无 `fallback`）**、**`VMess + 普通 TLS`**、`TUIC`、`Shadowsocks`、`HTTP`、`SOCKS5`。
2. **双内核同节点端口冲突强校验**：
   - 同节点 TCP 443（如 `AnyTLS`）与 UDP 443（如 `Hysteria2`）可合法共存；
   - 同节点按 `(l4_proto ∈ {tcp, udp}, stack, port)` 唯一性强校验——即使跨 `sing-box` 与 `xray` 内核，也严禁两个启用入站争抢同一四层端口，保存前直接拦截并提示冲突入站名。

- **前端动态表单裁剪与入站布局硬性规范**：
  - **入站列表页**：顶部含「关键词搜索 / 按节点筛选 / 按协议筛选」工具栏与 4 项紧凑 KPI（物理入站、虚拟入站总数、防火墙联动、双内核分布），支持**行内启停开关**，点击虚拟入站标签可直接进入对应条目的就地改名（已移除冗余的「查看落地机弹框」）。
  - **入站编辑居中固定高度弹框（`.modal-lg`）**：保留 5 个标签（`基础` / `传输` / `安全` / `嗅探` / `高级(地址栈)`），统一表单控件尺寸，严格按上表动态联动：
    - **Tab 1「基础」4 卡片紧凑分组**：① 基础配置与核心协议（启用开关、备注、排序、服务器、端口+随机、协议、内核）→ ② 监听地址与订阅分享地址（`监听地址` 与 `高级` 中的 `地址栈` 保持分离不合并）→ ③ 虚拟入站管理（带稳定 ID 与就地改名）→ ④ 防火墙联动与单 IP TCP 限流；
    - 无可选安全层（`shadowsocks` / `socks`）直接隐藏「安全」标签；
    - 协议锁定传输且无额外参数（如 `http` / `socks` / Xray 下的 `shadowsocks`）直接隐藏「传输」标签；
    - `uTLS 指纹`（`edge`/`chrome`/`firefox`/`safari`/`ios`/`qq`/`random`）**仅在 `REALITY` 面板内展示**，不混入普通 `TLS` 面板；
    - **「高级」标签页仅保留监听地址栈（`IPv4 / IPv6 / 双栈`）**，不放伪装站入口（伪装站归属独立的节点级「伪装站管理」菜单）；
    - 入站编辑弹框底部不放「测速」，只在入站列表行提供 **「连通性自检」**，弹框内只在 REALITY 面板保留 **「节点实地探测目标」**。

#### C. 传输层、安全层与嗅探规则
- **传输层（`transport`）**：
  - `tcp`（别名 `raw`）：支持 `tcp_header`（`none`/`http`）、`tcp_host`、`http_path`（默认 `/`）。
  - `ws`：`ws_path`（默认 `/`）、`ws_host`（同时设 `host` 与 `headers.Host`）。
  - `grpc`：`grpc_service`（默认 `gun`）、`grpc_multi`（`multiMode`）。
  - `httpupgrade`：`http_path`（默认 `/`）、`http_host`。
  - `xhttp`（SplitHTTP，Xray 专属）：`http_path`（默认 `/`）、`http_host`、`http_mode`（`auto`/`packet-up`/`stream-up`/`stream-one`）。
  - `quic`：仅用于 `hysteria2`/`tuic`。
- **安全层（`security`）**：
  - `none`：明文。
  - `tls`：必选 `cert_id`，自动回填 `tls_domain` 与 `sni`；支持 `alpn`（CSV）；**不包含 uTLS 指纹**；仅对支持明文回落的组合（`Trojan + TLS`、`Xray VLESS + TLS`、`Hysteria2`）展示可选「回落本机明文伪装站 (`127.0.0.1:8080`)」，**`AnyTLS + TLS` 明确禁止回落**。
  - `reality`：自动强制 `transport = "tcp"`；默认 `fingerprint = "edge"`；自动生成 X25519 密钥对（私钥数据库 AES-256-GCM 密文存储）与 4 字节 Hex `reality_short_id`；支持 `spider_x`（默认 `/`）。
  - **动态本机伪装站加载 + 一键带出 SNI + 实地探测（`proxy.reality.probe`）**：前端按所选服务器动态加载该机已部署的本机伪装站（一键填 `127.0.0.1:8443` + 域名 SNI）；输入任意外部要偷的域名后一键补全 `:443` 并带出 `SNI / 指纹 / ShortID / SpiderX`；点击探测由目标节点 Agent 通过 WebSocket 发起真实 TCP + TLS 1.3 + ALPN `h2`/`http/1.1` 握手并返回 RTT、TLS 1.3、ALPN 与证书 SAN。
- **流量嗅探（Sniffing）**：
  - `sniffing`（默认 `true`）、`dest_override`（默认 `http,tls,quic`）、`route_only`（默认跟随 `sniffing`）。
  - **强制规则**：当 `sniffing == true` 且（`security == "reality"` 或 `flow` 含 `vision`）时，无论前端传何值，强制 `route_only = true`。
- **UDP 分片（`udp_fragment`）**：仅在 `core == "sing-box"` 且入站监听 UDP（`hysteria2`/`tuic`/含 UDP 的 `shadowsocks`）时显示并生效，默认 `false`。

---

### 2.2 入站 ↔ 防火墙联动 & 单 IP 并发限流（核心联动详解）

这是当前面板极高频且极易漏掉细节的核心联动功能，包含**两条独立联动链**：

#### A. 联动链 1：「同时放行该端口」+「仅放行指定中转节点」（主机静态防火墙）
1. **三态开关 `firewall_allow`**：
   - `nil`（未传）：保持当前防火墙联动状态与白名单不变；
   - `true`（开启）：若之前未联动、新建入站、或联动相关参数发生变化，则重新计算并同步规则；
   - `false`（关闭）：若之前已联动，则移除该入站名下的全部防火墙规则。
2. **触发重算的参数集合**：`enabled`、`port`、`protocol`、`stack`、SS 的 `ss_network`（或非 SS 的 `transport`）、`firewall_allow_nodes`（有序精确比对）。*(仅改入站备注名不触发重推。)*
3. **能力前置校验**：仅当「开启联动 + 入站启用 + 节点在线/存在」时，校验节点具备防火墙能力（`remote_protocol == 2 && firewall && firewall_version >= 1`），不具备直接拒绝保存；关闭联动或联动禁用状态的入站不做此阻断。
4. **自动生成的规则结构**：
   - 规则标记：`origin = "inbound"`、`inbound_id = <入站ID>`。
   - **协议自动展开**：
     - `hysteria2` / `tuic` / `transport == quic` → 仅 `udp`
     - `shadowsocks` → 按 `ss_network` 生成 `tcp`、`udp` 或拆成 `tcp` + `udp` 两条
     - 其他所有协议 → 仅 `tcp`
   - **地址栈展开**：`ipv4` → `[v4]`，`ipv6` → `[v6]`，`dual` → `[v4, v6]`。
   - **规则优先级**：从 `min(max(100, 当前最高优先级) + 1, 9999)` 起顺次递增 +1。
   - **规则启用态**：生成的规则 `enabled` 与入站的 `enabled` 严格一致（禁用入站时保留规则结构但将规则置为禁用）。
   - **场景 1：`firewall_allow_nodes` 为空（面向公网开放，如中转机入口）**：
     - 按 `(栈 × 展开协议)` 生成 `action = "allow"`, `source = ""`（全部源 IP），注释格式：`入站 <名称> · <协议> · <端口>/<tcp|udp> · <v4|v6>`。
   - **场景 2：`firewall_allow_nodes` 非空（落地机仅允许指定中转机访问）**：
     - 对每个栈，遍历 `firewall_allow_nodes` 里的节点 UUID，取对应节点的公网 IPv4（`v4` 栈）或 IPv6（`v6` 栈），去重并归一化为 `/32` 或 `/128`，逐条生成 `action = "allow"`, `source = <IP/掩码>`，注释追加 `[<节点名>]`。
     - **关键安全机制**：紧跟在白名单放行规则之后的下一个优先级，**自动追加一条兜底拒绝规则** `action = "deny"`, `source = ""`, 注释追加 `[deny-others]`！**这样即使落地机宿主机防火墙没有开启全局默认拒绝（`default_deny`），公网其他任何 IP 也无法访问该落地端口！**
     - *双栈细节*：若入站为 `dual` 但某白名单节点只有 IPv4 没有 IPv6，则该节点在 `v4` 栈生成放行，在 `v6` 栈无放行但依然有 `[deny-others]`（即封死该端口 IPv6）。
     - *重写时务必补齐的增强点*：当前版本中，若白名单中转机后来换了公网 IP，**不会自动重刷**落地机的防火墙规则；重写时应订阅节点 IP 变更事件自动重算并推送。
5. **规则冲突、更新与删除**：
   - 更新时先清除本节点下所有 `origin == "inbound" && inbound_id == <ID>` 的旧规则，再按新规格重建，版本号 `revision + 1`，同步等待 Agent 应用（**60s 超时**；若 Agent 离线则标记 `queued` 不报错，上线后自动补推）。
   - 规则身份键为 `(protocol, port, source, stack)`；同键写入覆盖原规则。*(重写建议：把 `inbound_id` 纳入归属管理或禁止多入站撞端口，避免入站 B 覆盖入站 A 的规则并在删除 B 时误删 A 的放行。)*
   - **删除入站**：若存在关联防火墙规则，**必须先执行取消联动（Unlink）成功后再删入站**，防止残留孤立端口洞；若节点已被删除，仅本地清 DB。

#### B. 联动链 2：「单 IP 最大同时连接数（TCP）」（`max_conns_per_ip` → 动态防护）
1. **字段与默认值**：`max_conns_per_ip` 默认 **`50`**；填 **`0` 表示不限制**（负数自动归 0）；不拦截 UDP。
2. **生效条件**：`enabled == true && 入站监听 TCP && port ∈ [1..65535] && max_conns_per_ip > 0`（`hysteria2`/`tuic`/纯 UDP SS 不触发）。
3. **自动同步行为（`SyncInboundConnLimit`）**：
   - 生效时：在目标节点的动态防护配置（`liteplus_protection`）中创建或更新策略 `ID = "inb-" + <inboundID>`（`mode = "enforce"`, `protocol = "tcp"`, `port = <port>`, `conn_limit = max_conns_per_ip`），并**自动将节点的动态防护总开关 `enabled = true`、`runtime_enabled = true` 拉起**，异步推送 `protection.apply`。
   - 失效时（`max_conns_per_ip == 0`、禁用入站、删除入站或入站迁出旧节点）：删除 `inb-<inboundID>` 策略并重推，但**不关闭**节点动态防护总开关（不影响其他防护策略）。
4. **重写必改的防踩坑联动规则**：
   - 实网已验证：落地机若保留默认 `max_conns_per_ip = 50`，中转机通过 Shadowsocks 转发的所有用户连接在落地机看来全来自**同一个中转机 IP**，并发超 50 立刻被 nftables 静默丢包打死！
   - **重写设计规范**：当入站配置了 `firewall_allow_nodes` 时，应**默认将 `max_conns_per_ip` 设为 `0`**，或**自动把 `firewall_allow_nodes` 的 IP 写入动态防护白名单 `@wl4`/`@wl6`**，从机制上杜绝误伤中转机。

#### C. 鉴权要求
- 所有入站、防火墙、动态防护变更接口均禁止使用 Site API Key（必须管理员登录态 Session）；敏感操作（如查看/轮换节点 Token、关闭 2FA、变更管理员密码/Passkey）需步进二次验证（TOTP 或 Passkey）。

---

### 2.3 虚拟入站（Virtual Inbounds，支持中文 · 权密分离）

实现“单物理端口、单套 TLS/REALITY，多套独立逻辑入站与分流出口”，**彻底取消老系统 HMAC / UUIDv5 公式派生与 ASCII 字符限制**（完整表结构见 [7.7 节](#77-权密分离凭证模型与旧订阅链接无缝迁移定稿)）：

1. **标识、命名与就地改名交互**：
   - 独立数据库表 `virtual_inbounds (id, inbound_id, name, created_at)`，**自由支持任意中文名称与随时就地改名不断网**；
   - 非法输入（如空名、重复名、含 `#` 或逗号）保存前显式报错，绝不静默丢弃；
   - 内核认证键使用稳定 ID `<user_id>@v<virtual_inbound_id>`，改展示名不影响已连接客户端，且授权、路由规则与历史流量自动保持绑定；
   - **UI 交互防误删规范**：入站弹框内以带不可变 ID 徽标（如 `v1`/`v2`）的结构化列表展示（而非易误点 `×` 的小胶囊），支持列表标签直达改名与弹框内 `✏️ 改名`（就地内联编辑，保留原 ID 不断网）；「删除」与「改名」明确分离，存在用户授权时须二次确认并提示将级联回收授权与独立密钥。
2. **权密分离与零派生算法**：
   - 授权表 `user_grants` 与凭证表 `user_inbound_credentials` 分离，每个 `(user_id, inbound_id, virtual_inbound_id)` 存独立随机密钥/UUID（AES-256-GCM 密文）；
   - 面板下发 `proxy.config.apply` 快照时直接给出明文 `(auth_user, uuid, password)`，**Agent 端零派生公式**；SS-2022 直接按 cipher 长度（16B/32B）随机生成用户密钥。
3. **全系统交互**：
   - **授权（Grant）**：物理入站与各虚拟入站完全独立授权，互不包含；取消勾选再勾回保留原密码不断网。
   - **路由隔离**：针对某虚拟入站的路由规则自动编译为匹配 `auth_user`（sing-box）或 `user`（Xray）为该虚拟身份集合；针对裸物理入站的规则仅匹配非虚拟身份。
   - **流量与域名统计**：按 `(inbound_id, virtual_inbound_id)` 独立记账，展示为 `<入站名> [<虚拟名>]`。
   - **订阅输出**：按用户获授的虚拟入站分别产出节点，命名 `<入站名> - <虚拟名>`，填入独立凭证。
   - **级联清理**：删除物理入站或虚拟入站时，数据库外键 `ON DELETE CASCADE` 自动清理对应授权与凭证，并同步推送节点。

---

### 2.4 证书管理（ACME / Root 通配符 / 本地文件）

支持域名校验（禁止 IP/斜杠，允许最左侧 `*.` 通配符），新证书默认 `auto_renew = true`：

| 模式 | 私钥位置 | 签发与分发全流程 | 删除保护 |
|---|---|---|---|
| **`acme`**（单节点签发） | **私钥永不离节点** | 1. 若为 `*.a.com` 或两级根域 `a.com` 默认覆盖 `[a.com, *.a.com]`；<br>2. 面板下发 `proxy.cert.csr` → Agent 生成 RSA-2048 私钥与 CSR 回传；<br>3. 面板严格校验 CSR CN/SAN 一致后，调 Cloudflare DNS API 写 `_acme-challenge` TXT（TTL 60），每 3s 轮询 `1.1.1.1:53`（最长 90s + 2s 稳定），通过 Let's Encrypt v2 签发并 `defer` 删除 TXT；<br>4. 面板下发 `proxy.cert.apply`（仅证书链）至节点并落库指纹/签发者/到期时间。 | 被任何入站引用时禁止删除 |
| **`root`**（面板根通配符证书） | 面板 AES-GCM 密文存储 + 分发至绑定节点 | 1. 面板生成 RSA-2048 密钥对，通过 Cloudflare DNS-01 签发 `[domain, *.domain]`；<br>2. 绑定到节点时指定 `share_domain`（严格校验等于 `domain` 或**单级子域** `<sub1>.<domain>`，拒绝多级子域 `a.b.<domain>`）；<br>3. 下发 `proxy.cert.apply`（证书链 + 解密私钥）并触发配置更新；<br>4. 根证书续期成功后，自动扇出重推全部已绑定节点。 | 被任何节点证书引用时禁止删除 |
| **`file`**（节点本地文件） | 节点本地磁盘 | 仅记录 `cert_path` / `key_path`（≤512 字符）；Agent 每分钟巡检文件叶子证书 SHA256 指纹，变动时自动热重载并回传最新指纹/签发者/过期时间。 | 被任何入站引用时禁止删除 |

- **自动续期调度**：启动时及每 **15 分钟**巡检（单飞互斥锁）。到期前 **30 天**内触发续期：状态 `issued` 立即续、`failed` 满 **6 小时**退避重试、`pending` 满 **24 小时**重试。
- **模式选型与重写说明**：
  - `root` 与 `acme` 均复用同一把 **`CF API Token`（Let's Encrypt ACME DNS-01，等价于内置 `acme.sh --dns dns_cf`）**，唯一区别在于是否由面板统一生成并下发通配符私钥；`file` 完全不调 CF API，仅直接读取节点磁盘上已有的证书文件。
  - **推荐默认策略**：优先使用 **`root`（面板通配符统签下发，秒级上线、不撞频限、统一续期）** + **`file`（兜底已有证书）**；单节点 `acme` 仅用于要求“私钥绝不离本机”的高隔离场景（重写时可作为可选高级项）。所有下发证书直接落盘在 Agent 自有数据目录 `/opt/lite-plus-agent/certs/`（`0600`，属主 `lite-agent`），**无需 Linux `root` 权限**。

---

### 2.5 简洁出站、多节点出站与路由指定落地

> **架构简化决策**：**去掉沉重的「中转转发链（Forward Chain / `__relay__` 自动编排）」模块**；只保留简洁直观的 **出站（Outbound）**，由管理员通过 **「虚拟入站 + 路由规则」** 显式指定每个虚拟入站走哪个落地出站，逻辑透明、排障零黑盒。

#### A. 出站（Outbound）
- **保留内置目标**：`direct`、`block`（禁止用户出站重名）。
- **支持协议**：`freedom`（默认）、`vless`、`vmess`、`trojan`、`shadowsocks`、`hysteria2`、`tuic`、`anytls`、`http`、`socks`。
- **便捷录入**：支持从已有落地入站一键填充（`source_inbound_id`），或粘贴标准代理分享链接一键解析。
- **多节点部署（简洁单跳出站，无链式跳板）**：一条出站可绑定多个 `node_uuids`（保证同一节点内 Tag 不重名，一次下发多台线路机）；**彻底取消多跳链式跳板（`via_outbound`）**，所有落地选择均通过「虚拟入站 + 路由规则」直观配置。

#### B. 路由指定落地、跨内核强校验与可选备用（Route HA）
- 在路由规则中直接匹配 `虚拟入站`（如 `美国 -p [芝加哥家宽]`）指向对应落地出站（如 `芝加哥家宽`）；
- **双内核跨内核出站拨号强校验**：由于保留了 `sing-box` + `xray` 双内核，保存路由时强制校验——**`xray` 内核的源入站严禁路由到 `sing-box` 专属协议出站（`anytls` / `hysteria2` / `tuic`）**，命中时直接返回自解释报错并提示将源入站切至 `sing-box` 内核；
- 可选路由级简单主备策略：`none` | `failover`（主出站异常时切备用出站或 `backup_direct`）。

---

### 2.6 「路由与规则」三标签页：路由规则、GeoData 规则源与命中测试

> **页面边界定稿**：左侧菜单统一为 **「路由与规则」**，聚焦 **3 个实用 Tab（`路由规则` / `GeoData 规则源` / `路由命中测试`）**，**不再混入冗余的订阅展示页**（订阅分发域名/前缀统一归属「CF 凭证与订阅设置」，个人订阅与落地页预览归属「用户管理」）。

#### A. Tab 1：路由规则列表与新建/编辑弹框
- **列表页**：按 `(priority ASC, created_at ASC)` 排序展示，支持关键词搜索、按节点筛选、**行内启停开关**、编辑与删除；展示适用节点、源入站（含中文虚拟入站徽标）、AND 匹配条件标签与目标出站（含 `failover` 备用标注）。
- **新建/编辑居中固定高度弹框（`.modal-lg`）**：支持配置优先级、启停、多选节点、多选源入站/虚拟入站（带内核标识）、目标出站与备用策略、AND 条件（内置常用 `geosite:` / `geoip:` 快捷插入芯片），保存前自动校验：多节点路由所选出站必须全覆盖，且**实时拦截双内核跨内核拨号冲突**（如 `Xray` 源入站路由至 `AnyTLS`/`Hysteria2`/`TUIC` 出站）。
- **非空条件间为 AND 关系**：
  - `domain`：`geosite:<code>`、`full:<完整域名>`、`keyword:<关键词>`、`regexp:<正则>`、`domain:<后缀>` 或裸后缀；
  - `ip`：`geoip:private`（私有/回环/链路本地）、`geoip:<code>`、CIDR、精确 IP；
  - `network`：`tcp`、`udp`、`tcp,udp`；
  - `protocol`：`http`、`tls`、`quic`、`bittorrent`；
  - `port`：单端口或 `lo-hi` 区间 CSV；
  - `source`：源 IP/CIDR。
- **节点出站 IP 栈（`NodeProfile.DialStack`）**：支持 `dual`（默认）、`ipv4`、`ipv6`、`prefer_ipv4`、`prefer_ipv6`，分别映射至 Xray `domainStrategy` 与 sing-box DNS `strategy`。*(重写建议：新增可视化服务端 DNS 服务器与 DNS 分流规则配置。)*

#### B. Tab 2：`geo-rules` 单一数据源配置与规则浏览器（GeoData 规则源）
- **配置项**：GitHub `owner/repo`、`branch`（默认 `release`）、`path_prefix`、`mirror_base_url`（支持 `jsDelivr CDN` / `GitHub Raw` / 自定义反代一键预设与 `{repo}`/`{branch}`/`{path}` 占位符）、`refresh_interval_hours`（默认 `24`，范围 `0..720`），支持「立即检查更新」。
- **四格式严格一致编译（`strict_parity: true`）**：从同一套规范化 IR（自动剔除正则规则、折叠冗余子域名与相邻 CIDR、DAG 解决 `include`/`exclude` 规则死区）同步产出并在页面直观呈现校验状态：
  1. Xray：`dat/geosite.dat`、`dat/geoip.dat`
  2. sing-box：`srs/{geosite,geoip}/<code>.srs`
  3. MaxMind：`Country.mmdb`（含 `PRIVATE` + ISO 国家码）
  4. Shadowrocket：`shadowrocket/{geosite,geoip}/*.list`、`domainset/*.txt`、`shadowrocket/conf/shadowrocket.conf`
- **内置规则目录与浏览器**：21 个 Geosite（`netbird`, `lan`, `wechat`, `tencent`, `advertising`, `openai`, `claude`, `gemini`, `copilot`, `ai`, `youtube`, `disney`, `netflix`, `emby`, `crypto`, `binance`, `okx`, `apple`, `google`, `microsoft`, `telegram`, `cn`, `geolocation-!cn`）+ 4 个 GeoIP（`private`, `lan`, `telegram`, `cn`）+ 7 个自定义增补文件；前端提供关键词筛选与**点击规则标签一键带入「新建路由规则」弹框**。
- **版本与 CDN 防抖**：每日 04:00 CST 构建，`content_sha256` 无变化跳过发布；有变化时以 orphan commit 推 `release` 并打不可变 Tag `r-YYYY.MM.DD-HHMM`（滚动保留 90 个）+ 主动刷新 jsDelivr CDN。
- **面板与 Agent 联动**：面板每 30 分钟检测 `manifest.json` 版本变化，变更时清空本地 `.srs` 缓存并向所有使用 Geo 路由的节点推送新快照（快照携带所有引用规则的精确 URL 与 SHA256）；Agent 流式下载 + SHA256 严格校验 + 原子替换 + 每 12 小时刷新超过 7 天的本地文件；支持批量导出 Shadowrocket `RULE-SET`/`DOMAIN-SET`。

#### C. Tab 3：路由命中测试器（`nodemgt.route.test`）
- 输入：节点、入站（含虚拟入站）、可选用户（联动检查该用户是否被授权）、目标域名/URL/IP、端口、网络协议；支持常用快捷测试芯片。
- 面板内置纯 Go 二进制 `.srs` 规则求值引擎（带 SHA256 校验与 6h 内存 / 24h 磁盘缓存），输出：最终出站、命中规则、DNS 解析结果、授权检查结果、告警提示及逐条按优先级评估的完整追踪日志。*(重写建议：补齐 `source` 字段评估，并支持可选在目标 Agent 本机执行模拟。)*

---

### 2.7 用户、凭证、直接配额上限、限速、在线 IP 与多维流量统计

> **架构简化决策**：**去掉多余的「套餐（Plan）」概念**，所有流量上限、月度重置日、到期时间、带宽限速与同时在线 IP 上限全部**直接在用户管理页面设置**，减少概念层级与联动复杂度。

#### A. 用户与凭证全生命周期
- **新建用户（单事务）**：校验非空用户名 → 保存资料与配额（默认 `status = "active"`、`quota_bytes >= 0` [0=不限]、`traffic_reset_day`、`expires_at`、`rate_limit_bps`、`device_limit >= 0`）→ 替换授权入站（含中文虚拟入站）→ 按权密分离自动签发各授权入站独立凭证 → 自动创建默认订阅（32 位 Hex Token，支持保留旧订阅 Token）→ 保存外部扩展链接 → 异步推送所有受影响节点 + 触发 CF KV 同步。
- **凭证操作**：支持单入站或全量轮换密钥与 UUID、吊销（软禁用 `enabled = false`）。
- **禁用与删除**：设为 `disabled` 时额外通过 WebSocket 下发 `proxy.user.revoke` 即时踢线；删除用户时事务级联清理凭证、授权、配额流水、订阅、在线 IP 与外部链接，并推送全部涉及节点。

#### B. 用户级直接流量上限、续期、扩容与月度重置
- **直接配置字段（直挂 User 表）**：`quota_bytes`（流量上限，`0` 为不限）、`used_bytes`（本期已用）、`traffic_reset_day`（每月重置日 `0..31`，`0` 为不自动重置）、`expires_at`（到期时间，留空永久）、`rate_limit_bps`（带宽限速，`0` 为不限）、`device_limit`（同时在线公网 IP 上限，`0` 为不限）。
- **快捷续期（`Renew`，幂等 `operation_id`）**：直接延长用户 `expires_at`（未过期顺延，已过期从当前时间起算），`expired` 自动转 `active`（保持 `disabled` 不变）；**续期不重置已用流量 `used_bytes`**。
- **临时扩容（`Topup`）与清零已用**：直接累加 `quota_bytes += extraBytes` 或手动清零 `used_bytes = 0`，并立即推 `proxy.user.sync_quota`。
- **月度流量重置**：按 `traffic_reset_day`（1..31，固定北京时间 `00:00:00`，**月末截断**，如 31 日在 2 月按 28/29 日触发）。设置或变更重置日时立即锚定当前周期键，避免误清当前流量。由 **15s 后台巡检** + **流量上报内联检查** 双触发：跨周期时清零 `used_bytes`，推 `proxy.user.sync_quota` 至用户全部节点。

#### C. 跨节点配额同步、限速、设备/IP 限制与多维流量统计
- **用量上报与防重记**：Agent 每 15s 持久化 `pending-usage.json`（带 `batch_id`）并通过 WebSocket 上报 `metrics.usage`；面板按 `SHA256("usage:" + node + ":" + batchID + ":" + userID)` 写入 `QuotaLedger` 去重并回 `ack(batch_id)`。
- **跨节点配额防超发**：当某节点上报导致用户流量耗尽（`used >= quota`）或**每跨过 10% 整数档位**时，面板立刻向该用户授权的**其他节点**推送 `proxy.user.sync_quota`。
- **Agent 端执行**：统一令牌桶限速（`rate_limit_bps / 8` B/s）、同时在线公网 IP 数限制（`device_limit`）、1 秒定时踢除过期用户、持久化拒绝列表（`denied.json` / `expired.json` / `quota-denied.json`）。
- **在线 IP 追踪**：Agent 每 15s 上报活跃公网 IP（过滤回环/未指定地址），面板 45s 鲜度窗口入库 `user_online_ips`；支持按用户查看 IP 列表与一键清除（更新 `ips_cleared_at` 并下发 `proxy.user.clear_ips`）。
- **多维流量与域名统计**：
  - 全局开关控制（关闭时 Agent 侧零锁零开销）；
  - Agent 端按连接原子累加（每 `64 KiB` / 每 `2s` / 连接关闭时冲刷），支持 eTLD+1（含 40+ 双段顶级域）根域名归一化，内存上限 2048 键，每次上报 Top-30 域名；
  - 面板侧单协程批量入库并自动 3 级滚动聚合：**5 分钟桶（留 30m）→ 30 分钟桶（留 24h）→ 本地 1 天桶（留 7d）**，每个关闭的桶仅保留 Top-20 域名，前端提供按入站/用户/时间窗口（`30m`/`24h`/`7d`/`custom`）的堆叠柱状图与 Top-20 域名热力图。

---

### 2.8 零模板统一订阅引擎、外部链接聚合与 CF 端一键多客户端分发

> **架构简化决策**：**彻底去掉「订阅模板（Templates）」功能**（无需手工维护多套 YAML/INI/JSON 模板），改由后端按 `geo-rules` 单一规则源与内置开箱即用分流预设（国内直连 / AI / 流媒体 / 币圈非美过滤等）直接生成全客户端配置，并全量推送至 CF KV，实现 **CF 端单链接一键返回不同客户端**。

#### A. 客户端一键识别与直出管线
- **单链接一键返回多客户端（CF Functions & 面板统一支持）**：
  1. **显式一键直出 `?target=`**：在订阅链接后直接带 `?target=mihomo` / `sing-box` / `v2ray` / `surge` / `surge-mac` / `loon` / `stash` / `clash`，CF 边缘直接返回对应客户端的完整配置；
  2. **代理 App `User-Agent` 自动识别**：不带 `?target=` 时按严格优先级自动匹配客户端 UA：
     `loon` → `surge-mac` → `surge` → `stash` → `sing-box`（含 `sfa`/`sfi`/`sfm`/`karing`/`hiddify`/`nekobox`）→ `v2ray`（含 `shadowrocket`/`v2rayn`/`v2rayng`/`happ`/`streisand`/`foxray`/`v2box`）→ `mihomo`（含 `clash.meta`/`clash-verge`/`flclash`/`clashmi`/`nyanpasu`/`sparkle`）→ `clash`（含 `clashx`）；
  3. **浏览器一键导入/下载落地页**：普通浏览器直接访问 `/<sub_path>/<token>` 且未带 `?target=` 时，由 CF Pages 渲染清爽的落地页，展示流量/到期状态并提供 6 大客户端的一键导入与 `?target=` 直链复制按钮；
  4. **未命中兜底**：回退输出 `v2ray` (Base64)。
- **逐节点协议兼容过滤**：按目标客户端能力逐条验证节点（如 Surge 自动过滤 `AnyTLS + REALITY`），全部被过滤时回退 `DIRECT` 防客户端配置报错。

#### B. 外部节点与上游订阅聚合（`ExtraLinks`）
- 每个用户可追加任意条外部记录：`kind = "link"`（单节点 URI + 可选自定义备注 `remark`）或 `kind = "subscription"`（远程 HTTP/HTTPS 订阅 + 节点名称前缀 `name_prefix`），支持独立开关与到期时间。
- **SSRF 与健壮性防线**：仅允许 `http`/`https`、禁走代理、最多 3 次重定向（每次重检）、URL 主机及 DNS 解析后的每个 IP 均禁止命中 `localhost`/回环/私网/CGNAT `100.64.0.0/10`/链路本地/多播/保留 IPv6 等 25 个保留网段；6s 超时、2 MiB 上限、`singleflight` 并发合并、5 分钟正缓存 / 30 秒负缓存（上游异常时降级返回陈旧缓存并记录错误）。

#### C. 双分发模式（本机面板地址 OR Cloudflare 地址自由配置）与响应头
- **访问门禁**：按 `SHA256(token)` 查找启用订阅，若用户非 `active` 或已过 `expires_at`（触发懒更新为 `expired`）一律返回 `404`。
- **统一订阅 URL 配置（本机面板 & CF 边缘无缝切换）**：
  - 后台统一配置 **`订阅基础 URL（sub_base_url）`** + **`路径前缀（sub_path，如 s，默认支持自定义以兼容老订阅）`** + **`分发模式`**：
    1. **本机面板直出模式**：`sub_base_url` 填写本机面板 IP/域名（如 `https://panel.example.com` 或 `http://<面板IP>:<端口>`），可选挂主端口或独立 `sub_listen_port`，由主控面板直接响应 `/<sub_path>/<token>`（同样支持 UA 自动识别 + `?target=` 一键直出 + 浏览器落地页）；
    2. **Cloudflare KV 边缘分发模式**：`sub_base_url` 填写 Cloudflare Pages 自定义域名（如 `https://sub.example.com`），主控将全目标预渲染结果（`mihomo`/`clash`/`stash`/`loon`/`surge`/`surge-mac`/`sing-box`/`v2ray`）批量写入 CF KV `sub:<token>`，由 CF Pages Functions 边缘直接响应 `/<sub_path>/<token>`；
  - 两种模式 URL 结构（`<sub_base_url>/<sub_path>/<token>?target=...`）与响应行为 **100% 一致**。
- **HTML 一键导入落地页（严格纯只读，零回调主控）**：浏览器 `Accept: text/html` 访问且未带 `?target=` 或未命中代理客户端 UA 时自动呈现（展示配额进度条、到期时间、可用节点数、通用链接复制与 6 大客户端 `?target=` 一键返回/导入按钮）；**CF 端绝不提供用户自助「换链接/轮换 Token」按钮，也不持有主控面板地址或写接口权限**（防止泄露链接被他人反客为主、刷写 KV 配额或暴露主控入口）。订阅 Token 轮换仅由管理员在主控后台「用户管理」执行，并由主控单向删除旧 `sub:<old_token>`、写入新 `sub:<new_token>`。
- **标准响应头**：`Cache-Control: no-store`、`Vary: User-Agent`、`X-Subscription-Client`、`Profile-Update-Interval: 24`（标准客户端自动刷新周期响应头，后端默认自动下发，不单独占用路由/菜单页面）；可选开启 `Profile-Title: base64:<名称>`、`Content-Disposition`、`Subscription-Userinfo: upload=...; download=...; total=...; expire=...`（真实上下行拆分）。
- **管理入口收敛**：订阅分发模式、`sub_base_url` 与 `sub_path` 统一在「系统设置 · CF 凭证与订阅设置」配置（旁附「预览订阅落地页」入口）；每用户的订阅复制、落地页预览与 Token 轮换统一在「用户管理」操作。
- **CF KV 智能防抖同步**：内容哈希变化（配置/状态变更）2 秒防抖立即推；仅用量变化时，达到**流量变化阈值（默认 10 MB）**或超过**最长陈旧时间（默认 60m）**才推送，后台每 2 分钟兜底巡检；支持删除已移除订阅键。

---

## 3. 模块二：主机防火墙与动态服务防护详尽规格

### 3.1 主机静态防火墙与「防火墙管理」双 Tab 页面（`firewall`）
- **前端「防火墙管理」页面结构（取代原冗余的「回程与 SSH 防护」独立页，聚焦 2 个 Tab）**：
  1. **Tab 1：`端口与入站规则`**：按节点与来源（`全部 / 入站联动 / 手动规则`）筛选，**不展示任何 SSH 端口配置与规则**（彻底隔离）；顶部展示节点策略开关（`default_deny` / `block_ping` / 动态并发防护）与 `6s 防失联回滚` 标识；**入站管理中开启「同时放行该端口」的规则实时同步至此**（标明 `🔗 入站联动`，含落地白名单自动追加的 `[deny-others]` 兜底规则，支持一键跳转「去入站编辑」防止误删破坏联动）；同时支持通过居中固定高度弹框（`.modal-sm`）增删改手动防火墙规则。
  2. **Tab 2：`SSH 开放规则`**：集中管理「全局登记可信 IP 白名单」（带防锁死至少保留 1 条校验）与「各服务器 SSH 收紧开关 + 端口（手动登记，默认 `22`）+ 临时放行状态」：
     - **防部署即失联安全开关（`ssh_whitelist_enabled`，新部署探针默认 `false` 关闭）**：刚部署探针的服务器**默认不收紧/不拦截 SSH 端口**（即便宿主机开启了默认拒绝，也会保持放行 SSH 或不接管 SSH 端口），防止刚装完探针就把自己锁在外面；仅在管理员确认登记可信 IP 无误后手动打开对应服务器的「启用 SSH 收紧」开关，才切换为「仅允许登记白名单 IP + 临时放行集合 + 拒绝其他公网」并支持 CF 2FA 远程敲门。
- **多平台后端与 Linux 自动识别顺序**：
  - Linux：`ufw`（已启用且运行）→ `firewalld`（运行中）→ `iptables`（检测到宿主机已有第三方/面板规则占领 `INPUT` 时优先）→ `nftables`（`table inet liteplus`, priority `-150`；若宿主存在外部 `inet` input hook 则挂入 `LITE_PLUS` 跳转链）→ `iptables` 兜底；
  - Windows：`netsh advfirewall`（规则组 `"Lite Plus"`，兼容中英文输出）。
- **核心策略字段与联锁规则**：
  - `block_ping_v4` / `block_ping_v6`（双栈统一联锁；在防火墙规则层丢弃 `echo-request`，不依赖修改 `/proc/sys`）；
  - `default_deny_v4` / `default_deny_v6`（双栈统一联锁；开启前**强制先执行实时宿主机快照扫描**，若检测到外层存在冲突的 `ufw`/`firewalld` 管理器则拒绝开启，防止双防火墙打架）；
  - `ssh_port`（**重写定稿：在面板按节点手动填写，默认 `22`**，不再依赖非 root 受限的 `ss -ltnp` 自动探测；由面板据此生成最高优先级 `Priority=1` 的 SSH 保护/白名单规则）；
  - 自定义规则上限 **200 条**：`action`（`allow`/`deny`）、`protocol`（`tcp`/`udp`/`both` 自动拆分）、`port`（`*`/单端口/区间）、`source`（空/IP/CIDR 须与栈匹配）、`stack`（`v4`/`v6`）、`priority`（1..9999，默认 100）、`comment`（≤120 字）、`origin`（`web`/`imported`/`inbound`/`file`/`host`）。
- **存量规则扫描与接管（`snapshot` / `adopt`）**：扫描宿主机现有非托管规则，展示可接管项，导入为 `imported` 规则；先确保新规则成功应用后，再按需禁用宿主机原规则。
- **防失联看门狗与自愈持久化**：
  - 每次 `Apply`/`Adopt` 后，Agent 在 **6 秒内**拨号探测面板连通性，若失联**立即自动回滚**至修改前宿主机快照并返回 `rolled_back`；
  - 落地开机自启 systemd 单元 `lite-plus-firewall.service` 及配置快照；运行期每 1 秒监测网卡双栈变化、每 3 秒校验规则是否被外部清空或顶替并自动恢复。

### 3.2 动态服务防护（`protection`，Linux nftables 专属）
- **独立高优先级表**：`table inet liteplus_protection`，`chain input` 钩子优先级 **`-200`**（早于静态防火墙 `-150`）。
- **核心数据面执行顺序**：
  1. `iif lo return`
  2. `ct state established,related ct direction reply return`（放行本机主动外连的回包，**但能立刻掐断已被封禁 IP 已建立的入站连接！**）
  3. `ip saddr @wl4 return` / `ip6 saddr @wl6 return`（白名单）
  4. `ip saddr @ban4 drop` / `ip6 saddr @ban6 drop`（支持超时自动过期与 `-1` 永久封禁）
  5. 按策略顺序执行 L4 限速/并发规则（`observe` 仅计数、`enforce` 计数+丢包）：
     - **SYN 速率限制**：`syn_rate`（包/秒）+ `syn_burst`（突发包数），60s 动态计量表；
     - **单 IP 并发 TCP 限制**：`conn_limit`（`ct count over N`）。
- **日志源与 L7 攻击检测**：
  - 支持 4 种解析器：`caddy_json`、`nginx_combined`、`nginx_json`、`sshd`（文件 tail 或 `journal:sshd`；每节点最多 1 个 `sshd` 源，禁止重复计数）；支持文件 inode 轮转追踪与游标持久化。
  - **两类 L7 检测器**（固定时间窗计数器，50,000 键上限）：
    - 高频请求 / SSH 爆破：`request_threshold` 次 / `request_window_sec` 秒；
    - 路径扫描：`paths`（精确或前缀匹配）+ `path_status`（HTTP 状态码列表）达到 `path_threshold` 次 / `path_window_sec` 秒（`sshd` 源自动清空路径字段）。
  - **反代安全约束**：日志源标记 `deploy_mode = "proxy"` 时，禁止关联 `mode = "enforce"` 策略（仅可观察，防止把反代/CDN 自身 IP 封禁）。
  - **封禁时长**：默认 `600s`；`< 0` 表示永久封禁（`9999-12-31`）。
- **白名单联动解封**：将某 IP 加入白名单保存后，自动撤销本节点及所属防护组内该 IP 的全部活跃封禁并下发解封指令，且阻断该 IP 的共享封禁广播。
- **跨节点防护组（Protection Groups）**：
  - 组内成员需均为 Linux 且 nftables 就绪；
  - 任一成员触发 `enforce` 封禁命中（非白名单），面板递增组版本号并向组内**其他全部成员**广播 `protection.ban`（`reason_type = "shared"`），队列满时降级推全量 `protection.group_snapshot`；
  - **严格解封区分**：本地自动封禁可本地解封；属于联动组的封禁必须走组内解封（写 `ProtectionRevoke` 撤销时间戳并全组广播解封）；
  - **成员离组与删组**：移出成员记录 `ProtectionGroupLeave` 并下发空快照清空共享封禁（离线成员上线后补推直到 ACK）；删组时先清空全部成员共享封禁，再自动剥离所有节点策略中的 `group_id` 并重推。
  - **数据留存上限**：每节点最多存 20 条观察命中、50 条封禁记录，已撤销/过期活动留存 7 天，撤销记录留存 30 天。

---

## 4. 模块三：VPS 探针监控、流量账本、Ping 与回程/被墙监测

### 4.1 服务器管理与探针生命周期
- **新建服务器自动挂载**：生成 UUIDv4 + 22 位 Base62 均匀随机 Token，自动加入所有 `default_on = true` 的 Ping 任务、负载告警规则、默认通知策略，以及所有 `apply_to_new = true` 的回程监测模板。
- **组织与展示**：多标签（`;` 分隔）、拖拽跨页排序（`weight`）、按地区自动插队排序（`auto_order_new_clients_by_region`）、国家/地区覆写（`region_override`）、公私双备注、隐藏节点（访客不可见）、带宽文本自动规范化（`100Mbps` → `100 Mbps`）；**全系统彻底去掉「服务器分组」概念**。
- **零停机 Token 轮换**：生成新 Token，旧 Token 自动进入 **24 小时宽限期**（`previous_token_expires_at`）；宽限期内禁止二次轮换；**一旦 Agent 首次使用新 Token 认证成功，立即提前清除旧 Token 结束宽限期**。
- **在线配置管理（`DeploymentProfile`，25 项参数）**：
  - 安装期参数（平台 `linux`/`windows`/`macos`/`docker`、忽略证书、从网卡读 IP、GitHub Proxy、自定义目录与服务名）→ 自动拼装四平台一键安装脚本；
  - 运行期参数（内存含 Cache、开启 GPU、NIC 黑白名单、挂载点白名单、上报间隔 `1..3600s`、月度流量重置日/时刻/时区）→ 版本号递增推送 `agent.config.apply`，支持收编存量节点的上报配置并跟踪下发状态（`saved`/`sent`/`applied`/`failed`）。
- **删除服务器完整级联**：封堵新指标写入 → 入队异步指标库清理 → 删代理节点、回程任务/状态/事件/样本/可达性、通知/账本/校准/部署/防火墙/防护记录（历史消费流水保留用于年度对账，亦可手动删除）→ 从多机 Ping/负载规则摘除 UUID → 重载调度器。

### 4.2 实时探针采集与 21 项内置指标
- **采集项**：CPU（使用率/核心/物理核心/型号/架构）、多 GPU（均载 + 单卡利用率/显存/温度，支持 NVIDIA `nvidia-smi` 与 AMD `rocm-smi`/sysfs）、内存（Linux 默认仿 htop 扣除 Cache/Buffers/SReclaimable 加回 Shmem，可选含 Cache）、Swap、Load 1/5/15、磁盘（剔除虚拟/容器挂载，自动去重 ZFS 池与 Btrfs subvolume/qgroup）、实时网速与累计总流量（剔除 `docker`/`veth`/`br`/`lo` 等虚拟网卡）、TCP/UDP 连接数（Linux 直读 `/proc/net/*`）、进程数、Uptime、双栈公网 IP（外网 7+4 探针或网卡直读）与 GeoIP（`ipinfo`/`mmdb`/`ip-api`/`geojs`）。
- **时序指标存储（SQLite 自研压缩块 / MySQL / PostgreSQL）**：原始点留存 15 分钟，自动降采样 3 级 Rollup（`1m` 留 48h、`5m` 留 14d、`1h` 留 14d，含 count/sum/min/max/t-digest 分位数），支持每指标独立配置留存天数及 SQLite ↔ MySQL/PG 在线迁移与 `VACUUM`。

### 4.3 流量统计口径、跨重启账本与人工校准
- **5 种计费流量口径（`traffic_limit_type`）**：`sum`（上+下，默认）、`max`（取大）、`min`（取小）、`up`（仅上行）、`down`（仅下行）。
- **防重启与毛刺增量算法**：
  - Agent 端每 2s 采样、每 10 分钟及优雅退出时原子落盘 `net_static.json`（留存 31 天），按月重置精确时刻切分周期；
  - 面板端识别双方向同时下跌且 30 分钟内未恢复为真实重启重置；单方向短暂下跌在 30 分钟内恢复时自动拼接差值；存储增量超过 `4 × 直减差值 + 64 MiB` 时自动削峰保护。
- **日账本与非零点重置首日跟踪**：
  - `traffic_daily_ledgers` 按北京自然日落盘精确 `(up, down)`（留存 31–35 天），解耦于短期监控留存；
  - 当重置时刻**不是**北京 `00:00:00` 时，`traffic_cycle_first_days` 单独增量累积首个半天的精确流量，跨天后封口（`sealed = true`）。
- **非破坏性人工校准（`traffic_calibration_adjustments`）**：
  - 绝不篡改原始指标与日账本，按差额写入带符号调整行：`delta = 目标流量 - 当前周期有效流量`；
  - `delta > 0`：全额计入今日；`delta < 0`：从今日起向周期首日逐日倒扣，保证每日净值 ≥ 0；
  - 校准结果同步作用于：**流量超限告警、公开面板累计流量展示、定时流量报表、仪表盘每日/每小时流量图**。

### 4.4 「网络监控」双标签页、`zstaticcdn.com` 深度集成与告警状态机全集

- **「网络监控」页面结构（纯配置页 · 2 个 Tab × 双绑定视图切换，不展示实时延迟与结果列表）**：
  1. **Tab 1：`延迟监控`（TCPing / ICMP Ping / HTTPing）** 与 **Tab 2：`回程线路监控`（三网回程 + 大陆可达性）**；
  2. **双配置视图一键切换（实时双向同步并下发探针）**：
     - **`🖥️ 服务器视图`**：以每台 VPS 为卡片，一键勾选/取消勾选该服务器监听的监控目标（支持全选/清空，回程 Tab 附「大陆可达性联合判定」开关）；
     - **`📡 监控节点视图`**：以每个监控目标（如「北京电信」「上海联通」「Cloudflare」）为卡片，一键勾选/取消勾选监听该目标的服务器（支持全选/清空、新节点自动挂载、移除目标，回程 Tab 可直接设定「期望基准线路」）。
  3. **深度集成 `https://www.zstaticcdn.com/` 全国三网节点库**：
     - 后端与前端内置全国 31 省/直辖市 × 三网（电信 `ct` / 联通 `cu` / 移动 `cm`）× 双栈（`v4` / `v6`）的 `{省市代码}-{运营商}-{v4|v6}.ip.zstaticcdn.com:80` 索引库（支持中文省市、主要城市别名、拼音首字母模糊检索）；
     - 新增/编辑监控目标弹框（`.modal-md`）中直接输入如 **「北京电信」** 即可秒级联想带出 `bj-ct-v4.ip.zstaticcdn.com:80` 并自动推荐 **`TCPing :80`**（避免部分节点禁 ICMP 导致误报），亦支持直接手填自定义目标，且在服务器视图与监控节点视图均支持随时编辑/改名并保留原服务器绑定关系。

| 监控模块 | 核心参数与默认值 | 精确触发与恢复规则 |
|---|---|---|
| **离线 / 上线告警** | 每节点 `enable`、`grace_period`（默认 `180s`） | 首次连入抑制上线告警；宽限期内重连取消离线且不发上线告警；面板关机抑制离线；超过宽限期确认离线后发 🔴，再次连入发 🟢 并附精确离线时长。 |
| **负载告警** | 支持指标：`cpu`/`gpu`/`load`/`temp`/`ram`/`swap`/`disk`/`net_in`/`net_out`（Mbps）；`threshold`(80)、`ratio`(0.8)、`interval`(15m) | 窗口 `[now-interval, now]` 内满足 `值 >= threshold` 的样本数 `>= max(1, ceil(样本数 × ratio))` 触发 ⚠️（按 `interval` 冷却重复通知）；恢复后发 ✅；修改规则核心字段自动重置指纹与静默状态。 |
| **阶梯流量告警** | 起始阈值 `traffic_limit_percentage`（默认 `80%`）、步长 `traffic_reminder_step`（默认 `5%`） | 每分钟检查：`>=80%` 起每跨过 5% 发一次 ⚠️，达 `100%` 发满额告警；周期重置导致当前档位低于缓存档位时自动归零。 |
| **定时流量报表** | 固定推送时刻 `traffic_report_time`（默认北京 `00:00`）；每机可独立选日/周/月及含流量/含账单 | 日报统计昨日、周报周一推上周（周一～周日）、月报 1 日推上月；所有符合条件机器合并为**一条汇总消息**（含分机明细 + 总计行）；支持手动触发今日实时报表。 |
| **Ping 丢包告警** | `window_seconds`(60s)、`loss_threshold`(5%)、`minimum_samples`(1)、`cooldown`(300s) | 每 15s 检查；样本数达标且 `丢包率 > 阈值` 触发 ⚠️（冷却内不重发）；回落 `<= 阈值` 且曾发过告警则发 ✅ 恢复。 |
| **Ping 延迟异常（固定 + 自适应 EWMA）** | `window`(300s)、`min_samples`(30)、`cooldown`(1800s)；自适应默认偏差 `±25%`、基线窗 `24h`、基线最小样本 `30` | **4 态基线机**：`warming`（历史窗口中位数达标转 `ready`）→ `ready`（`avg >= high` 或 `0 < avg <= low` 触发告警并转 `frozen`；正常且窗口覆盖 ≥80% 且**均值/最小/最大全在区间内**时按 `0.9×旧 + 0.1×均` 平滑更新）→ `frozen`（告警期锁死基线，支持高低方向反转即时通知）→ `recovery_hold`（恢复后观察 1 个完整窗口且干净才回 `ready`）。 |
| **回程线路监测** | 三网（`mobile`/`telecom`/`unicom`）、IPv4/IPv6、10 种线路（`CMIN2`/`CMI`/`CMNET`/`CN2 GIA`/`CN2 GT`/`163`/`CUG VIP`/`CUG 优化`/`9929`/`4837`）、`interval`(180s)、`switch_confirm`(2)、`recovery_confirm`(3) | Agent 纯 Go 原始 ICMP/ICMPv6 Traceroute（30 跳，900ms/跳）；三级 ASN 分类（本地签名 2s 热载 → GitHub BGP 前缀 2h 刷新 → Cymru/RIPEstat/BGPView 实时降级）；连续 `switch_confirm` 次非预期发**一次**切线通知（不重复刷屏）；连续 `recovery_confirm` 次回预期发**一次**恢复通知；支持模板与 `apply_to_new`。 |
| **大陆可达性（疑似被墙联合判定）** | 按 `(节点, IP版本)` 聚合开启该项的回程任务，**必须关联同节点 Ping 任务** | **基线选举**：目标可达或同末端锚点在最近 3 次中出现 ≥2 次即建立基线；<br>**单运营商异常**（需**同时满足**）：回程路径截断（在基线末端前中断且尾部 ≥3 跳超时）比例 **≥90%**（至少 2 样本）**AND** 关联 Ping 窗口丢包率 **≥90%**（至少 2 样本）；<br>**节点判定**：Agent 在线且 **≥2 个运营商同时异常** → 先入 `observing` 确认，再次命中转 `suspected_blocked` 发告警（3 运营商同时异常标 `high_confidence = true`，按冷却重报）；≥2 个运营商连续恢复达 `recovery_confirm` 次后发恢复通知。 |
| **告警中心与静默** | 汇聚 4 类：`offline`、`load`、`latency`（丢包+延迟）、`return_route` | 支持 5 档静默：`off` / `24h` / `3d` / `7d` / `forever`；静默拦截告警与重报，**永不拦截恢复通知**。 |

---

## 5. 模块四：成本中心与账单/续费管理详尽规格

### 5.1 财务内核、实付流水账本与汇率机制
- **定点微元 + 精确分数**：所有金额以 `int64` 微元（`1,000,000 = 1.000000`）存储，全程 `big.Rat` + 半入舍入（零浮点漂移）；支持所有 ISO 4217 货币与旧符号归一化，前端全局切换 `CNY` / `USD` 展示。
- **汇率快照**：每 **6 小时**从 Frankfurter 拉取 USD 基准汇率（必含 `USD/CNY/EUR/GBP/CAD/HKD` 6 币种），4 档鲜度：`latest`（≤72h）、`cached`（≤7d）、`expired`（>7d）、`unavailable`。
- **简洁实付流水账本（`billing_records`，收付实现制，彻底取消不可变价格版本与每日按秒计提）**：
  - 历史消费完全按**实际付款日**记账：每次自动/手动续费、`ip_change`（更换 IP）、`traffic_reset`（流量重置）、`one_time`（一次性/其他费用）均写入一条清晰记录 `(id, server_id, paid_date, type, amount_micros, currency, fx_rate_usd, note)`；
  - 仪表盘「本月费用」「续费日历」与成本中心「费用预览（月/日视图 + 列表）」**共用同一份 `billing_records` 数据源**，退款或误录直接删除该流水即全站同步重算，零复杂度。

### 5.2 核心公式与费用预览
- **计费月数映射**：`30d`→1、`90..92d`→3、`180..184d`→6、`365..366d`→12、`730..731d`→24、`1095..1096d`→36，其余 `max(1, (days+15)/30)`。
- **剩余预付价值（实时计算）**：仅限周期性有限到期服务器，直接按服务器当前周期价与剩余时长计算 `PriceMicros × remainingNanos / (BillingCycleDays × 24h)` 并按最新汇率折算展示币种；同时统计 30 天内到期台数。
- **每 T 流量单价（`PricePerTBCNY`）**：
  $$\text{PricePerTBCNY} = \frac{\text{PriceMicros} \times 1024^4}{\text{billingCycleMonths} \times \text{trafficLimitBytes}} \times \frac{\text{rate}_{\text{CNY}}}{\text{rate}_{\text{currency}}}$$
  以人民币/TiB 展示（免费、一次性、无流量上限或缺失汇率时为空）。
- **月度 / 年度消费汇总与同比**：直接按 `billing_records.paid_date` 聚合各月/各年实付总额、消费构成与服务器支出排行；年度对比自动计算 `YoY = (今年 - 去年) / 去年 × 100%`。
- **费用预览（历史消费 · 单行 Tab 操作栏 + 上: 左汇总与构成大卡 / 右轻量日历 + 下: 全宽列表）**：
  - 成本中心顶部将 **Tab 切换**（`费用预览（历史消费）` / `下月续费计算器`）与 **`CNY / USD` 切换、实时汇率、`+ 新增消费记录`** 合并于同一行，避免多层堆叠；
  - **上半区左右分栏（等高对齐）**：
    - 左侧 5 列为 **1 张统一汇总与构成大卡**：顶部大字主视觉（周期实付消费总额 + 原币种金额）、中段 3 列紧凑指标条（周期入账笔数 / 月均或日均消费 / 周期待续费）、下半区动态 **费用类型构成占比条**（续费 / 换 IP / 流量重置 / 一次性）与 **服务器支出排行**；
    - 右侧 7 列为 **轻量风格交互式消费日历（支持「月视图 / 日视图」切换）**：
      - **月视图**：按自然年展示 `1月–12月` 12 个柔和底色月格（选中项蓝框高亮），显示月度实付汇总、笔数、相对占比条及待续费角标；单击筛选下方明细，双击或点「切到该月日视图」直接下钻该月每日明细；
      - **日视图**：按单月展示 7 列每日格子，绿色标出当日历史实付金额、橙色标出待续费；单击任意日期即过滤下方列表至当日流水，再次点击恢复整月；
  - **下半区全宽消费明细列表**：支持按类型（全部 / 周期续费 / 更换 IP / 流量重置 / 一次性·其他 / 待续费）与服务器二次筛选，展示原币种与折算金额；**取消复杂的红冲作废机制，退款或误录直接点击行内「删除」移除该记录并即时重算汇总**。

### 5.3 下月/指定月续费账单计算器（`renewal-plan`）
- 默认目标月为**下个北京自然月**，支持选择当月起未来 12 个月（附本月/下月/下下月快捷芯片）。
- **月末截断顺延算法**：
  - 周期分桶：`27..32d`→1月、`87..95d`→3月、`175..185d`→6月、`360..370d`→12月、`720..750d`→24月、`1080..1150d`→36月、`1800..1850d`→60月；
  - 始终从原始到期锚点 `anchor` 计算第 `step` 期，日期取 `min(anchorDay, 目标月最后一天)`（例如 12月29日 → 1月29日 → 2月28日 → 3月29日，**绝不因 2 月永久漂移到 28 号**），保留原时区墙钟时刻；
  - 早已过期且早于目标月的机器自动排除；同月多次续费自动汇总为 `renewal_count`（`×N` 徽章）；标注 `overdue`/`projected`/`auto_renewal`。
- **交互式选续费**：默认全选，前端可逐台取消勾选不续费机器（重写建议持久化至后端），使用整数微元精确实时重算 4 项 KPI：**应付总额、全续费总额、节省金额、原币种明细合计**。

### 5.4 附加费录入、简洁删改、自动续费与到期提醒
- **附加费 / 一次性费用录入与直接删除（取消红冲机制）**：在「成本中心 → 费用预览」右上角通过 **`+ 新增消费记录`** 弹框即可随时录入 `ip_change`（更换 IP）、`traffic_reset`（流量重置）、`one_time`（一次性/其他费用）或手动补录续费，支持按原币种（USD/CNY 等）录入并按实时汇率折算；**不引入复杂财务红冲作废，若发生退款或误录，直接在消费明细列表中删除该条记录即可即时重算周期汇总与日历数据**。
- **自动续费（每分钟 + 节点上线触发）**：仅对 `auto_renewal=true`、有限到期、周期 >0 且**当前在线**的到期机器生效；若超期超过 30 天则先重锚至今日日期再推进（DST 安全），使用乐观锁 `_match_expired_at` 防并发重复续费，完成后发 🔄 通知。
- **到期提醒（每日 `09:00 CST`）**：汇总提前 `lead_days`（默认 7 天）内即将到期的全部服务器发送 ⏳ 提醒。

---

## 6. 模块五：认证安全、通知引擎、仪表盘、主题、反代与备份恢复

### 6.1 认证、密码学与安全防线
- **密码**：Argon2id（`m=32MiB, t=3, p=1`）+ 全局单并发信号量防低配机哈希 OOM；密码策略 ≥8 字符且含大小写字母与数字。
- **防爆破限流**：`(IP, 用户名)` 3 分钟 5 次失败锁定；Passkey 选项接口 3 分钟 20 次、验证接口 3 分钟 5 次。
- **2FA（TOTP）**：SHA1/6位/30s/±1 窗，密钥 AES-256-GCM 加密存库，单调递增 `two_factor_counter` 严防 30s 内重放。
- **WebAuthn Passkey**：支持无用户名可发现登录、多设备增改删、步进确认与**最后登录方式防锁死校验**（剩余可用登录方式数不可降为 0）。
- **OAuth2 / OIDC**：支持 `github`、`generic`（自定义端点/Scope/ID字段）、`qq` 登录与绑定解绑。
- **Session 与 Site API Key**：Session Cookie（HttpOnly/SameSite=Lax）存库为 `HMAC-SHA256` 哈希，默认 TTL `24h`（可配 `60s..30d`），绝对过期 + 闲置过期双检查 + `/api/session/touch` 滑动保活；Site API Key（≥12位）允许读取/自动化运维但强禁敏感账号/安全/备份/Token/防火墙操作。
- **私有站点与跨域**：支持 `private_site` + 临时分享口令 `temp_key`；热重载 CORS 与 WebSocket Origin 白名单；结构化 4 语言审计日志留存 30 天。

### 6.2 通知引擎（首版聚焦 Telegram Bot 单通道 + 4 类核心事件）
- **首版通知通道（仅实现 Telegram Bot，架构预留多通道扩展接口）**：
  - 配置项：`bot_token`（AES-256-GCM 密文存储）、`chat_id`、可选 `message_thread_id`（支持群组话题）、可选自定义 API 反代端点（默认 `https://api.telegram.org`）；单次推送失败自动退避重试最多 3 次，支持一键发送测试消息；
  - *(注：Email / Bark / Webhook / ServerChan / Goja JS 等扩展通道在后端保留 `Notifier` 接口抽象，首版界面与实现不做冗余堆砌。)*
- **首版 4 类核心通知事件（均支持独立开关）**：
  1. **管理员登录通知**：账号密码 + 2FA / Passkey 登录成功或触发 3 分钟 5 次失败锁定时即时推送（含来源 IP、时间与方式，不受静默拦截）；
  2. **机器上线 / 下线通知**：按 `grace_period`（默认 `180s`）防抖；首次连入抑制上线通知、宽限期内重连取消离线、面板关机抑制离线；确认离线发 🔴，恢复上线发 🟢 并附精确离线时长；
  3. **续费与到期提醒**：每日 `09:00 CST` 汇总推送提前 `lead_days`（默认 `7` 天）内即将到期的服务器（⏳），以及在线机器自动续费完成通知（🔄）；
  4. **回程切线与线路恢复（定时探测 · 相同异常严格仅通知 1 次）**：探针按固定间隔（默认每 `180s`）定时执行三网回程检测，采用**状态变化触发（Edge-Triggered）+ 异常状态去重**——连续 `switch_confirm`（默认 `2`）次检测到非预期线路时**仅发 1 次切线通知**，后续定时检查只要仍是相同异常状态一律静默不重复刷屏；直到连续 `recovery_confirm`（默认 `3`）次切回预期线路时，再**仅发 1 次恢复通知**并重置状态。
- **全局静默**：支持 5 档静默（`off` / `24h` / `3d` / `7d` / `forever`），静默仅拦截新告警与到期提醒，**永不拦截恢复通知与登录安全通知**。

### 6.3 仪表盘、CF 主题适配、反向代理与备份恢复
- **可编排仪表盘（紧凑 12 列网格 · 2/1/1 日历与图表布局 · 默认去掉三网回程卡片）**：
  - 顶排 4 列精简汇总卡：`服务器状态` / `今日流量概览` / `数据库占用` / `本月费用`；
  - 次排紧凑状态条：左 6 列（2 格）`时延监测概览`（平均时延/监测目标/丢包告警 + 近 6h 趋势线）+ 右 6 列（2 格）`监测告警概览`（离线/负载/延迟丢包/即将到期，**默认不展示「三网回程状态」卡片**），与顶排 4 KPI 及下半区严格中缝对齐；
  - 下半区 **`2 / 1 / 1` 布局**：**左侧 6 列通高**为交互式 **`续费日历`**，**右侧 6 列上下堆叠**两个图表——上为 `今日实时流量`（每小时累计上传/下载双曲线）、下为 `每日计费流量`（最近 30 天柱状图），左右等高对齐；
  - **续费日历增强（支持查看过往续费记录）**：合并成本中心历史账单流水与当前待续费到期日——**绿色标记展示过往已续费笔数与金额**，**橙色标记展示即将到期台数**；支持向前翻月查询过往续费明细与月度实付汇总，并支持对即将到期条目快捷标记已续费。
- **公开探针主题适配（迁至 CF Pages，主控不再维护外部主题市场与 MJPEG）**：
  - 主控端专注私密管理后台，去掉原版沉重的外部主题市场下载器、`managed/raw/redirect` 三态主题管理与 `/api/mjpeg_live` 流；
  - **CF 端原主题兼容层**：CF Pages Functions 在边缘模拟原版只读脱敏 API（`/api/public`、`/api/nodes`、`/api/recent`、`/api/records/load`、`/api/records/ping`，底层全部直读 CF KV `probe:live`/`probe:history`/`probe:meta`），使得原 **`Lite-Theme`** 等既有公开探针静态主题包无需大改即可直接部署至 CF Pages 根目录 `/` 运行。
- **反向代理集成**：内置 HTTPS 监听（默认 `:37888`，支持 HTTP 跳 HTTPS、证书热重载、一键复用 `nodemgt` 根通配符证书）+ 托管 `cloudflared`（Cloudflare Tunnel）启停守护。
- **两阶段事务备份与恢复**：
  - 导出：`full`（全量含 `metrics.db`）或 `config`（纯配置，剥离日志/会话/流水/历史监控并重置告警时间戳），使用 SQLite 在线快照 API 保证热备一致性；
  - 恢复：支持最大 4 GiB 分片上传，重启时执行原子目录交换 + `PRAGMA quick_check(1)` + 密钥解密自检 + 失败自动回滚（保留 `pre-restore-*.zip`）；版本升级自动生成 `upgrade-*.zip` 兜底备份。
- **安装、调优与自更新**：
  - 面板支持首次安装向导 `/install`（建管理员/外接指标库/备份恢复）、systemd & OpenWrt 安装脚本与独立健康探测自动回滚自更新；
  - Agent 安装脚本自动建非 root 用户 `lite-agent` + 最小 Linux Capabilities（`CAP_NET_ADMIN`/`CAP_NET_RAW`/`CAP_NET_BIND_SERVICE`），自动执行系统安全调优（journald 50M、≤2G 内存建 1G Swap、按内存分档调优 TCP 缓冲与 `fq+bbr`），运行期关闭 THP 并对低内存机器自动管理 `GOMEMLIMIT`（有代理入站时动态抬升上限防 GC 抖动）。

---

## 7. 模块六：重写新增核心功能详尽规格（AI / 出站测速 / CF 探针 / SSH / 自动化建站与安全沙箱）

### 7.1 AI 原生控制接口（核心 API + 专用 CLI + 精简 MCP）

- **设计目标**：让 AI Agent（编码 Agent / 运维 Agent / 对话客户端）通过正规控制面执行增删改查，**彻底杜绝 AI 直接改 SQLite 数据库导致绕过防火墙联动、密钥加密、配置下发、CF KV 同步与审计日志**。
- **双形态接入架构**（业务逻辑 100% 沉淀在后端 Service 层，对外同时薄封装两种入口）：
  1. **专用 CLI（`lite-ctl`）**：适合编码/终端型 AI Agent。默认支持 `--json` 机器可读输出与 `--json-file` 复杂入参，按需 `--help` 渐进式发现，极低 Token 占用，天然支持管道/批量编排。
  2. **精简高内聚 MCP Server（Streamable HTTP / SSE）**：适合对话客户端与远程无终端环境。收敛为 **10～15 个意图级复合工具**（避免几十个细碎工具挤爆上下文），强 JSON Schema 约束。
- **意图级复合工具清单示例**：
  - 查询与诊断（只读）：`list_servers`、`get_server_metrics`、`list_inbounds`、`list_outbounds`、`probe_outbound_latency`、`test_route`、`query_traffic_stats`、`get_billing_renewal_plan`、`list_active_alerts`、`get_audit_logs`。
  - 编排与变更（可写）：`upsert_inbound`（一站式完成建入站 + 自动配证书/REALITY + 防火墙联动 + 单 IP 限流 + 推送）、`upsert_outbound`、`upsert_route`、`manage_user_grant`、`manage_firewall_rule`、`toggle_ssh_access`。
- **AI 友好四大强制规范**：
  1. **`dry_run: true` 预演模式**：所有变更类接口均支持预演，返回“将修改的数据库实体、将下发的防火墙/代理规则 diff、受影响节点/用户数、风险警告（如落地机开单 IP 限流）”，不实际落库与推送。
  2. **自解释结构化报错**：统一返回 `{ "code": "...", "field": "...", "message": "...", "suggestion": "...", "allowed_values": [...] }`，让 AI 一次定位并自动修正参数。
  3. **幂等键（`idempotency_key`）**：创建与变更操作支持幂等防重，避免 AI 重试产生重复规则/入站。
  4. **分级 AI Scoped Token 与独立审计**：
     - 权限分级：`ai:read`（仅查询/诊断/测速）、`ai:operate`（允许增改入站/出站/路由/用户授权/测速，**禁止删除服务器、修改管理员密码/2FA、导出完整备份、读取明文私钥**）、`ai:admin`（显式授权全权限）。
     - 审计日志强制记录 `actor_type = "ai"`、`token_id`、`client_name`（CLI/MCP）与完整入参摘要。

---

### 7.2 出站延迟与端到端协议连通性探测

- **触发入口**：出站列表页、出站编辑弹框（**支持未保存前直接传临时表单配置“先测再保存”**）以及 AI CLI/MCP 工具；默认按需手动触发。
- **双指标探测模型（Agent WebSocket RPC `proxy.outbound.probe`）**：
  1. **指标 A — 真实代理协议端到端延迟（推荐主指标）**：
     - Agent 在内存中按传入的 `OutboundSpec` 临时实例化该出站（完整支持 `vless`/`vmess`/`trojan`/`shadowsocks`/`hysteria2`/`tuic`/`anytls`/`socks`/`http`），发起真实 HTTP GET 至测速目标（默认 `https://www.gstatic.com/generate_204`，支持自定义，单次超时默认 `8s`）。
     - **一次同时验证**：网络连通性 + 落地防火墙放行 + 协议/密码/UUID/SS-2022 密钥正确性 + TLS/REALITY 握手 + 落地机外网出口可用性。
  2. **指标 B — 纯 TCP 握手延迟（辅助定界指标）**：
     - 同步测量源节点到出站 `address:port` 的纯 TCP 建连 RTT，用于快速定界问题究竟出在「网络/防火墙阻断（TCP 不通）」还是「代理协议/凭据/TLS 配置错误（TCP 通但 204 失败）」。
- **多节点出站延迟矩阵**：
  - 若一条出站绑定了多台线路机（`node_uuids`），面板**并行下发**至所有在线关联节点（离线节点直接标 `offline`），逐节点返回结构化结果：
    ```json
    {
      "node_uuid": "...",
      "node_name": "美国-ps2",
      "ok": true,
      "tcp_rtt_ms": 42.3,
      "http_rtt_ms": 118.6,
      "egress_ip": "70.133.244.132",
      "error_category": "",
      "error_detail": ""
    }
    ```
  - **标准化错误分类（`error_category`）**：`dns_failed` / `tcp_timeout`（大概率防火墙丢包或限流）/ `tcp_refused` / `tls_handshake_failed` / `auth_failed` / `http_timeout` / `unsupported_protocol` / `agent_offline`。

---

### 7.3 公开探针状态页推送至 Cloudflare KV + CF Pages

- **设计定位**：满足公网随时查看全部服务器在线态与基础监控，**主控面板本身无需向公网暴露任何公开探针接口**；不追求秒级实时（需要实时监控直接登录主控面板），完全复用现有订阅的 **CF KV + CF Pages 免费额度**。
- **三层 KV 键设计与免费配额预算**（CF KV 免费版：每日 1,000 次写入 / 100,000 次读取）：

| KV Key | 推送内容 | 推送频率 | 每日写入估算 |
|---|---|---|---|
| `probe:live` | 全部公开节点的在线状态、最近心跳时间、CPU/内存/Swap/磁盘使用率、实时上下行速率、本月流量进度与限额、最新 Ping 延迟/丢包、回程线路当前状态 | 默认每 **3 分钟**节流推一次（可配置 1～10 分钟）+ 节点**上下线/回程切线突变**时 5 秒防抖即时推 | ~480 次/天（含突变 < 550 次） |
| `probe:history` | 全部公开节点最近 24h 精简负载/Ping 延迟/丢包采样点（合并单 Key 压缩存储，或按组聚合避免每节点单独写） | 每 **30 分钟**推一次 | 48 次/天 |
| `probe:meta` | 站点标题、描述、标签、公开节点基础硬件规格（CPU/内存/磁盘/OS/地区/带宽/排序） | 仅服务器/站点设置变更时推送 | < 10 次/天 |
| *(合计)* | 加上现有订阅增量推送（通常 < 50 次/天） | — | **~600 次/天（稳居免费 1,000 次上限内）** |

- **严格脱敏边界**：推送至 CF KV 的探针数据强制剔除：`hidden == true` 的节点、真实公网 `ipv4`/`ipv6`、私密 `remark`、Agent Token、价格/成本/账单敏感信息（除非后台显式勾选允许公开到期天数）。
- **CF 端原有主题兼容与页面对齐 `Lite-Plus` 根目录（`Lite-Theme`）**：
  - CF Pages Functions 边缘提供与原版兼容的只读脱敏 JSON 接口（直读 `probe:live`/`probe:history`/`probe:meta`），原 `Lite-Theme` 等既有主题包可直接适配部署在 CF Pages 根路径 `/`；默认内置呈现：
    1. **顶部导航栏**：站点 Logo / 名称、搜索框、KV 快照更新时间指示、深浅色外观切换；
    2. **顶部全球运行态势 Hero 卡片**：左侧 `SYSTEM HEALTH`（在线率环形图 + 服务器总数/在线/离线计数 + 区域分布），右侧 `LIVE TRAFFIC`（总上传/总下载、聚合当前速率、基于 `probe:history` 的双曲线实时流量趋势图）；
    3. **服务器工具栏**：排序选择器（默认 / 在线 / CPU / 延迟 / 流量使用率）、月费估算显隐开关与卡片/紧凑列表切换（无服务器分组筛选）；
    4. **服务器状态卡片网格（参考现代卡片样式 + 实时联动「网络监控」延迟目标）**：
       - 顶部：国旗 + 节点名 + `OS · 架构` + 右上角在线绿点；
       - 速率区：大字号双列展示实时 `↑ 上传` / `↓ 下载` 速率及对应累计上下行流量；
       - 资源区：2×2 分色进度条（`CPU` 蓝 / `内存` 紫 / `存储` 橙 / `负载` 绿）；
       - **「网络质量 · 最近 1 小时」区块**：动态展示该服务器在「网络监控 → 延迟监控」中绑定的全部目标（如北京电信、上海联通、广东移动等），每条含左侧状态竖条、12 格 1 小时可用性心跳条与右侧实时延迟 `ms`；
       - 底部：本月已用流量进度条 + `X 天后重置` 倒计时 + 可选开关控制的月费/剩余天数估算栏（默认可隐藏私密价格）。
    5. **点击卡片居中详情弹框（`/server/{uuid}`）**：双标签展示「概览（脱敏规格 + 流量使用率 + 24h CPU/内存趋势）」与「网络监控（三网 Ping 延迟趋势 + 三网回程摘要）」。
- **同站托管与探针双页面隔离定稿**：与订阅共用同一个 CF Pages 站点与自定义域名，由 CF Pages Functions 服务端统一路由隔离：
  1. **页面 A — 根路径纯公开探针页（`/`）**：仅展示上述脱敏服务器状态卡片、网络质量与详情弹窗，**绝对不渲染任何「开启/关闭 SSH 端口」按钮、管理入口或隐藏路径字样**（纯只读公开展示）；
  2. **页面 B — 带 UUID 隐藏路径的管理探针页（`/<probe_admin_uuid>`）**：在「系统设置 → CF 凭证与订阅设置（公开 KV / 探针配置）」中直接填写或一键生成 `probe_admin_uuid`（同步写入独立隔离 KV 供 CF Pages Functions 校验，留空即关闭该入口）；与根路径共享同一套探针状态视图，**额外展示每台服务器的「开启/关闭临时 SSH 端口」开关/按钮与当前临时放行倒计时状态**；点击操作后经 CF Pages Functions 服务端 TOTP 2FA 校验下发指令；访问未匹配的 UUID 路径一律返回 `404`；
  3. **订阅分发路由（`/<sub_path>/<token>`）**：按 UA / `?target=` 返回对应客户端订阅或浏览器一键落地页。

---

### 7.4 SSH 端口默认白名单与 CF KV + 2FA 临时开门开关

- **核心安全模型**：所有受控 VPS 的 SSH 端口平时**对公网完全隐身**，仅允许登记过的可信 IP 访问；公网外出需要临时连接 SSH 时，在部署于 Cloudflare 的探针页面通过 **CF KV + CF Pages Functions 服务端 2FA 校验** 触发临时开门，并由 VPS 内核 `nftables` 按 TTL 到点自动关门。

#### A. 显式收紧开关（防新装探针失联）与登记 IP 白名单
- **按节点显式开关 `ssh_whitelist_enabled`（新部署探针默认 `false` 关闭）**：
  - **关闭态（新部署探针默认）**：不对该服务器的 SSH 端口实施公网封禁（保留外部 SSH 可达性，防止刚部署完探针还没核对白名单就把 SSH 关掉导致失联）；
  - **开启态（手动确认开启）**：才按面板手动配置的 `ssh_port`（默认 `22`，TCP）在底层生成 `Priority=1` 规则——「放行所有登记 IP/CIDR（`/32` 或 `/128`）+ 放行动态集合 `@ssh_temp4` / `@ssh_temp6` + 兜底 `DROP` 其他所有来源访问 `ssh_port`」，且**该规则不混显在防火墙 Tab 1 的常规端口列表中**，统一由 Tab 2「SSH 开放规则」独立管控。
- **两级可信 IP 登记表**：
  - **全局 SSH 可信白名单**：登记你的家庭固定 IP、跳板机 IP、面板 IP、NetBird/Tailscale 内网 CIDR 等，自动生效于所有开启 `ssh_whitelist_enabled` 的节点；
  - **单机追加白名单**：按需为单台 VPS 补充专属可信 IP/CIDR。
- **防锁死硬性校验**：
  - 开启某节点的 `ssh_whitelist_enabled` 前，强制校验全局+单机有效可信 IP/CIDR 至少有 **1 条**；
  - 始终保留 `ct state established,related accept`（开启瞬间不断开已有 SSH 会话）+ 6 秒面板连通性 Watchdog 自动回滚。

#### B. 2FA 密钥流转与 CF KV 架构（按确认方案）
```mermaid
sequenceDiagram
    participant Admin as 管理员 (后台一次性配置)
    participant Panel as 主控面板 (VPS)
    participant KV as Cloudflare KV
    participant Func as CF Pages Functions (服务端)
    participant Phone as 手机浏览器 (CF 探针页)
    participant Agent as 目标 VPS Agent (nftables)

    Note over Admin,KV: 【初始化配置】
    Admin->>Panel: 在面板后台生成 SSH 敲门 2FA 密钥与二维码
    Panel-->>Admin: 展示 otpauth:// 二维码（手机验证器扫码） + 密钥
    Admin->>KV: 将 2FA 密钥写入指定的 CF KV 键（仅服务端 Functions 可读）

    Note over Phone,Agent: 【公网临时开启 / 关闭 SSH】
    Phone->>Func: 打开隐藏入口 → POST { node_uuid, action: open|close, scope: my_ip|all, ttl_sec, totp_code }
    Func->>KV: 服务端读取 2FA 密钥 + 防重放槽位 + IP 限流计数
    Func->>Func: crypto.subtle 计算 HMAC-SHA1 校验 TOTP (±1窗)
    Note right of Func: 严禁把 2FA 密钥返回给前端 JS!
    Func->>KV: 写回 ssh:totp_guard 防重放 + 写入待执行指令 ssh:cmd_queue (含 CF-Connecting-IP, ttl, expires_at)
    Func-->>Phone: 返回「指令已入队，预计 10~15 秒内生效」
    Panel->>KV: 每 10~15 秒主动轮询只读 ssh:cmd_queue (约 5,760~8,640 读/天，免费额度 10 万读/天)
    Panel->>Panel: 校验指令未过期 & 未执行 + 记审计日志
    Panel->>Agent: WebSocket 下发 firewall.ssh_temp { action, ip/all, ttl_sec }
    Agent->>Agent: nft add element inet liteplus ssh_temp4 { <IP> timeout 30m }
    Panel->>KV: 清除已消费指令并更新执行回执 ssh:status:<node_uuid>
```

#### C. KV 键结构与强制安全规范
| KV Key | 读写方 | 用途与安全约束 |
|---|---|---|
| `ssh:totp_secret` | 管理员写入 / **仅 CF Functions 服务端只读** | 存储 Base32 编码的 TOTP 密钥（支持用户手工填入或由面板生成后一键同步）。**严禁任何公开 API 或前端代码读取或返回该键！强烈建议将其放在独立隔离的 KV Namespace 中，避免与公开探针/订阅 Token 共享权限。** |
| `ssh:totp_guard` | CF Functions 服务端读写 | 记录最近已使用的 30 秒时间槽（`last_used_slot`）防止同一 6 位动态码被重放，以及按源 IP 的失败计数（3 分钟内失败 5 次锁定）。 |
| `ssh:cmd_queue` | CF Functions 写 / 主控面板读并清理 | 存放待执行的开关指令数组：`{ cmd_id, node_uuid, action: "open"|"close", scope: "my_ip"|"all", client_ip: "<CF-Connecting-IP>", ttl_sec, created_at, expires_at }`（指令本身设置 **2 分钟过期**，防止陈旧指令被延迟误执行）。 |
| `ssh:status:<node_uuid>` | 主控面板写 / CF Functions 读 | 记录最近一次开门结果与当前临时开放截止时间（前端轮询展示“已对 `x.x.x.x` 开放至 `15:35`”）。 |

#### D. 开门参数与内核兜底策略
- **双页面入口隔离（生产硬性安全规范）**：
  - **根路径公开探针页（`/`）**：HTML/JS 中严禁包含任何 SSH 开关按钮或 UUID 路径配置；
  - **UUID 路径管理探针页（`/<probe_admin_uuid>`）**：管理员通过后台配置的隐藏 UUID 路径（建议收藏书签）进入带「开启/关闭 SSH 端口」按钮的探针页；UUID 路径用于隐藏管理 UI 防扫描器触发限流，真正的开关鉴权仍 100% 依赖 CF Functions 服务端对独立隔离 KV 的 TOTP 2FA 校验。
- **2FA 密钥写入方式**：支持面板后台生成二维码后通过 KV API **一键同步写入**独立隔离 CF KV，也支持展示密钥供管理员**手工粘贴**到 Cloudflare 控制台。
- **放行范围**：
  - `my_ip`（**默认推荐**）：自动取 Cloudflare 注入的不可伪造头 `CF-Connecting-IP`，仅对该单一公网 IP 放行 SSH；
  - `all`（可选）：临时放行 `0.0.0.0/0`（与 `::/0`），供他人或异地终端接入。
- **自动关门 TTL**：默认 **`30 分钟`**（可选 `15m` / `30m` / `2h` / `6h` / 手动关闭）。Agent 端直接写入 Linux `nftables` 带原生 **`timeout`** 的动态 Set（`ssh_temp4` / `ssh_temp6`），**到点由 VPS 内核自动剔除规则，即便主控面板断网宕机也绝不长期暴露 SSH**。
- **一键手动关闭**：随时可在主控面板或 CF 敲门页提交 `action: "close"` 立即清空目标节点的 `ssh_temp4` / `ssh_temp6` 集合。

---

### 7.5 CF DNS/DDNS 自动化、自动证书与独立伪装站管理

复用主控端集中凭证池中的最小权限 **`CF API Token`（仅授予指定域名 Zone 的 `Zone:DNS:Edit`，严禁使用 Global API Key）**，分别赋能 DNS 解析、证书签发与独立伪装站管理（不设黑盒“一键新机”向导，各模块按需分步清晰操作）：

#### A. Cloudflare DNS 自动解析与 DDNS
- **自动解析**：给节点绑定域名（如 `us-chi.example.com`）时，面板自动调用 CF DNS API 创建/更新：
  - `A` 记录 → 节点 IPv4（`proxied: false`，纯 DNS 解析）；
  - `AAAA` 记录 → 节点 IPv6（双栈节点自动补齐）。
- **动态 IP 跟随（DDNS）**：家宽或动态 IP 节点上报新公网 IP 时，面板自动更新对应的 CF `A`/`AAAA` 记录，并**同步联动刷新**引用该节点作为白名单中转机的落地防火墙规则。
- **解绑/删除清理**：删除节点或解绑域名时，支持勾选同步清理对应 CF DNS 记录，避免残留悬空记录。

#### B. 自动通配符证书匹配与下发
- 绑定域名后，面板自动查找覆盖该子域名的 `root` 通配符证书（如 `*.example.com`）：
  - **已存在**：直接绑定并秒级下发到节点 `/opt/lite-plus-agent/certs/`；
  - **不存在**：自动用同一把 `CF API Token` 走 Let's Encrypt ACME DNS-01 签发根通配符证书并下发。

#### C. 独立菜单「伪装站管理」、CF DNS 凭证复用与 Agent 内置轻量 Web Server（零 Caddy、零 root）
- **菜单边界**：伪装站与证书合并归属独立菜单 **「伪装站与证书」（双 Tab：`伪装站列表` / `证书与根证书`）**，入站表单的「高级」页保持纯净，仅放地址栈，不混入伪装站入口；配置完成后可在 REALITY 面板一键引用 `127.0.0.1:8443`、在 TLS 面板直接选用已签发的根/节点证书。
- **CF DNS API Token 集中管理与安全边界（伪装站不单独填 Token、绝不下发节点）**：
  - **主控端集中凭证池**：在「系统设置 / 域名与 CF 凭证」集中维护 1 个或多个按根域名（Zone）绑定的最小权限 `CF API Token`（仅授予 `Zone:DNS:Edit`，AES-256-GCM 密文落盘主控库），**Root 通配符证书签发、节点自动 DNS/DDNS 与伪装站三者共用**；
  - **伪装站弹框仅需“选/自动匹配凭证”**：新建伪装站输入域名时自动按后缀匹配对应 CF Token（支持多 CF 账号场景手工切换，或选择「不使用 CF 自动化」走纯手动解析），无需每个伪装站重复粘贴 Token；
  - **严格零泄露原则**：**Agent / VPS 端永远不存储、不接触任何 CF API Token**！所有 CF DNS 记录维护与 ACME DNS-01 签发均由**主控面板**完成，主控仅把签发好的证书与伪装站静态配置推送给 Agent。
- **同进程标准库实现**：Agent 内置基于 Go `net/http` + `crypto/tls` 的轻量静态伪装站，直接读取自有目录 `/opt/lite-plus-agent/certs/`，**完全无需在 VPS 上额外安装 Caddy/Nginx 或使用 root 权限**。
- **本地双回环 + 可选公网 80 监听模式**：
  1. **本地双回环回落模式（默认）**：同进程同时监听：
     - **`127.0.0.1:8443`（HTTPS，挂载真实域名证书）**：专供 **`AnyTLS + REALITY`**、**`VLESS + REALITY`**、**`VMess + REALITY`** 的 `reality.handshake` 未解密 TLS 回落；
     - **`127.0.0.1:8080`（纯本地明文 HTTP，不对公网开放）**：专供 **`Trojan + TLS`**、**`VLESS + TLS`（仅 Xray）** 的解密后 `fallback` 与 **`Hysteria2`** 的 `masquerade`；
     - **不支持回落的协议**（如 `AnyTLS + 普通 TLS`、`sing-box VLESS + TLS`、`VMess + TLS`、`TUIC`/`SS`/`HTTP`/`SOCKS`）前端自动隐藏/禁用回落配置。
  2. **公网 80 跳转模式（可选）**：利用已有的 `CAP_NET_BIND_SERVICE` 监听 `:80`，自动 `301` 跳转至 `https://<节点域名>`，让 80 端口探测呈现标准 Web 服务器特征。
- **证书热切换**：面板自动续期并下发新证书后，伪装站通过内存 `GetCertificate` 回调无缝切换证书，**零重启、零断连**。
- **防慢连接与快断连硬性规范**（彻底根治旧 Caddy 回落连接滞留 10s～30s+ 的线上问题）：
  - **禁用长连接**：`SetKeepAlivesEnabled(false)` + 响应头 `Connection: close`，发完静态响应立即主动断开 TCP；
  - **极短严格超时**：`TLSHandshakeTimeout=3s`、`ReadHeaderTimeout=3s`、`ReadTimeout=5s`、`WriteTimeout=5s`、`IdleTimeout=5s`（仅启 `h1`/`h2`，关闭 `h3`）；
  - **方法与包体限制**：仅放行 `GET`/`HEAD`（其余 `405` 立刻断连），`MaxHeaderBytes = 8 KiB`；
  - **独立并发隔离**：内置独立并发上限（默认 `128`），超限快速断连，绝不挤占主代理 FD/内存；重载停机截止时间 `500ms`。
- **静态模板库**：内置多套逼真静态站点模板（企业官网 / 技术博客 / SaaS 文档 / API 状态页，自动渲染节点域名与站名），同时支持面板上传自定义 HTML/Zip 包下发。

---

### 7.6 Agent 非 root 最小权限与 systemd 沙箱规范

所有受控 VPS 上的 Agent 均以专用非特权系统账号 `lite-agent:lite-agent` 运行，**运行期全程零 root**：

- **精确 3 个 Linux Capabilities（缺一不可，绝不多给）**：
  - `CAP_NET_ADMIN`：纯 Go Netlink 操作 `nftables`（静态防火墙、动态防护 `liteplus_protection`、SSH 临时放行集合 `ssh_temp4`/`ssh_temp6`）；
  - `CAP_NET_RAW`：ICMP Ping 与三网回程 ICMP/ICMPv6 Traceroute；
  - `CAP_NET_BIND_SERVICE`：代理入站与可选伪装站监听 `< 1024` 特权端口（如 `443` / `80`）。
- **可选 2 个辅助只读用户组**（仅该节点启用 L7 日志防爆破时按需加入）：`adm`（读 `/var/log/*`）与 `systemd-journal`（读 `journal:sshd`）。
- **推荐 systemd 沙箱加固配置**：
  ```ini
  User=lite-agent
  Group=lite-agent
  AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
  CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
  NoNewPrivileges=true
  ProtectSystem=strict
  ReadWritePaths=/opt/lite-plus-agent
  ProtectHome=true
  PrivateTmp=true
  ```
- **持久化与外部共享权限边界**：
  - 防火墙开机加载单元 `lite-plus-firewall.service` **同样以 `User=lite-agent` + `CAP_NET_ADMIN`** 加载 `/opt/lite-plus-agent/firewall-boot.nft`，运行期严禁写 `/etc/`；
  - Agent 二进制文件保持 `root:root 0755` 只读防篡改；
  - 若同机外部服务（如单独部署的 Caddy）需共用探针下发证书，通过共享只读组（如 `lite-certs`，目录 `0750` / 私钥 `0640`）授权，而非提权为 root。

---

### 7.7 权密分离凭证模型与旧订阅链接无缝迁移（定稿）

#### A. 全新「权密分离」凭证模型（零派生算法、支持中文与独立换密）
- **彻底告别老面板的 HMAC / UUIDv5 / SS-2022 公式派生**：不再把密码与 `inbound.id` 或标签字符串绑定，Agent 端**完全无需实现任何派生算法**，只按面板快照下发的明确 `(auth_user, uuid, password)` 加载内核。
- **三表极简设计**：
  ```text
  virtual_inbounds:         id | inbound_id | name (支持任意中文，可随时改名不断网) | created_at
  user_grants:              id | user_id | inbound_id | virtual_inbound_id (NULL=物理入站) | created_at
  user_inbound_credentials: id | user_id | inbound_id | virtual_inbound_id | secret_enc | uuid | rotated_at
                            (UNIQUE(user_id, inbound_id, virtual_inbound_id)，外键 ON DELETE CASCADE)
  ```
- **核心收益**：
  1. **防误操作断网**：`user_grants` 管授权开关，`user_inbound_credentials` 管连接密码——误取消勾选再勾回、或停机续费后，原密码纹丝不动；
  2. **中文与改名自由**：虚拟入站名称随便起中文、随便改名，主键随意设计（自增/ULID），不影响已发密码；
  3. **最小暴露面 & 单节点换密**：日常列表查询只查 `user_grants` 不碰密钥列；支持针对单用户单入站独立轮换密码；SS-2022 直接按 cipher 随机生成 16B/32B Base64 密钥落库。

#### B. 旧系统迁移边界：**仅兼容老订阅链接，不兼容老代理入站数据**
- **不背历史包袱**：不迁移老的入站 ID、不保留任何老的 `"liteplus:vinb:v1:"` / `"ss-server:"` 派生公式、不迁旧监控/旧日志/旧废弃表；新系统可以轻装重构所有代理入站与内核策略。
- **100% 保证老订阅链接不变**：老用户无需重新扫码或索要新链接，**只需在客户端点一次「刷新订阅」即可无缝切换到新面板的节点与新凭证**。
- **必须保留的 3 个订阅兼容项**：
  1. **原订阅 Token**：一次性迁移脚本 `migrate-legacy-subs` 读取老 `lite.db` + `lite-instance.key`，解密导入老 `nodemgt_subscriptions.token`（32 位 Hex）并用新主密钥重加密入库；
  2. **原订阅路径与域名**：保留老的 `sub_path`（8 位 Hex 路径）与订阅域名路由；
  3. **原 Cloudflare KV 键格式**：继续向 `sub:<原token>` 写入新渲染的订阅快照，CF Pages 订阅地址零变动。
- **自动更新推进**：新面板订阅响应头默认下发 `Profile-Update-Interval: 24`（可配置），促使支持该头的客户端在首次刷新后按天自动同步后续变更。

---

## 8. 全部重写任务清单（Greenfield 模块化实施 Checklist）

> **重写架构建议（全新设计、不背历史包袱）**：
> - **统一共享契约库**（Panel 与 Agent 共用协议定义与 Geo 前缀解析；**凭证改为面板显式落库下发，Agent 零派生公式**）；
> - **去 CGO 主库 + 规范外键表**（消除 JSON 存关联导致的全表扫描）；
> - **Agent 代理数据面一步到位统一单层拦截**（拒绝 `reflect+unsafe` 与双重回环 SOCKS5 桥接）；
> - **纯 Go Netlink 管理 nftables**（告别 3s 定时 fork `nft` 子进程与每秒重写游标文件）；
> - **前后端强类型自动生成 + 模块化页面 + 完整字段校验**。

---

### Milestone 1：共享底座与核心架构（Foundation）
- [x] **1.1 技术选型定稿**
  - [x] 后端与 Agent 全栈采用 **Go（无 CGO，`CGO_ENABLED=0`）**：主库采用纯 Go SQLite（`modernc.org/sqlite`）或 PostgreSQL，Panel + Agent + `lite-ctl` CLI + MCP Server 共享同一 Go Monorepo
  - [x] 代理内核采用嵌入式 **双内核（`sing-box` + `xray-core`）**：Hysteria2/TUIC/AnyTLS 锁定 `sing-box`，其余支持在 `sing-box` / `xray` 间选择（含 Xray `xhttp` 与 `VLESS + TLS fallback`），并实施严格的跨内核路由校验与同节点端口防撞车校验
  - [x] 管理端前端采用 **React 19 + TypeScript（严格禁 `any`）+ Vite + MUI / Tailwind + TanStack Query + React Hook Form + Zod**；边缘公开探针墙、订阅与 SSH 2FA 敲门采用 **Cloudflare Pages + Functions (TypeScript) + CF KV**；延续「单管理员后台 + CF 边缘公开墙/分享页」形态
- [ ] **1.2 共享契约包（`shared/`）**
  - [ ] 定义 Panel ↔ Agent 单条多路复用 `WSS`（WebSocket）双向帧协议、请求/响应信封、事件类型与错误码（含优先级写队列、512 环形去重与 `ack(batch_id)` 防丢账）
  - [ ] 实现共享基础模块：单一主密钥 + HKDF 分用途子密钥、Geo 规则前缀解析（**取消双端虚拟入站/SS-2022 公式派生，改由面板显式生成凭证直接下发**）
  - [ ] 配置 OpenAPI / Schema 自动生成前端 TypeScript 类型与 Zod 校验规则
- [ ] **1.3 认证、安全与基础设施**
  - [ ] 首次安装向导（管理员初始化 / 外部指标库配置 / 备份恢复）
  - [ ] 登录认证（Argon2id 单并发信号量 + 防爆破限流 + TOTP 抗重放 + WebAuthn Passkey + OAuth2/OIDC）
  - [ ] 会话管理（HMAC 落库、绝对+闲置双 TTL、滑动续期）、细粒度 Scope API Key、最后登录方式防锁死、敏感操作步进二次验证
  - [ ] 统一 UTC 存储层、结构化多语言审计日志、两阶段事务备份/恢复（`full`/`config`）

---

### Milestone 2：Agent 探针、主机防火墙与动态防护（Agent Core）
- [ ] **2.1 Agent 运行时与探针采集**
  - [ ] 统一 `AGENT_DATA_DIR` 状态目录、WebSocket 多路复用客户端（自适应上报间隔、Ping/Pong 保活、指数退避抖动重连、优先级写队列、本地 `pending-usage.json` 断网补传）、低内存 THP/GC 管理
  - [ ] 21 项系统指标采集（htop 内存、ZFS/Btrfs 去重、多 GPU、`/proc/net` 连接数、双栈公网 IP）
  - [ ] 跨重启流量采样与 `net_static.json` 周期切分落盘
  - [ ] 网络诊断执行器：Ping（ICMP/TCP/HTTP + 重传尖峰过滤）、纯 Go ICMP/ICMPv6 Traceroute、REALITY 目标 TLS1.3+H2 握手探测（`proxy.reality.probe`）、**出站真实协议端到端 204 + TCP 双指标探测（`proxy.outbound.probe`）**
- [ ] **2.2 主机静态防火墙与动态防护**
  - [ ] 主机防火墙后端（优先纯 Go Netlink `nftables`，兼容 `iptables`/Windows `netsh`）、双栈联锁、**手动填写 `ssh_port` 保护**、存量快照接管（`snapshot`/`adopt`）、6s 防失联看门狗自动回滚、非 root 开机加载 `firewall-boot.nft` 与事件驱动自愈
  - [ ] **SSH 仅登记 IP 访问与内核级 TTL 临时放行集合**：全局+单机可信 IP 白名单、防锁死校验、动态 Set `ssh_temp4`/`ssh_temp6`（支持单 IP / 全公网 + nftables 原生 `timeout` 自动关门 + 一键清空）
  - [ ] 动态防护引擎（`priority -200`、白名单、超时/永久封禁、`ct direction reply`、SYN 限速、单 IP TCP 并发限制）
  - [ ] L7 日志监控（`caddy_json`/`nginx_combined`/`nginx_json`/`sshd`/`journald` + 延迟合并刷盘游标 + 高频/扫路径检测 + 反代防误封）
  - [ ] 跨节点防护组同步、离组清空与白名单联动解封
- [ ] **2.3 内置伪装站、一键部署脚本与安全沙箱**
  - [ ] **Agent 内置轻量伪装 Web Server**：同进程 `net/http`+`crypto/tls`、本地回落模式（`127.0.0.1:8443`/`8080`）+ 可选公网 `:80` 跳转、证书续期内存热切换、**防慢连接快断连（禁 Keep-Alive + 3s/5s 严格超时 + `GET`/`HEAD` 限制 + 128 并发上限 + 500ms 快停）**、多套内置静态模板与自定义 HTML/Zip 支持
  - [ ] Linux（systemd/OpenWrt）/ macOS / Windows / Docker 安装脚本生成、**非 root `lite-agent` 最小权限（3 Capabilities + `ProtectSystem=strict` + `ReadWritePaths` 沙箱）**、非 root `lite-plus-firewall.service` 与系统调优（`journald` 50M / ≤2G 自动 1G Swap / 三档自适应 `sysctl` BBR）

---

### Milestone 3：代理节点管理（NodeMgt）与数据面核心
- [ ] **3.1 Agent 代理核心适配与统一数据面**
  - [ ] 嵌入式代理内核加载、配置编译、失败自动回滚至最后正常快照、真实内核版本上报
  - [ ] **统一单层流量拦截器**：实现用户配额、令牌桶限速、同时在线 IP 限制、eTLD+1 根域名与入站/虚拟入站流量统计（每 64KB/2s/断连冲刷），尽量支持增量热重载减少断连
  - [ ] AnyTLS 热重载主动清理空闲连接池；双栈监听自动折叠；本地文件证书指纹热检测；Geodata 流式下载 + 指数退避重试 + SHA256 严格校验
- [ ] **3.2 入站、虚拟入站与防火墙深度联动**
  - [ ] 全 9 协议入站 CRUD（含 `socks` 静态账号、SS-2022 主密钥、AnyTLS Keepalive、UDP Fragment、Sniffing 强制规则、REALITY 自动密钥与在线探测、原子排序、4 种分享策略）
  - [ ] **虚拟入站与权密分离模型**：独立 `virtual_inbounds` 表（支持中文与随时改名）+ `user_grants` / `user_inbound_credentials` 权密分离表（外键级联清理、单节点换密、非法输入显式报错）
  - [ ] **防火墙 & 动态防护双联动**：`firewall_allow` + `firewall_allow_nodes`（白名单 + `[deny-others]` 兜底 + 中转节点换 IP 自动联动重推）+ `max_conns_per_ip`（**落地白名单节点自动免限流/加白名单**）
- [ ] **3.3 证书、CF DNS 自动化、简洁出站、路由与 Geodata**
  - [ ] 证书全生命周期（主力 `root` 通配符 CF DNS-01 统签下发 + `file` 本地兜底 + 可选单节点 `acme`）+ 15m 自动续期
  - [ ] **CF DNS 自动化与凭证池**：主控端集中管理最小权限 `Zone:DNS:Edit` Token（绝不下发 Agent），支持伪装站/节点自动增改删 `A`/`AAAA` 与动态 IP 自动 DDNS（联动刷新落地防火墙白名单）
  - [ ] 简洁多节点单跳出站（正规关联表，无转发链与 `via_outbound`）、分享链接/入站一键填充、路由级可选主备、**出站并行延迟探测（未保存先测 + 多节点结果弹框 + 错误分类）**
  - [ ] 路由规则（直接按中文虚拟入站指定落地出站 + 多节点 + 自定义服务端 DNS）、内置 `.srs` 路由测试器（支持目标节点本机模拟）、`geo-rules` 单一源同步与 Shadowrocket 规则导出
- [ ] **3.4 用户、直接配额上限与统计（无套餐概念）**
  - [ ] 用户/凭证（权密分离独立密钥、轮换/吊销/踢线）、用户级直接流量上限/扩容/清零/续期/带宽限速/设备 IP 限制、月度月末截断重置、跨节点 10% 档位配额同步、SHA256 防重记、在线 IP 查看/清除、3 级滚动域名热力图统计

---

### Milestone 4：订阅引擎与边缘分发（Subscription）
- [ ] **4.1 零模板统一订阅渲染引擎**
  - [ ] 去掉订阅模板，内置开箱即用全客户端编译器（`mihomo`/`clash`/`stash`/`loon`/`surge`/`surge-mac`/`sing-box`/`v2ray`）、8 级 UA 自动识别 + `?target=` 一键直出指定客户端
  - [ ] 逐节点协议兼容过滤与警告、内置常用规则预设（国内直连/AI/流媒体/币圈非美过滤等）
  - [ ] 外部节点与上游订阅聚合（完整 25 段 SSRF 防护 + 缓存与陈旧降级）
- [ ] **4.2 分发与边缘同步（CF Pages + CF KV 统一边缘站）**
  - [ ] 可配置 CF 公开域名与 `sub_path` 前缀（如 `/s/`）、浏览器一键导入/切换多客户端落地页、完整响应头（含 `Profile-Update-Interval: 24` 与真实上下行 `Subscription-Userinfo`）
  - [ ] Cloudflare KV 订阅智能防抖增量分发（单键 `sub:<token>` 预渲染全目标格式，CF Functions 支持按 UA 或 `?target=` 一键直返不同客户端）
  - [ ] **Cloudflare KV 公开探针状态墙同步**：`probe:live`（3 分钟节流 + 上下线/切线即时推）、`probe:history`（30 分钟合并推）、`probe:meta`（变更推）与严格脱敏过滤
  - [ ] **CF Pages Functions SSH 2FA 敲门与面板轮询消费**：面板后台生成 2FA 密钥与二维码 → 写入专用 CF KV → CF Functions 服务端 `crypto.subtle` TOTP 校验 + 时间槽防重放 + IP 限流 + 写 `ssh:cmd_queue`（含 `CF-Connecting-IP` 与 TTL）→ 主控面板每 10~15s 轮询消费下发 Agent 执行并回写状态
  - [ ] **旧订阅链接平滑迁移工具（`migrate-legacy-subs`）**：读取老 `lite.db` + `lite-instance.key`，仅迁移用户基础资料、原 32 位订阅 Token、`sub_path` 与 CF KV `sub:<token>` 映射（不迁移旧代理入站/派生公式），老用户刷新一次订阅即无缝切换

---

### Milestone 5：VPS 运维监控、告警、通知与成本中心
- [ ] **5.1 探针数据面与流量账本**
  - [ ] 服务器管理（标签/排序/按地区插队/Token 24h 宽限轮换/部署配置推送，全系统无服务器分组）
  - [ ] 时序指标库（压缩块存储 + 3 级 Rollup + 留存策略）
  - [ ] 5 种流量口径、毛刺防误算、每日账本 + 非零点首日追踪 + 非破坏性人工校准
- [ ] **5.2 告警引擎与通知中心**
  - [ ] 离线/上线、负载（含采样比例）、阶梯流量、定时流量报表、Ping 丢包与固定/EWMA 自适应延迟异常 4 态机
  - [ ] 回程线路监测（三网 IPv4/IPv6 + 三级 ASN 识别 + 模板）与大陆疑似被墙联合判定引擎
  - [ ] Telegram 通知引擎（首版聚焦 Telegram Bot 单通道 + 4 类核心事件：登录、机器上线/下线、续费与到期、回程切线与恢复各仅通知 1 次 + 5 档静默；后端预留 `Notifier` 接口便于后续扩展）
- [ ] **5.3 成本中心与账单管理**
  - [ ] 微元高精度实付流水账本（`billing_records`，按付款日直接记账，取消不可变价格版本与每日计提）、Frankfurter 6h 汇率快照、实时计算剩余预付价值与每 T 流量人民币单价、月/年消费汇总与同比
  - [ ] 下月/指定月续费账单计算器（月末截断算法 + 多期汇总 + 服务端持久化选续费状态）
  - [ ] 附加费录入（更换 IP / 流量重置 / 一次性费用）与直接删除（取消红冲）、在线机器自动续费与每日 09:00 到期提醒
- [ ] **5.4 平台周边能力**
  - [ ] 内置 HTTPS（热重载+复用根证书）与 Cloudflared 托管、自更新回滚、CF Pages 原公开主题兼容只读 API 适配层（不再在主控维护外部主题市场与 MJPEG 流）

---

### Milestone 6：全新模块化前端（Frontend SPA）
- [ ] **6.1 工程底座与全局 UI 规范**：
  - [ ] React + TypeScript（严禁 `any`）+ TanStack Query + React Hook Form + Zod 强校验 + 统一单套组件库与主题 Token + 全量 i18n（零硬编码文案）+ 路由级代码分割
  - [ ] **4 组精简侧边栏导航**（总览 / 代理与节点 / 运维与系统 / 边缘公开端）+ 主工作区 `max-w-[1380px]` 居中约束 + 统一表头底色（`white-space: nowrap`）、操作列不折行与表单控件尺寸；**所有胶囊/徽标（`.pill-*`）强制 `inline-flex + white-space: nowrap` 防止跨行裂开**
  - [ ] **全站居中固定高度 3 档弹框规范**（`.modal-lg` `min(690px, 88vh)` / `.modal-md` `min(560px, 84vh)` / `.modal-sm` `min(500px, 82vh)`）：顶部标题栏/Tab 栏与底部按钮栏全部锁定 `shrink-0`，仅中间内容区 `flex-1 overflow-y-auto` 滚动，**切换 Tab、切换协议或展开动态表单时弹框高度绝不跳动**
- [ ] **6.2 核心业务域页面拆分实现**：
  - [ ] **登录认证页（独立全屏入口）**：管理员账号密码（Argon2id + 3 分钟 5 次防爆破）→ 两步验证 6 位 TOTP 2FA（防 30s 重放）+ Passkey (WebAuthn) 一键无密登录，登录成功触发 Telegram 安全通知
  - [ ] **仪表盘总览（紧凑 12 列布局 · 去掉三网回程卡片 · 下半区 2/1/1 日历与双图表）**：顶排 4 列 KPI（服务器状态/今日流量概览/数据库占用/本月费用）；次排各占 2 格（6/12 + 6/12 严格中缝对齐）左 `时延监测概览` + 右 `监测告警概览`；下半区 **`2 / 1 / 1` 布局**——左侧 6 列通高交互式 `续费日历`（联合成本中心历史流水支持翻月查过往已续费绿标与待续费橙标），右侧 6 列上下堆叠 `今日实时流量` 双曲线 + `每日计费流量` 30 天柱状图
  - [ ] **服务器管理（核心资产入口）**：顶部 3 项精简 KPI（服务器总数/在线、本月全网总流量、月度账单折合）；列表精简为 5 列（服务器 / 状态·负载 / 带宽·月流量 / 到期·账单 / 操作，不展示 SSH 端口与分组标签，不展示校准徽标）；含固定高度 3 标签编辑弹框（① 基础与 SSH 端口[与防火墙 SSH 规则双向同步] / ② 带宽、流量重置与非破坏性流量校准 / ③ 到期时间与账单周期[与成本中心同源]）与一键探针部署命令弹框（24h 宽限期零停机轮换 Token）
  - [ ] **网络监控（纯监听配置页 · 2 专注 Tab × 双绑定视图 + `zstaticcdn.com` 深度集成）**：
    - ① **延迟监控** 与 ② **回程线路监控**（不展示实时延迟与结果列表，聚焦「哪些服务器监听哪些目标」的快速编排）；
    - 支持 **`🖥️ 服务器视图`**（按服务器勾选目标）与 **`📡 监控节点视图`**（按目标勾选服务器 + 新节点自动挂载 + 回程期望线路）一键切换；
    - 固定高度新增/编辑目标弹框（`.modal-md`）内置 `zstaticcdn.com` 全国 31 省市三网双栈中文检索（输「北京电信」直接带出 `bj-ct-v4.ip.zstaticcdn.com:80` 并默认 TCPing）与自定义目标录入，双视图均支持编辑/改名保留绑定
  - [ ] **通知管理（独立侧边栏菜单 · 首版聚焦 Telegram Bot 单通道）**：Telegram Bot 配置（Bot Token 加密存库 / Chat ID / 话题 Thread ID / 反代端点 / 一键测试）+ 5 档全局静默（永不拦截恢复与登录）+ 精准 4 类通知开关（管理员登录 / 机器上线下线 / 续费与到期 / 回程定时探测切线与恢复——相同异常严格各仅通知 1 次）及实时推送文案预览
  - [ ] **成本中心（2 专注 Tab，Tab 栏与 CNY/USD + 汇率 + `+ 新增消费记录` 单行合并）**：① **费用预览（历史消费）**采用「上：左 5 列统一汇总与消费构成大卡（主总额 + 3 列紧凑指标 + 类型占比条 + 服务器支出排行）+ 右 7 列轻量日历，下：全宽消费明细列表」布局，日历支持 **月视图（12 月柔和底色块，可双击下钻）** 与 **日视图（7 列每日实付/待续标记）** 一键切换，下方全宽明细列表支持按更换 IP / 流量重置 / 续费 / 服务器筛选（**取消红冲，退款/误录直接删除重算**）；② **下月续费计算器**（月末截断算法、每 T 流量单价、勾选实算应付/节省总额）
  - [ ] 代理核心模块页：
    - **入站管理**：顶部搜索/节点/协议筛选 + 4 项 KPI + 行内启停开关 + 5 Tab 固定高度弹框（Tab 1 四卡片紧凑分组、按协议动态裁剪字段、**虚拟入站稳定 ID + 就地改名不断网**、防火墙联动、VLESS Flow 自动默认 `xtls-rprx-vision`）
    - **出站管理**：简洁单跳多节点出站列表（无转发链与 `via_outbound`）+ 固定高度编辑弹框（支持保存前测速）+ 居中测速结果弹框
    - **路由与规则（3 专注 Tab，无冗余订阅页）**：① 路由规则列表与固定高度新建/编辑弹框（含双内核跨内核实时校验） / ② GeoData 规则源配置与内置规则集浏览器 / ③ `.srs` 路由命中测试器
    - **伪装站与证书（2 专注 Tab 独立菜单）**：① 节点级伪装站列表 + 防慢连接快断基线 + CF DNS 凭证池自动匹配；② 证书与根证书管理（Root 通配符 CF DNS-01 自动续期 / 本地文件证书 / 单节点 ACME）
    - **用户管理**：直接流量上限/限速/到期/行内启停 + 点击数量弹框编辑授权入站 + 外部链接（支持远程订阅与单节点）+ 在线 IP 管理 + 个人订阅/一键落地页预览（**重置订阅链接 Token 仅限主控后台用户管理内操作，CF 公开页严格纯只读不提供换链**；无套餐、无订阅模板）
    - **流量统计（对齐现版 Lite-Plus）**：顶部全局统计开关 + 用户筛选 + 刷新时间；① **节点用量统计**（最近 7/3/1 天范围、总/下载/上传/有流量节点 4 联 KPI、多色分段占比条与入站/虚拟入站明细表含合计行）；② **域名流量分析**（按节点筛选 + 已收录主域名搜索、`30m`/`24h`/`7d`/`custom` 时间窗与 3 级自动聚合说明、`时段总流量`下载/上传堆叠柱状图、`主域名流量 Top 20` 冻结列热力图矩阵表）
  - [ ] **防火墙管理（2 专注 Tab，取代原冗余的「回程与 SSH 防护」页）**：
    - ① **端口与入站规则**：实时同步入站管理开启的端口放行规则（含落地 `[deny-others]` 兜底）+ 手动防火墙规则增删改（`.modal-sm` 固定高度弹框）+ 节点 `default_deny`/`block_ping`/并发防护开关与 `6s` 防失联回滚（**不展示 SSH 端口配置**）；
    - ② **SSH 开放规则**：全局登记可信 IP 白名单（防锁死至少保留 1 条）+ 各节点**显式 SSH 收紧开关（新部署探针默认关闭，防装完失联）** + 手动登记 SSH 端口 + 临时放行与立即关闭（开启后联动 CF 2FA 敲门）；
    - 动态防护策略/日志源/封禁/白名单/同步组按高级能力下沉接入
  - [ ] 系统与账号安全设置（3 标签：① **CF DNS 凭证池** 精简 5 列[名称/根域、Zone ID、脱敏 Token、权限校验、操作]，去掉冗余「自动赋能用途」列；② **公开 KV（订阅 & 探针墙）** 配置订阅基础地址、`sub_path` 前缀与 **管理探针页 UUID 路径 `probe_admin_uuid`** 并预览三条最终地址；③ **SSH 2FA 隔离 KV** 自动镜像该 UUID 路径）、审计日志
- [ ] **6.3 质量保障**：核心表单与账单计算单元测试（Vitest + RTL）+ 关键链路冒烟 E2E（Playwright）

---

### Milestone 7：AI 原生接口（CLI + MCP）与边缘探针前端
- [ ] **7.1 AI 统一控制层**
  - [ ] 全变更接口支持 `dry_run` 预演、`idempotency_key` 幂等与 `{ code, field, message, suggestion }` 自解释错误
  - [ ] 分级 AI Scoped Token（`ai:read` / `ai:operate` / `ai:admin`）与 `actor_type = "ai"` 审计标记
  - [ ] 专用 CLI（`lite-ctl --json`）与精简高内聚 MCP Server（10～15 个复合意图工具，含 `upsert_decoy_site` / `upsert_inbound` / `upsert_outbound` / `probe_outbound_latency` 等）
- [ ] **7.2 CF Pages 统一边缘站点（双探针页隔离 + 订阅分发）**
  - [ ] **根路径公开探针页（`/`）**：纯只读脱敏探针大屏（消费 `probe:live`/`probe:history`/`probe:meta`，含实时联动延迟监控的「网络质量」区块），**不渲染任何 SSH 开启/关闭按钮**
  - [ ] **UUID 路径管理探针页（`/<probe_admin_uuid>`）**：复用探针视图并展示各服务器的「开启/关闭 SSH 端口」按钮与放行状态，点击走 CF Pages Functions 服务端 2FA 校验（前端零接触密钥，错误路径一律 404）

---

## 9. 附录 A：线上实战运维基线（伪装站防慢连接 / 主控三端口隔离 / 系统与内核调优）

### A.1 伪装站标准安全响应头与防慢连接基线
> 重写后优先使用 **Agent 内置伪装站**（零 Caddy、零 root、无需开 80 端口）；以下安全响应头、协议与超时参数同样适用于任何回落伪装 Web 服务：

- **协议与绑定**：仅监听 `127.0.0.1:8443`（HTTPS），仅启用 `h1` + `h2`（关闭 `h3`/QUIC），支持 `zstd` / `gzip` 压缩。
- **防慢连接与快断连参数**（针对外网扫描器经 443 回落占坑的线上踩坑经验）：
  - 强制禁用 Keep-Alive（`SetKeepAlivesEnabled(false)` + `Connection: close`）
  - `TLSHandshakeTimeout: 3s`、`ReadHeaderTimeout: 3s`、`ReadTimeout: 5s`、`WriteTimeout: 5s`、`IdleTimeout: 5s`
  - 仅放行 `GET` / `HEAD`，`MaxHeaderBytes: 8 KiB`，独立并发连接上限 `128`，配置重载停机截止 `500ms`
- **标准安全响应头**：
  ```text
  X-Content-Type-Options: nosniff
  Referrer-Policy: same-origin
  X-Frame-Options: DENY
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Cache-Control (for /assets/*): public, max-age=86400
  ```

### A.2 主控机路径隔离反代范式
当主控面板需要对外提供服务时，按业务面做**端口 + 路径硬隔离**（搭配宿主机防火墙 IP 白名单）：
- **Web 管理端口**：显式阻断 `/api/agent/ws` 返回 `404`，其余反代面板主端口；
- **Agent WebSocket 专属端口**：**仅放行 `/api/agent/ws`**（开启 WebSocket `Upgrade`/`Connection` 头透传）反代面板主端口，其余全部返回 `404`，且在防火墙层仅放行受控 VPS 节点 IP；
- **订阅分发入口（二选一）**：若订阅 `sub_base_url` 配为本机面板地址，可通过独立 HTTPS 端口反代 `/<sub_path>/*` 与后台隔离；若配为 Cloudflare Pages 地址，则完全由 CF 边缘分发，主控零订阅暴露。

### A.3 Linux 系统安全调优基准（`install.sh` 实战参数，跳过容器与 NixOS）
1. **日志磁盘封顶（`/etc/systemd/journald.conf.d/99-lite-plus-limit.conf`）**：
   ```ini
   [Journal]
   SystemMaxUse=50M
   RuntimeMaxUse=20M
   ```
   重启 `systemd-journald` 并执行 `journalctl --vacuum-size=50M`。
2. **低内存自动 1GB Swap**：物理内存 `<= 2048 MiB`、当前无活跃 Swap、根目录剩余 `> 2 GiB` 时，自动创建 `/swapfile`（`1G`，`chmod 600`）并持久化至 `/etc/fstab`。
3. **跨境网络与内存内核调优（`/etc/sysctl.d/zzz-lite-plus-tuning.conf`，`zzz-` 确保覆盖厂商 `zz-*.conf`）**：
   - 按物理内存三档自适应 `buf_max`：`<= 700 MiB` → `8 MiB`（`8388608`）；`701～1536 MiB` → `16 MiB`（`16777216`）；`> 1536 MiB` → `32 MiB`（`33554432`）。
   ```ini
   net.core.default_qdisc = fq
   net.ipv4.tcp_congestion_control = bbr
   net.core.rmem_max = ${buf_max}
   net.core.wmem_max = ${buf_max}
   net.ipv4.tcp_rmem = 4096 87380 ${buf_max}
   net.ipv4.tcp_wmem = 4096 65536 ${buf_max}
   net.ipv4.tcp_moderate_rcvbuf = 1
   net.ipv4.tcp_slow_start_after_idle = 0
   net.ipv4.tcp_mtu_probing = 1
   net.ipv4.tcp_no_metrics_save = 1
   net.ipv4.tcp_ecn = 0
   net.ipv4.tcp_notsent_lowat = 16384
   net.ipv4.tcp_retries2 = 5
   -net.mptcp.enabled = 0
   vm.swappiness = 10
   ```
   *(注：刻意不修改 `tcp_fastopen`，避免部分跨境链路 TFO 丢包黑洞；`-` 前缀兼容无 MPTCP 的旧内核。)*
4. **Go 运行期内存与透明大页（THP）防护**：
   - 环境变量 `GODEBUG=disablethp=1` + 进程启动调用 `prctl(PR_SET_THP_DISABLE, 1)`，避免低配 VPS 透明大页导致 RSS 虚胖；
   - `GOGC=50` + 每 10 分钟 `debug.FreeOSMemory()` + `<= 512 MiB` 主机动态管理 `GOMEMLIMIT`（有活跃代理入站时动态抬升上限防止 GC 抖动）。
