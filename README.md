# Lite-Plus Next（全新重写项目工作区）

本目录是 **Lite-Plus Next（v2.0 Greenfield 重写）** 的独立开发工作区，已汇集全部权威定稿文档与可交互前端原型。

## 1. 核心参考文件（唯一真相源）

| 文件 | 用途 |
|---|---|
| `docs/CORE_FEATURES_SPEC.md` | **唯一权威产品与技术规格书（v2.0 Clean Spec）**，覆盖架构、双内核协议矩阵、WebSocket RPC、防火墙/SSH、监控/Telegram 通知、成本中心、CF 边缘端、AI CLI/MCP 与 Milestone 1～7 清单 |
| `docs/CLOUDFLARE_WORKER_DEPLOY.md` | **Cloudflare Worker 边缘探针与订阅部署指南**，包含双隔离 KV（`PUBLIC_KV` / `SSH_SECRET_KV`）创建、Workers Builds 正确配置（含 Watch paths 与构建变量自动注入 KV）、面板关联及纯在线 `theme_url` 动态代理缓存说明 |
| `docs/ui-prototype/frontend_ui_design.html` | **15 个视图 + 17 个固定高度弹框 + 登录页预览**的完整交互式 HTML 原型（开发某个页面时，建议只切片读取全局 `<style>` 与对应 `<section id="view-xxx">` 及相关弹框） |
| `docs/PANEL_FEATURES_AND_REFACTOR_CHECKLIST.md` | 旧仓（`../Lite-Plus`、`../Lite-Plus-agent`、`../Lite-Plus-web`、`../geo-rules`）功能映射与踩坑参考（**仅作查证，不照搬旧债**） |

## 2. 硬性红线与架构定稿

- **全栈 Go（`CGO_ENABLED=0`）Monorepo + React 19 TypeScript（严禁 `any`）+ Cloudflare Worker (TS)**。
- **双代理内核**：嵌入式 `sing-box` + `xray-core`（**严禁修改两者上游源码**），严格执行跨内核路由校验与同节点 `(l4_proto, stack, port)` 防撞车校验；`AnyTLS + TLS` 禁回落；回落严格区分 `127.0.0.1:8443`（REALITY）与 `127.0.0.1:8080`（明文 HTTP）。
- **通信协议**：Panel ↔ Agent 统一采用单条多路复用 `WSS` 长连接（见规格书第 1.3 节统一 RPC 命名空间）。
- **非 root Agent 沙箱**：专用账号 `lite-agent`，仅授予 `CAP_NET_ADMIN` / `CAP_NET_RAW` / `CAP_NET_BIND_SERVICE` 3 项权限，Agent 端绝不存任何 CF API Token。
- **权密分离**：`virtual_inbounds` / `user_grants` / `user_inbound_credentials` 三表独立，支持中文与就地改名不断网，彻底废弃老 HMAC/UUIDv5 公式派生；老用户仅通过 `migrate-legacy-subs` 兼容原订阅 Token/路径/KV 键。
- **已定稿的产品减法（严禁重新引入）**：
  - 无「套餐（Plan）」、无「订阅模板（Template）」、无「中转转发链 / `via_outbound`」、无「一键新机」、无「临时流量」、无「服务器分组」、无「财务红冲 / 每日计提」、无「主控外部主题市场 / MJPEG」。
  - 防火墙 Tab 1 不展示 SSH 规则；新部署探针默认关闭 SSH 收紧防失联。
  - CF 公开订阅页严格纯只读，绝不提供换链接按钮；CF 公开探针 `/` 严禁渲染 SSH 按钮（仅 `/<probe_admin_uuid>` 展示并走服务端 2FA）。
  - 通知管理独立菜单，首版仅实现 Telegram Bot 单通道 + 4 类核心事件（登录 / 机器上线下线 / 续费到期 / 回程每 180s 定时探测切线与恢复——相同异常严格仅通知 1 次）。
- **环境保护**：绝对不要修改 `../lite-plus-data` 或操作本机 `28777` 端口容器。

## 3. 推荐 Monorepo 目录骨架

```text
lite-plus-next/
├── docs/                  # 规格书、UI 原型与旧仓映射
├── shared/                # Go 共享契约（WSS 帧、RPC 类型、Crypto/HKDF、Geo 规则解析）
├── panel/                 # Go 主控面板后端（纯 Go SQLite、Auth、NodeMgt、Monitor、Billing、TG Notify、CF Sync、AI/MCP）
├── agent/                 # Go 非 root Agent（双内核加载、内置双回环伪装站、nftables 防火墙/防护、探针/Ping/回程/204探测）
├── cmd/lite-ctl/          # AI 友好 CLI（--json / dry_run）
├── web/                   # React 19 + TypeScript + Vite 管理端 SPA
└── cf-worker/             # Cloudflare Worker + Static Assets（公开探针墙 / 管理探针页 / 订阅分发 / SSH 2FA 敲门）
```

## 4. 多 Agent / Swarm 推荐分阶段并行切分

1. **阶段 1（串行打地基，先锁死契约）**：完成 **Milestone 1**（Go `go.work`/`go.mod`、`shared/` WSS 协议与数据模型、SQLite Schema + 认证底座 + OpenAPI 契约）。
2. **阶段 2（多 Worker 并行开发，按目录隔离零冲突）**：
   - Worker A (`agent/`)：Agent 运行时、双内核、内置伪装站、nftables 防火墙与探针（Milestone 2 + 3.1）；
   - Worker B (`panel/internal/nodemgt` + `sub`)：入站/虚拟入站/出站/路由/用户/统计/零模板订阅与 CF 同步（Milestone 3.2～3.4 + 4）；
   - Worker C (`panel/internal/ops` + `billing` + `notify`)：服务器管理、延迟/回程监控、Telegram 4 类通知、实付流水成本中心与续费计算器（Milestone 5）；
   - Worker D (`web/` + `cf-worker/`)：对照 `docs/ui-prototype/frontend_ui_design.html` 切片实现管理端 SPA 与 CF 边缘 Worker（Milestone 6 + 7.2）。
3. **阶段 3（收尾与集成验证）**：AI CLI & MCP（Milestone 7.1）、前后端联调、核心单测 + Playwright 冒烟验收。

## 5. Cloudflare Worker 边缘探针与订阅部署速览

`cf-worker/` 原生兼容 **CF-Server-Monitor (CFSM)** 协议并内置 **LuminaPlus** 默认主题，支持在主控面板主题商店或自定义输入框直接配置在线 GitHub `theme_url`，Worker 自动动态代理并经 Edge Cache 缓存，同时自动读取 `probe:meta.sub_path` 匹配订阅前缀，切换主题或修改前缀全程无需重新部署。

核心部署要点（完整步骤见 [`docs/CLOUDFLARE_WORKER_DEPLOY.md`](docs/CLOUDFLARE_WORKER_DEPLOY.md)）：

1. 在 Cloudflare **存储和数据库 → Workers KV** 创建 2 个隔离命名空间：`PUBLIC_KV` 与 `SSH_SECRET_KV`。
2. 在 **Workers 和 Pages → 创建应用程序 → 从现有 Git 存储库导入** 连接本仓库，构建设置填：
   - **根目录（Root directory）**：`cf-worker`
   - **构建监视路径（Watch paths）**：`cf-worker/**`（推送 Go/React 代码不会触发 Worker 重复部署）
   - **构建命令**：留空
   - **部署命令**：`node scripts/deploy.mjs`
   - **构建变量**：`PUBLIC_KV_ID`（必填）、`SSH_SECRET_KV_ID`（可选）、`WORKER_NAME`（自定义项目名时填写）
3. 部署后绑定自定义域名，在主控面板 **设置与 CF 集成** 选择 **Cloudflare KV 边缘分发** 并填入 Account ID、KV Namespace ID 与具备 `Workers KV Storage:Edit` 权限的 API Token 即可自动同步探针数据、订阅路径前缀与在线主题链接。
