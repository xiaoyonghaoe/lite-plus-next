# Lite-Plus Next v2.0 垂直业务域全链路只读审计报告

> **审计基准**：仓库 `lite-plus-next`（`main` 分支 `HEAD 80baea5`）
> **审计模式**：严格只读（零业务源码修改），由 7 个垂直业务域审计 Worker 并行执行，覆盖 **前端控件/表单/开关 → `web/src/api/` HTTP/WSS 请求 → `panel/internal/*` 路由与服务 → SQLite / Agent / `cf-pages/` 真实落盘与运行态**，并逐页核对 `docs/ui-prototype/frontend_ui_design.html` 原型与产品减法红线。
> **状态标签定义**：
> - `✅ 真可用`：前后端路径、字段、权限、SQLite/WSS/Agent 闭环完整可用
> - `❌ 空壳按钮`：按钮/示例指令完全无法工作或参数在后端/CLI 不存在
> - `⚠️ 假数据Mock`：存在硬编码状态、浏览器本地时钟冒充同步时间、合成拆分比例或声明能力未实现
> - `🔌 前后端路径或字段不匹配`：前后端已各自实现但契约/字段/时序/持久化存在断层，导致特定操作失效或结果失真
> - `🎨 样式偏离原型`：核心功能真可用，但交互布局/表单控件/错误呈现/视觉细节偏离 `frontend_ui_design.html`

---

## 一、总表 1：15 个管理菜单 + 登录/订阅/Agent/CF Pages 完成度打分表

| 所属域 | 菜单 / 模块 | 路径 / 范围 | 真可用 / 总项 | ❌ | ⚠️ | 🔌 | 🎨 | 完成度 | 核心问题摘要 |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| 域 1 | 登录 / 初始化 / 外壳 | `/install` `/login` `AppShell` | 14 / 14 | 0 | 0 | 0 | 0 | **100.0%** | ✅ 已修复并实测验证（commit `5332b0f`）：`/session/touch` 活跃续期 + 401 自动跳 `/login`、`PUT /auth/password-login` + UI 开关、`tlsutil` `c.score` + 随机端口 `RPOrigins`、侧栏动态统计徽标与在线绿点 |
| 域 1 | 1. 仪表盘总览 | `/dashboard` | 10 / 10 | 0 | 0 | 0 | 0 | **100.0%** | ✅ 已修复并实测验证（commit `5332b0f`）：今日累计流量单调曲线（重启不归零/无未来补 0）、数据库文件 vs WAL+SHM 分项、本月/年度/剩余价值与成本中心同源、离线 FX 兜底与短周期顺延 |
| 域 2 | 2. 服务器管理 | `/servers` | 13 / 16 | 0 | 0 | 2 | 1 | **81.3%** | 编辑清空到期日发 `null` 被后端 `*string` 忽略（无法改永久）；`toDraft` `\|\| 30` 覆盖一次性 `0`；Tab 2 缺重置时刻/时区与恢复原始计量 UI |
| 域 2 | 3. 防火墙管理 | `/firewall` | 16 / 22 | 0 | 0 | 4 | 2 | **72.7%** | Tab 1「全部节点」回退 `servers[0]`；Tab 1 动态防护开关未置 `runtime_enabled=true`；Tab 3 缺 L7/SYN 输入且 `firewall_linkage` 剥离 L7 字段；组封禁未调 `broadcast-ban` |
| 域 3 | 4. 入站管理 | `/inbounds` | 19 / 19 | 0 | 0 | 0 | 0 | **100.0%** | ✅ 已修复并实测验证（commit `aaad3f8`）：`BuildOutboundFromInbound` 注入活跃 `user_inbound_credentials`（含 SS-2022 复合密钥），行内自检端到端 204 实测通过 |
| 域 3 | 5. 出站管理 | `/outbounds` | 11 / 11 | 0 | 0 | 0 | 0 | **100.0%** | ✅ 已修复并实测验证（commit `aaad3f8`）：`method`/`ss_method`、`reality_public_key`/`short_id`/uTLS、HTTP/SOCKS/TUIC 双凭证、编辑态盲测合并加密 secrets、`*float64` 防误显 `0.0 ms`、双内核出站 `transport`/`streamSettings` 编译全通 |
| 域 3 | 6. 路由与规则 | `/routes` | 13 / 13 | 0 | 0 | 0 | 0 | **100.0%** | ✅ 已修复并实测验证（commit `aaad3f8`）：双内核 `failover` 编译（sing-box `urltest` / Xray `balancers`+`observatory`）+ 前端自动初值 `direct`、列表反查中文源/虚拟入站名、Shadowrocket 后端导出 API、命中测试虚拟入站下拉与 `geoDraft` 清空 |
| 域 4 | 7. 用户管理 | `/users` | 17 / 21 | 0 | 0 | 3 | 1 | **81.0%** | `kick` 广播 `revoke` 未补快照致 Agent 永久拉黑活跃用户；`reset-usage` 未截断 `quota_ledgers` 致订阅头不归零；重置 Token 提示硬编码 `/s/`；在线 IP 报错被弹框遮挡 |
| 域 4 | 订阅引擎 | `panel/internal/sub/` | 7 / 12 | 0 | 0 | 5 | 0 | **58.3%** | 自定义 `sub_path` 时 Panel `/s/{token}` 未返 404；`kv_sync` `usageOnly` 每秒空转重编；`ssrf` singleflight 丢 `usedStale`；`parseExtraURI` 漏 gRPC/obfs/xhttp；重置后头不归零 |
| 域 4 | 8. 流量统计 | `/stats` | 8 / 12 | 0 | 0 | 3 | 1 | **66.7%** | 侧栏徽章已随域 1 修复为动态绑定；仍待修 `endpoints.ts:1236` `slice(11,16)` 致 `7d` 全显 `16:00` 及 React key 重复、查询下界未对齐、刷新不更新 `now` |
| 域 5 | 9. 伪装站与证书 | `/decoy` | 12 / 15 | 0 | 0 | 3 | 0 | **80.0%** | 前端未传 `sync_dns:true` 永不触发 CF 解析；未传 `disable_cf_auto` 且后端无法清空旧 `cert_id`/`cf_credential_id`；前端 `.find` 非最长后缀；仅伪装站引用的 `file` 证书漏传路径 |
| 域 5 | 10. CF 凭证与订阅设置 | `/settings-cf` | 11 / 14 | 0 | 1 | 1 | 1 | **78.6%** | 公开 KV 声称留空 Account ID 可自动获取但后端未实现；DNS 凭证「默认」角标写死 `idx===0`；SSH 2FA 静态文案写 10s（后端实为 12s） |
| 域 5 | 11. CF 探针墙预览 | `/cf-edge` | 6 / 8 | 0 | 2 | 0 | 0 | **75.0%** | 顶栏「上次同步」显示浏览器 `new Date()`；Hero 在 `net_out/in_total=0` 时按 28%/72% 合成流量拆分 |
| 域 5 | `cf-pages/` 边缘端 | `cf-pages/functions/` | 12 / 13 | 0 | 0 | 0 | 1 | **92.3%** | 双 KV 隔离、`/` 零 SSH、`/<uuid>` 服务端 TOTP、自定义 `SUB_PATH`、8 级 UA、只读落地页与 5 个 Legacy API 全闭环；仅 `probeHtml.ts` 局部布局偏离原型 |
| 域 6 | 12. 网络监控 | `/monitor` | 11 / 14 | 0 | 0 | 3 | 0 | **78.6%** | 回程探测失败返回 `hops:null` 致前端 `TypeError`；EWMA `MinSamples=30`/300s 与最小间隔 15s 数学冲突永不触发；生产 `ClassifyReturnRoute` 传 `extra=nil` 且缺 `CMIN2`/`CUG` |
| 域 6 | 13. 通知管理 | `/notify` | 7 / 8 | 0 | 0 | 1 | 0 | **87.5%** | `发送测试消息` 未透传未保存表单字段（后端 `TestMessageRequest` 已支持保存前测通）；静默与 4 规则开关需点左侧保存 |
| 域 6 | 14. 成本中心 | `/billing` | 9 / 10 | 0 | 0 | 1 | 0 | **90.0%** | 零红冲/零日摊严格达标；无 FX 快照时 `{rates:{USD:"1"}}` 非空跳过兜底致 Tab 1 1:1 折算，且未用后端付款日 `display_amount_micros` |
| 域 7 | 15. AI 控制层 | `/ai` `lite-ctl` MCP | 8 / 11 | 1 | 0 | 1 | 1 | **72.7%** | 17 个 MCP 工具/Scoped Token/dry_run/幂等/审计全通；UI CLI 示例 `--tag` 在 `lite-ctl` 不存在；`lite-ctl` 缺 `--ca-cert`/`--insecure-tls`；`site:api` 徽章配色轻微不一致 |
| 域 7 | Agent 运行时与双内核 | `agent/**` | 14 / 18 | 0 | 3 | 1 | 0 | **77.8%** | 真实内嵌 sing-box+xray/WSS/双回环伪装站/Netlink 6s 回滚全通；`net_static.json` 未回灌心跳且忽略 NIC 过滤；`journal:sshd`/纯 `iptables-restore`/`rocm-smi` 为降级缺口 |
| — | **15 个管理菜单小计** | 15 Pages | **171 / 204** | **1** | **3** | **22** | **7** | **83.8%** | **顺位 1（域 3）与顺位 2（域 1）已全部清零并经单测+Playwright 实测验证** |
| — | **全系统 19 模块总计** | Panel + Web + Agent + CF | **218 / 261** | **1** | **6** | **28** | **8** | **83.5%** | **Go 全量单测/构建、Web 18/18 单测/构建、CF 7/7 单测、域 3 & 域 1 Playwright 实机 E2E 全绿** |

---

## 二、总表 2：按 7 个业务域排列的推荐修复顺序（供下轮 `/goal` + Playwright 验收）

| 修复顺位 | 优先级 | 业务域（对应 Worker） | 当前完成度 | 必须优先打通的核心缺陷（已去重） | 验收要点（Playwright / 实测） |
|---:|---|---|---:|---|---|
| **1** | **P0** | **域 3：`biz-proxy-core`**（入站 / 出站 / 路由） | **✅ 100%（已清零 · `aaad3f8`）** | ✅ 已修复并实测验证：全 12 项断层清零，真实内嵌 `sing-box v1.14.3` + `xray v26.6.27` 单测与实机 Playwright 验收全绿 | ✅ 已通过 Playwright + 真实 `lite-agent` 端到端 204 验收 |
| **2** | **P0** | **域 1：`biz-auth-dash`**（登录 / 认证 / TLS / 仪表盘） | **✅ 100%（已清零 · `5332b0f`）** | ✅ 已修复并实测验证：全 7 项断层/Mock/样式偏离清零，Go + Web 单测与实机 Playwright 验收全绿 | ✅ 已通过 Playwright（TOTP 2FA、`/session/touch`、401 跳转、409 防锁死、仪表盘与成本中心对齐）验收 |
| **3** | **P0** | **域 4：`biz-user-stats`**（用户 / 订阅引擎 / 流量统计） | 用户 81.0% / 订阅 58.3% / 统计 58.3% | ① `POST /users/{id}/kick` 改为独立踢线事件或即时补推 `proxy.config.apply`，不再永久拉黑活跃用户；② `reset-usage` 与月度重置记录 `usage_reset_at` 截断 `quota_ledgers`，保证 `Subscription-Userinfo` 与落地页立即归零；③ `panel/internal/sub/handlers.go` 校验自定义 `sub_path` 使旧 `/s/{token}` 返 404；修复 `kv_sync.go` `usageOnly` 1s 空转、`ssrf.go` `usedStale` 与 `parseExtraURI`；④ 修复 `/stats` `endpoints.ts:1236` 按桶粒度（`5m`/`30m` 本地时分、`1d` `MM-DD`）格式化与下界对齐分桶起点 | 踢线后用户可立即重连→清零用量后订阅头 `upload=0; download=0`→改 `sub_path` 后 `/s/` 404→`/stats` 切 `7d` 显示日期且零 React key 警告 |
| **4** | **P1** | **域 2：`biz-server-fw`**（服务器 / 防火墙 / 动态防护） | 服务器 81.3% / 防火墙 72.7% | ① Tab 1 动态防护快捷开关同步置 `runtime_enabled=true`（或改走 policy 接口）；② 修复 `firewall_linkage.go:333-395` 保留既有 L7 策略字段与 `log_sources`；③ Tab 3 新增策略表单补齐 `log_source_id`/`syn_rate`/`ban_duration_sec`/L7 阈值控件；④ 选联动组手动封禁改调 `POST /protection/groups/{id}/broadcast-ban`；⑤ Tab 1 节点选择移除误导「全部节点」或实现全节点聚合；⑥ 修复 `/servers` 编辑清空到期日传 `""`、修 `billing_cycle_days ?? 30`、补重置时刻/时区与恢复原始计量 UI | 服务器改永久与一次性周期保存不丢→Tab 1 启停动态防护 Agent 生效→Tab 3 绑定 L7 日志源且 `proxy+enforce` 拦截生效→组封禁广播全成员 |
| **5** | **P1** | **域 6：`biz-ops-billing`**（网络监控 / 通知 / 成本中心） | 监控 78.6% / 通知 87.5% / 成本 90.0% | ① 修复 `MonitorPage.tsx:115-118` 判空 `res.hops ?? []` 正确展示探测报错；② 校准 EWMA `MinSamples`（如 `5`）使其在 `60s/300s` 下可触发；③ 接通回程 Tier-1 `AS58807`/`AS10099` (`CMIN2`/`CUG`) 与 Tier-2/3 `BGPPrefixes`/`Tier3Lookup`；④ 通知页「发送测试消息」透传未保存表单覆盖字段；⑤ 成本中心修复无 FX 快照时 `{rates:{USD:"1"}}` 兜底与 Tab 1 消费 `display_amount_micros` | 失败 traceroute 展示清晰错误→TG 未保存直接测通→离线无 FX 时成本中心与仪表盘币种折算一致 |
| **6** | **P1** | **域 5：`biz-decoy-cf`**（伪装站 / CF 设置 / 探针墙 / `cf-pages/`） | 伪装站 80.0% / CF设置 78.6% / 探针墙 75.0% / Edge 92.3% | ① `/decoy` 表单补「同步 CF A/AAAA 解析」勾选并发送 `sync_dns: true`，支持 `disable_cf_auto: true` 与清空 `cert_id`/`cf_credential_id`，改用最长后缀匹配，补齐仅伪装站引用的 `file` 证书路径下发；② `/settings-cf` 后端实现 Account ID 自动解析或去除留空文案、去掉 `idx===0` 假默认角标、同步 12s 文案；③ `/cf-edge` 改用真实同步时间戳并移除 28%/72% 合成拆分；④ `cf-pages/` 5 个 Legacy API 加 `try/catch` 及 `probeHtml.ts` 视觉对齐 | 伪装站清空证书/凭证与同步 DNS 生效→`/cf-edge` 无假时间/假流量拆分→`cf-pages` 回归测试全绿 |
| **7** | **P2** | **域 7：`biz-agent-ai-run`**（Agent / AI 控制层 / `lite-ctl`） | AI 72.7% / Agent 77.8% | ① 修复 `AiControlPage.tsx:228` 示例命令 `--tag` → `--id` 及 `site:api` 徽章配色；② 为 `cmd/lite-ctl` 增加 `--ca-cert` / `--insecure-tls` 适配默认 IP-HTTPS 面板；③ `agent/cmd/lite-agent/main.go:524-526` 将 `TrafficLedger` (`net_static.json`) 与动态 `NICAllowlist`/`NICDenylist` 接入 `SystemMetricsPayload`；④ 视部署环境补齐 `journalctl` 尾随、`iptables-restore` 降级与 `rocm-smi` | `lite-ctl` 直连自签 HTTPS 面板调用成功→Agent 重启后心跳累计流量不归零且尊重 NIC 白/黑名单 |

---

## 三、产品减法与安全架构红线核验结论

经 7 个业务域交叉穿透代码与 SQLite Schema 核验，**全部核心产品减法与安全红线 100% 达标**：
- ✅ **零旧概念回流**：全仓无套餐（`plans`）、无订阅模板、无中转转发链 / `via_outbound`（后端 `outbounds.go:113-120` 显式 400 拒绝）、无一键新机、无临时流量表、无服务器分组、无财务红冲/每日计提/`BillingPriceVersion`、无外部主题市场/MJPEG；通知严格锁定 Telegram 单通道 4 类核心事件。
- ✅ **三表权密分离 & 零旧派生公式**：`virtual_inbounds` / `user_grants` / `user_inbound_credentials` 独立建表，撤销授权保留原凭证，就地改名保留不可变 `id` 不断网；全 CSPRNG 密钥且快照显式下发，Agent 零旧 HMAC/UUIDv5/SS-2022 公式派生。
- ✅ **零 `reflect`/`unsafe` 与真实内嵌双内核**：`agent/**` 目录 `0` 处导入 `reflect`/`unsafe`，真实内嵌未修改上游 `sing-box v1.14.3` + `xray-core v26.6.27` 并通过实机套接字流量测试。
- ✅ **默认防失联与边缘零泄露**：新服务器 `ssh_whitelist_enabled` 强制默认 OFF（`0`），防火墙 Tab 1 严禁显示任何 SSH 规则；`cf-pages/` 严格 `PUBLIC_KV` vs `SSH_SECRET_KV` 双命名空间隔离，根路径 `/` 零 SSH 按钮，`/<sub_path>/<token>` 纯只读零换链按钮。

---

## 四、逐菜单 / 逐组件详细审计明细

### 0. 登录、初始化与全局外壳（`/install` `/login` `AppShell`） — 14 / 14（100.0%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 初始化状态检测 & 路由守卫 | ✅ 真可用 | `web/src/App.tsx:56-76` → `GET /api/v1/install/status` → `panel/internal/api/install_handler.go:26-33` → `panel/internal/auth/session.go:148-154` |
| 2 | 首次初始化管理员表单与提交 | ✅ 真可用 | `web/src/pages/InstallPage.tsx:14-112` (Zod `schemas.ts:13-31`) → `POST /api/v1/install/setup` → `password.go:27,56-75` (Argon2id 全局单并发信号量 `globalArgonSem`) → 签发 Cookie + 审计 |
| 3 | 密码登录表单 + 显隐切换 | ✅ 真可用 | `web/src/pages/LoginPage.tsx:32-59,115-162` → `POST /api/v1/auth/login` → `ratelimit.go:8-84` (3m/5次锁定) + TG 通知（*注：`auth/middleware.go:39-54` `ClientIP` 无条件信任 `X-Forwarded-For`/`X-Real-IP`*） |
| 4 | 登录 Step 2 · TOTP 2FA 验证 & 返回 | ✅ 真可用 | `LoginPage.tsx:37-40,61-76,183-226` → `POST /api/v1/auth/login/totp` → `totp.go:75-161` (事务 + `totp_last_counter` 单调防重放) |
| 5 | Passkey (WebAuthn) 无密一键登录 | ✅ 真可用 | `LoginPage.tsx:78-96,170-178` → `POST /api/v1/auth/passkey/login/{begin,finish}` → `passkey.go:178-247` (IP 限流 + 更新凭证 + 审计) |
| 6 | 管理员 TOTP 绑定 / 确认 / 步进关闭 | ✅ 真可用 | `web/src/pages/SettingsCfPage.tsx:729-852` → `auth_handler.go:163-236` → AES-GCM 存库 + `RequireStepUp` 10m 窗 |
| 7 | Passkey 注册 / 列表 / 重命名 / 删除 | ✅ 真可用 | `SettingsCfPage.tsx:854-975` → `auth_handler.go:301-387` → `passkey.go:96-175,250-333` (`DeletePasskey` 校验最后登录方式返回 409) |
| 8 | 密码登录启停开关（防锁死闭环） | ✅ 已修复并实测验证 | 新增 `PUT /api/v1/auth/password-login` (`router.go:102`, `auth_handler.go:390-420`) 与 `SettingsCfPage.tsx` Tab 4 开关，单测 (`domain1_auth_test.go`) + Playwright 实测 0 Passkey 触发 `409 AUTH_LAST_METHOD_LOCKOUT`、有 Passkey 可切换纯无密模式（`5332b0f`） |
| 9 | HttpOnly Session 双过期 + `/session/touch` 续期 | ✅ 已修复并实测验证 | `AppShell.tsx` 接入活跃期 5 分钟节流 `POST /api/v1/auth/session/touch`，`client.ts` + `App.tsx` 接入 401 全局回调清空 `authKeys.me` 自动跳 `/login`（排除 login/totp 验证码误踢），单测 (`domain1_auth_dash.test.ts`) + Playwright 实测通过（`5332b0f`） |
| 10 | HTTPS / CookieSecure / RPOrigins & TLS 热重载 | ✅ 已修复并实测验证 | `tlsutil/manager.go:353` 赋值 `c.score = score`（`manager_score_test.go` 验证精确域名严格胜过泛域名）；`config.go:245-261` 自动追加随机高位端口 `https://localhost:<port>` / `https://127.0.0.1:<port>` 到 `RPOrigins`（`config_rporigins_test.go` 验证通过，`5332b0f`） |
| 11 | `AppShell` 退出登录（桌面 + 移动） | ✅ 真可用 | `web/src/layouts/AppShell.tsx:194,366-373,401-408` → `POST /api/v1/auth/logout` → 删 `admin_sessions` + 清 Cookie + 跳 `/login` |
| 12 | `AppShell` 深色/浅色主题切换 | ✅ 真可用 | `AppShell.tsx:197-204,359-365,393-400` + `web/src/styles/tokens.css:1-36`（持久化 `localStorage['lite-plus-theme']`） |
| 13 | `AppShell` 4 组 15 菜单导航 / 实时计数徽标 | ✅ 真可用 | `AppShell.tsx:186-255,260-349` + `web/src/layouts/nav.ts:39-216`：15 菜单与顶栏 `Agent WSS` 均为真实 API 数据 |
| 14 | `AppShell` 静态状态徽标（流量统计 / 沙箱绿点） | ✅ 已修复并实测验证 | 移除 `nav.ts` 写死 `开启`，`AppShell.tsx` 实时绑定 `useStatsConfig()` 动态切换 `开启`/`关闭`，底部沙箱状态圆点按真实在线节点动态变色，Playwright 实测通过（`5332b0f`） |

---

### 1. 仪表盘总览（`/dashboard`） — 10 / 10（100.0%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | KPI 1 · 服务器状态 + 点击跳转 `/servers` | ✅ 真可用 | `web/src/pages/DashboardPage.tsx:61-62,249-279` → `GET /api/v1/servers` (10s 刷新) → `navigate('/servers')` |
| 2 | KPI 2 · 今日流量概览（总计 / ↑ / ↓） | ✅ 真可用 | `DashboardPage.tsx:206-207,281-293` → `GET /api/v1/dashboard/summary` → `panel/internal/ops/telemetry.go:528-551,606-612` |
| 3 | KPI 3 · 数据库占用卡片 | ✅ 已修复并实测验证 | `ops/telemetry.go` 返回 `database_file_bytes` 与 `database_wal_shm_bytes`（含 `-wal`+`-shm`），`DashboardPage.tsx` 1:1 展示 `数据库文件 X \| WAL + SHM Y`，Go 单测 + Playwright 实测通过（`5332b0f`） |
| 4 | KPI 4 · 本月费用 / 年度累计 + 跳转 `/billing` | ✅ 已修复并实测验证 | `billing/fx.go` 离线无快照提供默认兜底汇率、`billing/service.go` + `ops/telemetry.go` 输出 `year_paid_micros`/`remaining_prepaid_micros`，`DashboardPage.tsx` 直接消费后端同源结果并展示 `剩余价值 ¥...`，Go 单测 + Playwright 验证与 `/billing` 严格一致且无 `$` 套 `¥`（`5332b0f`） |
| 5 | Row 2 左 · 时延监测概览 + 6h 趋势图 | ✅ 真可用 | `DashboardPage.tsx:210-219,330-376` + `telemetry.go:473-526`；已确认**完全无三网回程卡片**（*微瑕：`telemetry.go:516` 空小时补 0*） |
| 6 | Row 2 右 · 监测告警概览 + 跳转 `/notify` | ✅ 真可用 | `DashboardPage.tsx:221-235,378-455` → `telemetry.go:581,594-598,621-626`（*注：后端到期窗 30d，前端 fallback 7d*） |
| 7 | Row 3 左 · 续费日历月切换与点选明细 | ✅ 真可用 | `DashboardPage.tsx:83-126,460-623`：与成本中心 `billing_records` + `servers` 同源（*注：`upcomingByDay` 仅显当前到期日未推演未来月*） |
| 8 | Row 3 左 · 续费日历「标记已续」按钮 | ✅ 已修复并实测验证 | 修复 `web/src/lib/billing.ts` `billingCycleDaysToMonths` 对 7/14/45 天短周期返回 `0` 对齐后端 `renewalCycleBucketMonths`，按天顺延分支生效（`domain1_auth_dash.test.ts` 验证通过，`5332b0f`） |
| 9 | Row 3 右上 · 今日实时流量双曲线 | ✅ 已修复并实测验证 | `ops/telemetry.go` 改为截止当前 CST 小时的单调累计曲线（不再未来补 0 断崖跌落），并以 `traffic_daily_ledgers` 补齐重启基线；`ops_test.go` + Playwright 实测通过（`5332b0f`） |
| 10 | Row 3 右下 · 每日计费流量 30 天柱状图 | ✅ 真可用 | `DashboardPage.tsx:209,656-674` → `ops/traffic.go:634-724`（按 5 种计费模式聚合 `traffic_daily_ledgers` + 非破坏校准） |

---

### 2. 服务器管理（`/servers`） — 13 / 16（81.3%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 顶部 3 KPI 卡（总数/在线、月流量、月账单折合） | ✅ 真可用 | `GET /api/v1/servers` + `GET /api/v1/billing/fx`（*微瑕：`ServersPage.tsx:164` 将 `billing_cycle_days=0` 一次性机用 `Math.max(1,0)` 折入月度*） |
| 2 | 顶部搜索框 | ✅ 真可用 | 过滤名称/IPv4/region/公开备注（*微瑕：`ServersPage.tsx:150-156` 未匹配 `region_override`/`ipv6`*） |
| 3 | 严格 5 列表格 + 实时遥测 | ✅ 真可用 | 无服务器分组、无 SSH 端口列、无校准角标；遥测字段 `ServersPage.tsx:365-534` ↔ `ops/servers.go:49-108,1392-1481` 1:1 匹配 |
| 4 | `+ 添加服务器` → 3-Tab `.modal-lg` | ✅ 真可用 | `POST /api/v1/servers` 创建成功自动拉起部署弹框并携带一次性明文 `agent_token` |
| 5 | Tab 1 基础与 SSH 端口（双向同步防火墙） | ✅ 真可用 | `PUT /api/v1/servers/{uuid}`；改 `ssh_port` 自动同步防火墙并推 `firewall.apply` (`servers.go:747-750`) |
| 6 | Tab 2 标称带宽 / 月流量配额 / 5 种计费口径 | ✅ 真可用 | `NormalizeBandwidth` + `sum/max/min/up/down` (`traffic.go:19-71`) |
| 7 | Tab 2 流量重置时间（重置日 / 重置时刻 / 时区） | 🎨 样式偏离原型 | `web/src/pages/ServersPage.tsx:772-782` 仅渲染 `traffic_reset_day`，缺失原型 `frontend_ui_design.html:3689-3705` 的 `重置时刻`/`重置时区` 与 `恢复原始计量` 按钮（后端 `servers.go:162-163,751-764` 已支持） |
| 8 | Tab 2 非破坏性流量校准（`提交校准`） | ✅ 真可用 | `POST /api/v1/servers/{uuid}/traffic/calibrate` → 写 `traffic_calibration_adjustments` 差额行，不篡改 `traffic_daily_ledgers` |
| 9 | Tab 3 到期时间（留空为永久） | 🔌 前后端路径或字段不匹配 | 编辑清空到期日改永久静默失效：`web/src/pages/ServersPage.tsx:224` 发送 `billing_expired_at: null`，但 `panel/internal/ops/servers.go:167,702-705` `*string` 遇 `null` 视为 `nil` 直接跳过（仅识别 `""` 清空） |
| 10 | Tab 3 账单周期（含 `0` 一次性） | 🔌 前后端路径或字段不匹配 | `web/src/pages/ServersPage.tsx:107` `toDraft` 写 `s.billing_cycle_days \|\| 30`，编辑 `billing_cycle_days=0`（一次性/永久）服务器时被静默重置为 `30`（月付），保存即覆盖 |
| 11 | Tab 3 周期金额 / 币种 / 快捷顺延 / 自动续费 | ✅ 真可用 | 整数微元 `billing_price_micros` + `addMonthsClamped` 月末截断，与成本中心同源 |
| 12 | 弹框 `保存服务器信息` / `取消` | ✅ 真可用 | 联动失效 `['servers']` / `['firewall','ssh']` / `['dashboard']` |
| 13 | 行操作 `部署` → 一键部署弹框（Linux/Docker） | ✅ 真可用 | 强约束 `https://.../install-agent.sh` + `wss://.../api/agent/ws` + 一次性 `?token=` + 非 root 3 Capabilities + A.3 调优（*微瑕：`ServersPage.tsx:928` 用 `md`，原型 `L3776` 为 `.modal-sm`*） |
| 14 | 部署弹框 `🔄 轮换 Token (24h 宽限)` | ✅ 真可用 | `POST /api/v1/servers/{uuid}/rotate-token` + `ws/hub.go:244-254` 新 Token 认证成功即清 `previous_token_hash` |
| 15 | 行操作 `编辑` | ✅ 真可用 | 加载当前行进入 `.modal-lg` |
| 16 | 行操作 `删除` | ✅ 真可用 | 阻塞遥测、回填 `billing_records.server_name` 后级联删子节点表，`0001_init.sql:605` `ON DELETE SET NULL` 完整保留账本 |

---

### 3. 防火墙管理（`/firewall`） — 16 / 22（72.7%）

| # | 所属页签 / 控件 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 顶部 3 页签切换（端口与入站 / SSH 开放 / 动态防护） | ✅ 真可用 | `FirewallPage.tsx:513-525` |
| 2 | Tab 1 节点下拉筛选（含 `全部节点`） | 🔌 前后端路径或字段不匹配 | `web/src/pages/FirewallPage.tsx:65,121-123,556-567` 提供 `全部节点`，但后端仅有单节点 `/api/v1/firewall/nodes/{uuid}/rules`，前端将 `all` 静默回退为 `servers[0]` 且无提示 |
| 3 | Tab 1 来源筛选下拉 | ✅ 真可用 | `FirewallPage.tsx:195-199,568-576` |
| 4 | Tab 1 `默认拒绝入站 (default_deny)` 开关 | ✅ 真可用 | 开启前 `ops/firewall.go:200-211` 调 `firewall.snapshot` fail-closed 拦截 ufw/firewalld；Agent `6s` 看门狗自动回滚（*注：`firewall.go:273` 忽略推送返回值，回滚不反写 DB*） |
| 5 | Tab 1 `禁 Ping (block_ping)` 开关 | ✅ 真可用 | 双栈写入 `icmp/icmpv6 echo-request drop`（*注：`FirewallPage.tsx:215` 透传 `protection_enabled` 多推一次 `protection.apply`*） |
| 6 | Tab 1 `单 IP 并发动态防护 (-200)` 快捷开关 | 🔌 前后端路径或字段不匹配 | `web/src/pages/FirewallPage.tsx:280-285,625-630` 仅置 `enabled=true` 未置 `runtime_enabled=true`（新节点默认 `false`），而 Agent `agent/internal/protection/engine.go:221` 判 `m.enabled = p.Enabled && p.RuntimeEnabled`，致 Tab 1 打开后内核未生效 |
| 7 | Tab 1 `策略与封禁 →` 跳转按钮 | ✅ 真可用 | `FirewallPage.tsx:637-643` 切换至 Tab 3 |
| 8 | Tab 1 规则列表（入站联动 `[deny-others]` + 严禁 SSH） | ✅ 真可用 | 前后端双重过滤确认 Tab 1 零 SSH 规则（`firewall.go:279-293,336,1143-1146,1170` + `FirewallPage.tsx:185-194`），`去入站编辑` 跳 `/inbounds` |
| 9 | Tab 1 `+ 新建防火墙规则` / 编辑 / 删除 `.modal-sm` | 🎨 样式偏离原型 | CRUD 真可用；但 `web/src/pages/FirewallPage.tsx:1672-1755` 缺失原型 `L3513-3548` 的「目标服务器」下拉，也缺少后端已支持（`firewall.go:1130`）的 `TCP+UDP (both)` 与双栈选项 |
| 10 | Tab 2 全局 + 单节点 SSH 白名单增删 | ✅ 真可用 | `GET/POST /api/v1/firewall/ssh/whitelist` 自动规范化 `/32`/`/128` 并下发受影响节点 |
| 11 | Tab 2 白名单 `✕` 移除 + 防锁死 (`>=1` CIDR) | ✅ 真可用 | 前后端双重拦截删空已收紧节点白名单 (`409 SSH_WHITELIST_LOCKOUT`) |
| 12 | Tab 2 各服务器 `启用 SSH 收紧（默认关）` | ✅ 真可用 | 新服务器强制默认 `0` (`0001_init.sql:119`, `servers.go:416`)；开启强校验 `>=1` CIDR |
| 13 | Tab 2 各服务器 `SSH 端口` 内联编辑 + `保存` | ✅ 真可用 | `PUT /api/v1/servers/{uuid}` 与 `/servers` 双向同步并下发 `firewall.apply` |
| 14 | Tab 2 `临时开启 SSH` & `立即关闭` | ✅ 真可用 | `POST /api/v1/firewall/ssh/nodes/{uuid}/temp` → WSS `firewall.ssh_temp` → Agent `@ssh_temp4\|6` 内核原生 timeout Set |
| 15 | Tab 2 `🔑 测试 CF 2FA 临时敲门` 按钮与弹框 | 🎨 样式偏离原型 | `web/src/pages/FirewallPage.tsx:887-898,1759-1825` 复用后台普通临时开启弹框（`source=panel`），未实现原型 `L2898-2952` `#sshKnockModal` 的 6 位 TOTP 校验与 CF KV 敲门测试 |
| 16 | Tab 3 节点选择器 + `enabled` / `runtime_enabled` 双开关 | ✅ 真可用 | `GET/PUT /api/v1/protection/nodes/{uuid}` → WSS `protection.apply` → Agent `table inet liteplus_protection` (`-200`) |
| 17 | Tab 3 节点防护白名单增删 + 命中自动解封 | ✅ 真可用 | `protection.go:283-285,292-359` 自动撤销活跃本地/组封禁并推 `unban` |
| 18 | Tab 3 防护策略列表/删除 & `新增防护策略` 表单 | 🔌 前后端路径或字段不匹配 | ① `web/src/pages/FirewallPage.tsx:92-105,1181-1252` state 已定义 `log_source_id`/`syn_rate`/`ban_duration_sec` 但 JSX **未渲染对应控件**（亦缺 L7 `request_threshold`/`paths`），致 UI 无法关联 L7 日志源、`proxy`-`enforce` 守卫不可达；② `panel/internal/nodemgt/firewall_linkage.go:333-395` 同步入站并发限流时用 `wsproto.ProtectionPolicySpec` 覆写 `policies_json`，剥离既有 L7 字段并漏发 `log_sources` |
| 19 | Tab 3 L7 日志源增删 (`nginx`/`caddy`/`sshd`) | ✅ 真可用 | 持久化并校验 parser、单节点最多 1 条 `sshd` 与 `proxy`-`enforce` 守卫（受 #18 制约暂无法在 UI 被策略引用） |
| 20 | Tab 3 封禁列表 / `手动封禁 IP` / `解封` & `全组解封` | 🔌 前后端路径或字段不匹配 | 单节点临时/永久封禁与全组解封可用；但选「关联组」手动封禁时 `web/src/pages/FirewallPage.tsx:367-373` 仅调单节点 `POST /protection/nodes/{uuid}/bans`，**未调后端已实现的 `POST /api/v1/protection/groups/{id}/broadcast-ban`** (`ops/service.go:280`) |
| 21 | Tab 3 跨节点联动防护组 CRUD + 成员移出清理 | ✅ 真可用 | `.../leave` 剥离策略 `group_id`、撤销共享封禁、在线推空快照、离线落库 `ops_pending_group_leaves` |
| 22 | 节点重连自动对账（Reconnect Reconciliation） | ✅ 真可用 | `panel/internal/ops/reconcile.go:143-301` 严格按序重放防火墙/临时 SSH/动态防护/组快照/离线退组/封禁/待应用配置 |

---

### 4. 入站管理（`/inbounds`） — 19 / 19（100.0%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 搜索框 + 节点/9 协议筛选 + 4 KPI 卡片 | ✅ 真可用 | 仅含 9 种官方协议（无 WireGuard），KPI 均由真实接口计算 |
| 2 | 节点筛选 + 协议筛选下拉 | ✅ 真可用 | 实时过滤 + 后端支持 `node_uuid`/`protocol` |
| 3 | 4 张 KPI 卡片 | ✅ 真可用 | 物理/启用、虚拟入站总数、防火墙联动数、双内核分布均真实 |
| 4 | 行内 `↑` / `↓` 排序按钮 | ✅ 真可用 | `POST /api/v1/inbounds/reorder` 事务更新 `sort_index` 并标脏订阅 |
| 5 | 行内启用/停用 Switch | ✅ 真可用 | `PUT /api/v1/inbounds/{id}` 校验端口撞车、同步防火墙/限流并推 WSS |
| 6 | 列表虚拟入站徽章（点 `✏️` 就地改名） | ✅ 真可用 | 打开编辑弹窗并聚焦对应 `v.id` 改名输入框 |
| 7 | 行内「自检」按钮 | ✅ 已修复并实测验证 | `outbounds.go` `BuildOutboundFromInbound` 调用 `compileInboundCredentials` 解析活跃 `user_inbound_credentials`（含 SS-2022 `server_key:user_key` 与全传输/安全参数），Go 单测 (`domain3_audit_fixes_test.go`) + Playwright 真实 `lite-agent` SS-2022 端到端 204 自检通过（`aaad3f8`） |
| 8 | 行内「编辑」/「删除」按钮 | ✅ 真可用 | 删除先解绑防火墙 + 移除 `inb-<id>` 限流 + 级联删虚拟入站/授权/凭证 + 推快照 |
| 9 | `+ 新建入站` & `.modal-lg` 固定高度 5-Tab 弹窗 | ✅ 真可用 | 固定高度 `min(690px,88vh)` 匹配原型，支持保存并异步下发 |
| 10 | Tab 1 9 协议动态裁剪与核心锁 | ✅ 真可用 | `hy2`/`tuic`/`anytls` 锁 `sing-box`、`xhttp`/`allow_transparent` 锁 `xray`、拒 `wireguard`，三端一致 |
| 11 | Tab 1 随机端口 `🔀` & `(l4_proto, stack, port)` 防撞车 | ✅ 真可用 | 前/后/Agent 三端跨 `sing-box` 与 `xray` 联合校验 |
| 12 | Tab 1 SS-2022 `ss_server_key` & 128↔256 密钥重生成 | ✅ 真可用 | 16B/32B Base64 校验；切换 128↔256 在同事务重生成服务端密钥与全部用户凭证 |
| 13 | Tab 1 HTTP / SOCKS 多账号编辑器 | ✅ 真可用 | `accounts_dirty=false` 传 `undefined` 保留存量账号，支持增删/随机/取消 |
| 14 | Tab 1 中文虚拟入站 CRUD & 就地改名 | ✅ 真可用 | `POST`/`PATCH`/`DELETE /api/v1/inbounds/{id}/virtual-inbounds`，保留不可变 `id` 与 `<user_id>@v<vid>` 不断网 |
| 15 | Tab 1 防火墙联动 + `max_conns_per_ip` 解耦 & 中转置 0 | ✅ 真可用 | 独立控制 `inb-<id>` 策略；白名单中转自动追加 `[deny-others]` 并置 TCP 限流为 0（*注：`InboundsPage.tsx:1295` 列表展示硬编码文案 `不限流(0)`*） |
| 16 | Tab 2 传输层（TCP/WS/gRPC/HTTPUpgrade/XHTTP/AnyTLS/HY2/TUIC/UDP Fragment） | ✅ 真可用 | 按协议与内核动态显隐，`udp_fragment` 严格仅限 `sing-box` UDP 协议 |
| 17 | Tab 3 安全层（VLESS Flow / TLS `cert_id` 必填 / 双回环回落） | ✅ 真可用 | `VLESS+TCP+(TLS\|REALITY)` 默认 `xtls-rprx-vision`；TLS 强制 `cert_id`；`:8443` vs `:8080` 与禁 `AnyTLS+TLS` 回落三端强制校验 |
| 18 | Tab 3 REALITY 公钥复制 + 伪装站填入 + 单/批量探测 | ✅ 真可用 | `POST /api/v1/inbounds/reality-probe` → WSS `proxy.reality.probe` 真实 TLS1.3+ALPN+SAN 探测 |
| 19 | Tab 4 嗅探（REALITY/Vision 锁 `route_only`）& Tab 5 高级地址栈 | ✅ 真可用 | 前后端均校验节点真实公网 IPv4/IPv6 |

---

### 5. 出站管理（`/outbounds`） — 11 / 11（100.0%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 单跳多节点出站架构（无转发链 / 无 `via_outbound`） | ✅ 真可用 | DB/UI 无转发链，后端 `outbounds.go:113-120` 显式 400 拒绝 `settings.via_outbound` |
| 2 | 保留名 `direct` / `block` 禁用 & 同节点 Tag 查重 | ✅ 真可用 | 前后端双重拦截 |
| 3 | 出站列表 + 编辑/删除 + 多节点部署 | ✅ 真可用 | 事务写 `outbound_nodes` + 推节点快照（*注：`OutboundsPage.tsx:408-409` 状态列乐观显示 `N/N 已生效`*） |
| 4 | 极速导入：`从已有入站一键填充` | ✅ 已修复并实测验证 | `outbounds.go` 返回活跃用户凭证与全量传输/安全参数，`web/src/lib/outboundForm.ts` + `OutboundsPage.tsx` 完整映射所有字段，单测 + Playwright 实测通过（`aaad3f8`） |
| 5 | 极速导入：`分享链接解析` (`parse-uri`) | ✅ 已修复并实测验证 | `share_uri.go` 对 `ss://` 同时输出 `method` & `ss_method` 并补全 `httpupgrade`/`xhttp`/`insecure`，前端完整填充，单测 + Playwright 实测通过（`aaad3f8`） |
| 6 | Tab 1 基础表单与加密 `secrets` 持久化 | ✅ 已修复并实测验证 | `OutboundsPage.tsx` + `outboundForm.ts` 支持 HTTP/SOCKS `username+password`、TUIC `uuid+password`、`freedom` `domain_strategy`、`enabled` 开关，后端 `UpdateOutbound` 支持部分密钥合并保留（`aaad3f8`） |
| 7 | Tab 2 传输 · 安全表单 & Agent 出站编译 | ✅ 已修复并实测验证 | 移除无效 `reality_meta`，Tab 2 完整支持 `reality_public_key`/`short_id`/uTLS/`ws`/`grpc`/`httpupgrade`/`xhttp`/`obfs`/`congestion_control`；`agent/internal/proxy/compiler.go` 完整编译 sing-box `transport`/uTLS/obfs 与 Xray `streamSettings`，经真实内嵌双内核单测验证（`compiler_outbound_failover_test.go`，`aaad3f8`） |
| 8 | 列表行「测速」按钮（多节点并行 204 探测） | ✅ 真可用 | `POST /api/v1/outbounds/probe` → 并行 WSS `proxy.outbound.probe` → Agent 实测 TCP RTT + HTTP 204 RTT + Egress IP + 8 类错误归因 |
| 9 | 弹窗「⚡ 弹框先测延迟（不保存）」 | ✅ 已修复并实测验证 | 编辑态透传 `outbound_id` + `draft`，后端 `ProbeOutbound` 自动合并库内加密 `secrets`，单测 + Playwright 空白密码编辑预检 204 通过（`aaad3f8`） |
| 10 | 居中 `.modal-md` 多节点测速结果弹窗 | ✅ 已修复并实测验证 | `shared/wsproto/rpc.go`、`diag/outbound.go`、`nodemgt/outbounds.go` 改用 `*float64` 可空 RTT（离线/失败/UDP 返回 JSON `null`），前端渲染 `--`/`超时`，Playwright 验证离线节点零 `0.0 ms`（`aaad3f8`） |
| 11 | 测速弹窗自定义 URL &「🔄 重新测速」 | ✅ 真可用 | 正确透传 `test_url` 并重放 `lastProbePayload` |

---

### 6. 路由与规则（`/routes`） — 13 / 13（100.0%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 3-Tab 导航结构（确认无订阅 Tab） | ✅ 真可用 | 严格仅含 `路由规则` / `GeoData 规则源` / `路由命中测试` |
| 2 | Tab 1 搜索 + 节点筛选 + 启用 Switch + 删除 | ✅ 真可用 | Priority 升序，`PUT`/`DELETE /api/v1/routes/{id}` 真实落库并推送快照 |
| 3 | Tab 1 列表「适用源入站 / 虚拟入站」显示列 | ✅ 已修复并实测验证 | `routes.go` `loadRouteSources` `LEFT JOIN` 返回 `inbound_name`/`virtual_inbound_name`，`RoutesPage.tsx` 辅以 `inboundLookup` 反查，Playwright 验证真实中文名 `入站名 [虚拟入站名]`（`aaad3f8`） |
| 4 | Tab 1 新建/编辑弹窗（多节点 + 源入站/虚拟入站 + AND 条件） | ✅ 真可用 | 完整语法校验与目标出站在全部选中节点的覆盖度校验 |
| 5 | Tab 1 跨内核强校验（禁 `xray -> anytls/hy2/tuic`） | ✅ 真可用 | 覆盖主/备出站，前/后/Agent 三端拦截并给切换建议 |
| 6 | Tab 1 `failover` 故障备用高可用策略 | ✅ 已修复并实测验证 | `RoutesPage.tsx` 切换 `failover` 自动初始化 `backup_outbound_tag='direct'`；`agent/internal/proxy/compiler.go` 实现 sing-box `urltest` 故障切换组与 Xray `balancers`+`observatory`，经真实双内核加载单测与 Playwright 验证（`aaad3f8`） |
| 7 | Tab 2 GeoData 规则源表单 + 镜像快捷 + 保存 | ✅ 真可用 | `PUT /api/v1/geodata/config` 持久化至 `system_settings` |
| 8 | Tab 2 `/geodata/catalog` 读取 & `🔄 立即检查更新` | ✅ 已修复并实测验证 | `RoutesPage.tsx` `handleSaveGeo`/`handleRefreshGeo` 后清空 `setGeoDraft(null)` 并消费 `/geodata/catalog` `geosites`/`geoips` 数组（`aaad3f8`） |
| 9 | Tab 2 Shadowrocket 导出按钮（`导出并复制清单`） | ✅ 已修复并实测验证 | `RoutesPage.tsx` + `endpoints.ts` 接入真实 `GET /api/v1/geodata/export/shadowrocket` 导出完整 `RULE-SET` 文本并复制，Playwright 实测 200 通过（`aaad3f8`） |
| 10 | Tab 2 可用规则集浏览器（点击标签新建路由） | ✅ 真可用 | 23 Geosite + 4 GeoIP 与后端权威清单同步，点击切 Tab 1 打开预填弹窗 |
| 11 | Tab 3 `.srs` 命中测试器：官方 v1/v2/v3 解析 & Trace | ✅ 真可用 | `srs_matcher.go:159-1112` 完整解析官方 SRS 二进制（zlib + succinct trie + IPSet + v2/v3 字段）+ 离线兜底 |
| 12 | Tab 3 `.srs` 命中测试器：源入站/**虚拟入站** & 授权校验 | ✅ 已修复并实测验证 | `RoutesPage.tsx` 下拉框完整列出物理入站与 `入站 [虚拟入站]` 并透传 `virtual_inbound_id`，`routes.go` 增加 800ms 短超时 DNS 解析，单测 + Playwright 命中测试通过（`aaad3f8`） |
| 13 | Tab 3 快捷目标芯片一键执行测试 | ✅ 真可用 | 自动填目标并触发 `POST /api/v1/routes/test` |

---

### 7. 用户管理（`/users`） — 17 / 21（81.0%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 顶栏搜索框 + 状态筛选 | ✅ 真可用 | 实时过滤 `username`/`remark` 与 `active`/`disabled`/`expired` |
| 2 | 顶栏状态筛选下拉 | ✅ 真可用 | 对齐后端三态 |
| 3 | `+ 新建用户` 按钮 → 4-Tab `.modal-lg` | ✅ 真可用 | 固定高度 `.modal-lg`，零套餐/零订阅模板 |
| 4 | 4 项 KPI 概览卡 | ✅ 真可用 | 由 `GET /api/v1/users` + 45s `user_online_ips` 实算 |
| 5 | 表格行内状态 `<Switch>` | ✅ 真可用 | 切 `disabled` 时即时 `broadcastUserRevoke` + 推节点快照 + 标脏 CF KV |
| 6 | 表格行「复制订阅链接」 | ✅ 真可用 | `copyText(buildSubUrl(u))`（含 `execCommand('copy')` 非 HTTPS 兜底） |
| 7 | 表格行「订阅」预览弹框（6 大 `?target=` 复制） | ✅ 真可用 | 读取 `cf_edge_config` 拼装 URL，支持 6 主流客户端直链复制 |
| 8 | 重置订阅 Token（预览弹框 & Tab 1） | 🔌 前后端路径或字段不匹配 | `panel/internal/nodemgt/handlers.go:938-949` 仅返 `UserSubscriptionSummary` 无 `subscription_url`；`web/src/api/endpoints.ts:1027` 回退硬编码 `` `/s/${token}` ``，致 `UsersPage.tsx:406` Toast 忽略自定义 `sub_path` |
| 9 | 表格行「删除」按钮 | ✅ 真可用 | 级联删 + 踢线 + 推快照 + 删 CF KV `sub:<token>` |
| 10 | `.modal-lg` Tab 1 基础资料 | ✅ 真可用 | 字段绑定完整 |
| 11 | Tab 1 `🔄 轮换全部入站密钥` | ✅ 真可用 | `POST /api/v1/users/{id}/credentials/rotate` → 独立 CSPRNG 轮换 + 推快照 + CF KV |
| 12 | Tab 1 `⚡ 强制踢线` | 🔌 前后端路径或字段不匹配 | `panel/internal/nodemgt/users.go:1182-1190` 广播 `proxy.user.revoke` 后**未补发 `proxy.config.apply`**，而 `agent/internal/proxy/interceptor.go:334-345,522-524` 将用户写入持久化 `denied.json`，导致活跃用户被永久拉黑直至发生其他配置下发 |
| 13 | Tab 2 流量上限 / 重置日 / 快捷预设 / `+100 GB 临时扩容` | ✅ 真可用 | 直接配额（无临时流量表），北京时间 00:00 月末截断重置 |
| 14 | Tab 2 `清零已用` (`POST /users/{id}/reset-usage`) | 🔌 前后端路径或字段不匹配 | `panel/internal/nodemgt/users.go:1060-1077`（及月度重置 `users.go:1116-1120`）仅清 `proxy_users.used_bytes` 未截断 `quota_ledgers`；`panel/internal/sub/service.go:176-185` 汇总全历史 `quota_ledgers` 且 `landing.go:145-148` 用其覆盖 `used=0`，致订阅头与落地页清零后仍显旧用量 |
| 15 | Tab 2 到期时间 / 限速 / IP 上限 / 快捷续期 | ✅ 真可用 | `expires_at: ""` 显式清空为 `NULL` 设为永久 |
| 16 | Tab 3 入站授权（物理+中文虚拟入站） | ✅ 真可用 | 单事务替换 `user_grants`，撤销保留原密钥 |
| 17 | Tab 4 外部链接 CRUD (`link`/`subscription`) | ✅ 真可用 | 增删改/启停/类型切换/`name_prefix`/`expires_at`/`last_error` 全贯通 |
| 18 | 弹框底栏「保存并同步节点 / CF KV」 | ✅ 真可用 | 单事务落库 + 推节点 + 标脏 CF KV |
| 19 | 授权数徽章 → 快速授权 `.modal-md` | ✅ 真可用 | 仅提交 `{ id, grants }`，保留原凭证不断网 |
| 20 | 在线 IP 徽章 → 在线 IP `.modal-sm` | ✅ 真可用 | 45s 窗口 + 过滤 loopback/unspecified |
| 21 | 在线 IP 弹框 `🧹 清除在线 IP 并踢线` | 🎨 样式偏离原型 | `POST /api/v1/users/{id}/clear-ips` 全链路真可用，但 `web/src/pages/UsersPage.tsx:1449` 失败时写入主页面 `setErrorState(err)` 被弹框遮挡，弹框内未渲染错误 |

---

### 7.5 订阅引擎与旧订阅迁移（`panel/internal/sub/` + `lite-ctl migrate-legacy-subs`） — 7 / 12（58.3%）

| # | 功能 / 机制 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 8 目标零模板编译器 (`mihomo`..`v2ray`) | ✅ 真可用 | 内置 CN Direct / AI / Streaming / Crypto 非美 / 广告拦截预设 (`compiler.go:56-733`) |
| 2 | 8 级 UA 识别链 + `?target=` 覆盖 | ✅ 真可用 | Panel `ua.go:34-137` 完整对齐（*注：`cf-pages/functions/lib/subscription.ts:20-25,34` 未支持别称且 `surge-mac` 漏 `darwin`*） |
| 3 | 逐节点兼容性过滤 + `DIRECT` 兜底 | ✅ 真可用 | `compiler.go:108-172` |
| 4 | 外部订阅 25 段 SSRF 防护与缓存 | 🔌 前后端路径或字段不匹配 | 25 段 CIDR、无代理、≤3跳、6s、2MiB、Dial 钉死 IP、5m/30s 缓存均到位；但 `panel/internal/sub/ssrf.go:218-226` singleflight 并发等待者固定返回 `usedStale=false`，上游故障时 `service.go:468` 丢弃陈旧降级节点 |
| 5 | 外部链接 URI 解析聚合 (`parseExtraURI`) | 🔌 前后端路径或字段不匹配 | `panel/internal/sub/service.go:606-622` 遗漏 `serviceName`(gRPC)、`spx`、`obfs`/`obfs-password`、`congestion_control`，并将 `httpupgrade`/`xhttp` 的 `path`/`host` 误填 `WSPath`/`WSHost` |
| 6 | 动态 `sub_path` 免重启生效 | 🔌 前后端路径或字段不匹配 | `panel/internal/sub/handlers.go:22,108-110` 固定挂载 `/s/{token}` 未校验 `resolveLiveSubPath(r) == "s"`，改自定义路径后旧 `/s/{token}` 仍返回 200（CF Pages 侧已正确返 404） |
| 7 | 锁定响应头 (`Subscription-Userinfo` 等) | 🔌 前后端路径或字段不匹配 | 同「用户管理 #14」：`panel/internal/sub/service.go:176-185` 致清零/月重置后 `upload`/`download` 不归零 |
| 8 | 富只读 HTML 落地页（离线二维码 + 零换链） | ✅ 真可用 | Panel (`landing.go`) 与 CF Pages (`subscription.ts`) 均含具体节点、复制 URI、离线 ISO/IEC 18004 SVG QR、6 端导入、零轮换按钮 |
| 9 | CF KV `sub:<token>` 2s 防抖同步 | 🔌 前后端路径或字段不匹配 | `panel/internal/sub/kv_sync.go:220-224,271` 对 `usageOnly=true` 未移出或延后检查，1s 定时器每秒重复查库/拉远程订阅/编译 8 目标长达 60 分钟 |
| 10 | `POST /api/v1/sub/sync-kv` & `/sub/preview/{id}` | ✅ 真可用 | 手动推 KV 与按 `?target=` 预览真可用 |
| 11 | CLI `lite-ctl migrate-legacy-subs` 只读迁移 | ✅ 真可用 | `migrate_legacy.go:73` 严格 `mode=ro`，仅迁用户基础+32-hex Token+`sub_path`，支持 `--dry-run`/`--sync-cf-kv` |
| 12 | API `POST /api/v1/sub/migrate-legacy` | ✅ 真可用 | Session-Only 鉴权 + 审计记录 (`handlers.go:41,211-230`) |

---

### 8. 流量统计（`/stats`） — 8 / 12（66.7%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 顶部全局「统计开关」(`<Switch>`) | ✅ 真可用 | `GET/PUT /api/v1/stats/config` 持久化并推送在线节点 `StatsOn` |
| 2 | 左侧导航栏「流量统计」徽章状态 | ✅ 已修复并实测验证 | 已随域 1 修复（`5332b0f`）：`AppShell.tsx` 动态绑定 `useStatsConfig()`，Playwright 验证开关切换即时同步 `开启`/`关闭` |
| 3 | 顶部用户筛选下拉 | ✅ 真可用 | 同时透传 `user_id` 到 `/stats/nodes` 与 `/stats/domains` |
| 4 | 顶部 `↻ 刷新` 按钮与更新时间 | 🎨 样式偏离原型 | 拉取真实数据，但 `web/src/pages/StatsPage.tsx:32` 将 `now` 固化于首次挂载，点击刷新后 `rangeHeaderText` (`L127-143`) 不更新 |
| 5 | Section 1 统计范围切换 (`7d` / `3d` / `1d`) | ✅ 真可用 | `GET /api/v1/stats/nodes?range=7d\|3d\|1d` |
| 6 | Section 1 4 项 KPI + 分段占比条 + 节点/虚拟入站明细表 | ✅ 真可用 | 1:1 对齐原型 `L993-1043`，正确聚合虚拟入站 `[name]` 与合计行 |
| 7 | Section 2 节点筛选下拉 + 主域名搜索框 | ✅ 真可用 | 透传 `node_uuid` 与 `domain` (`root_domain LIKE`) |
| 8 | Section 2 时间窗口 (`30m`/`24h`/`7d`/`custom`) | 🔌 前后端路径或字段不匹配 | `panel/internal/nodemgt/usage_stats.go:520-522,550-551` 过滤 `bucket_start >= FormatUTC(fromTime)` 未向下对齐分桶起点，致 `30m` 及非整点 `custom` 丢失首个活跃分桶 |
| 9 | 三级滚动聚合 (`5m`/`30m`/`1d`) + 5m 清理 | ✅ 真可用 | `panel/internal/app/app.go:277,290` 每 5 分钟调度 `PruneAndTrimStatsBuckets` |
| 10 | Section 2 时段总流量堆叠图 (`#2563eb`/`#14b8a6`) | 🔌 前后端路径或字段不匹配 | `web/src/api/endpoints.ts:1236` 用 `pt.bucket_start.slice(11, 16)` 截 UTC 时分；因 `1d` 桶存 CST 00:00 即 `T16:00:00Z` (`usage_stats.go:267-270`)，致 `7d` 与跨日 `custom` 所有柱子 X 轴全显 `16:00`，且 `30m`/`24h` 显 UTC |
| 11 | Section 2 Top-20 主域名粘性热力矩阵表 | 🔌 前后端路径或字段不匹配 | 同 #10：`web/src/api/endpoints.ts:1236` + `web/src/pages/StatsPage.tsx:612` (`key={b.label}`) 致 `7d` 模式 7 列日期表头全显 `16:00` 并触发 React 重复 key 警告 |
| 12 | WSS 用量闭环 (`metrics.usage` → `QuotaLedger` → `ack` → 10% `sync_quota`) | ✅ 真可用 | `agent/cmd/lite-agent/main.go:585-599` → `wsproto.UsageDedupKey` → `usage_stats.go:149-257` → `ws/hub.go:384-389` → `wsclient/client.go:153,233-244` 全闭环 |

---

### 9. 伪装站与证书（`/decoy`） — 12 / 15（80.0%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 双 Tab 切换 (`伪装站列表` / `证书与根证书`) | ✅ 真可用 | `DecoyPage.tsx:240-246` 实时计数 |
| 2 | 顶部 `管理 CF 凭证池` 跳转 | ✅ 真可用 | `navigate('/settings-cf')` |
| 3 | 顶部 `+ 新建节点伪装站` 按钮 | ✅ 真可用 | 打开创建弹窗 |
| 4 | Tab 1 防慢连接快断基线 3 卡片 | ✅ 真可用 | 与 `agent/internal/decoy/server.go:22-37`（禁 KA/3s/5s/GET+HEAD/128 并发/`127.0.0.1:8443`&`8080`/零 CF Token）一致 |
| 5 | Tab 1 伪装站 7 列表格 | ✅ 真可用 | 7 列与原型 `L1890-1899` 一致 |
| 6 | Tab 1 伪装站 CF DNS 凭证自动匹配 & 清除 | 🔌 前后端路径或字段不匹配 | `web/src/pages/DecoyPage.tsx:122-129` 用 `cfCreds.find`（非最长后缀，后端 `cf/service.go:388-412` 为最长后缀）；`DecoyPage.tsx:164-174` 选「不使用 CF 自动化」未传 `disable_cf_auto: true`，致 `decoys.go:208` 新建仍回填、`decoys.go:320-325` 编辑无法清空旧 `cf_credential_id` |
| 7 | Tab 1 伪装站关联证书 (`cert_id`) 选择与清空 | 🔌 前后端路径或字段不匹配 | 编辑改回「自动匹配」（`cert_id: null`）被 `panel/internal/nodemgt/decoys.go:316-319` (`if in.CertID != ""`) 静默忽略；另仅被伪装站引用的 `file` 证书在 `snapshot.go:265-277` 与 `agent/internal/proxy/manager.go:143-147` 漏传 `cert_path`/`key_path` |
| 8 | Tab 1 伪装站表单提交 (`模板`/`并发`/`:80 跳转`/DNS 同步) | 🔌 前后端路径或字段不匹配 | 零 CF Token 下发 Agent 严格达标；但 `web/src/pages/DecoyPage.tsx:164-174` 从未发送 `sync_dns: true`，致 `decoys.go:239-243` 的 CF `A/AAAA` 解析从 UI 永不触发（且 `decoys.go:285-291` 编辑缺通配符与 `cert_id` 存在性校验） |
| 9 | Tab 1 伪装站 `删除` 按钮 | ✅ 真可用 | `DELETE /api/v1/decoys/{id}` 并推送新快照 |
| 10 | Tab 2 `+ 签发 / 绑定证书` 按钮 | ✅ 真可用 | 打开证书创建弹窗 |
| 11 | Tab 2 签发/绑定证书弹窗 (`root` / `file` / `acme`) | ✅ 真可用 | `root` 真实 RFC 8555 ACME v2 DNS-01 + 1.1.1.1 TXT 轮询与清理；`file` 1m SHA256 热载 + `cert_reloaded` 回写；`acme` Agent 本地 RSA-2048 CSR（私钥不离节点） |
| 12 | Tab 2 `立即巡检续期` + 15m 自动续期调度 | ✅ 真可用 | 批量调 `/certs/{id}/renew`；后端 15m 调度 (`app.go:270`, `certs.go:1008-1121`) 已启动 |
| 13 | Tab 2 Root 证书 `绑定节点` 弹窗 | ✅ 真可用 | 强校验 `ValidateSingleLevelShareDomain` 并 `proxy.cert.apply` 扇出下发 |
| 14 | Tab 2 Root 证书 `续期并扇出` | ✅ 真可用 | `issueRootCert` + `fanOutRootCert` (`certs.go:845-897`) |
| 15 | Tab 2 证书 `删除` & `CERT_IN_USE` 保护 | ✅ 真可用 | `certs.go:983-1000` 检查入站/伪装站/子证书引用返回 `409 CERT_IN_USE` |

---

### 10. CF 凭证与订阅设置（`/settings-cf`） — 11 / 14（78.6%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 4 个 Tab 切换 (`DNS` / `公开 KV` / `SSH 2FA` / `账号安全`) | ✅ 真可用 | `SettingsCfPage.tsx:256-265` |
| 2 | Tab 1 CF DNS 凭证池 5 列表格 + 默认角标 | ⚠️ 假数据Mock | 5 列与 Token 脱敏真实，但 `web/src/pages/SettingsCfPage.tsx:322-326` 将「默认」角标硬编码到 `idx === 0`（后端 `cf/service.go:177` 仅按 `root_domain ASC` 排序） |
| 3 | Tab 1 `+ 新增` / `编辑` CF DNS 凭证 | ✅ 真可用 | AES-256-GCM 加密存主控库，Session-Only |
| 4 | Tab 1 `测试连接` 权限校验 | ✅ 真可用 | `POST /api/v1/cf/credentials/{id}/verify` 真查 `/user/tokens/verify` + Zone DNS 读权限 |
| 5 | Tab 1 `删除` CF DNS 凭证 | ✅ 真可用 | `DELETE /api/v1/cf/credentials/{id}` |
| 6 | Tab 2 公开 KV 表单 & `保存配置` | 🔌 前后端路径或字段不匹配 | `web/src/pages/SettingsCfPage.tsx:424,434` 标注「CF Account ID（留空可由 Token 自动获取）」，但后端 `panel/internal/cf/service.go:653-655,818` 与 `ops/cf_bridge.go:766` 未实现自动拉取，留空直接失败/跳过 |
| 7 | Tab 2 `🎲 生成并保存 UUID` (`probe_admin_uuid`) | ✅ 真可用 | `POST /api/v1/cf/edge-config/probe-uuid` 服务端生成 UUIDv4 并同步写入隔离 `SSH_SECRET_KV` |
| 8 | Tab 2 三条最终 URL 实时预览 | ✅ 真可用 | 实时预览根公开探针、管理探针、订阅分发地址 |
| 9 | Tab 2 `👀 预览订阅落地页` 弹窗 | ✅ 真可用 | 加载真实用户、6 端 `?target=` 复制及本机 `<iframe>` 预览 |
| 10 | Tab 2 `↻ 立即推送订阅到 KV` | ✅ 真可用 | `POST /api/v1/sub/sync-kv` 全量推送 `sub:<token>` |
| 11 | Tab 3 SSH 2FA 隔离 KV 表单 & `保存隔离 KV 设置` | 🎨 样式偏离原型 | 隔离保存与 `/${adminUuidClean}` 镜像真实；但对比原型 `L2133-2134` 的轮询/TTL 下拉，`SettingsCfPage.tsx:660-667` 改静态卡片且文案写「每 10 秒」，后端实为 `12s` (`cf_bridge.go:34`) |
| 12 | Tab 3 SSH 2FA 密钥生成 / 推送隔离 KV / 纯 SVG 二维码 | ✅ 真可用 | 纯 SVG `QrCodeSvg`（零外部 CDN），仅写入隔离 `SSH_SECRET_KV` |
| 13 | Tab 4 管理员 TOTP 2FA | ✅ 真可用 | 单调计数器防重放 + `RequireStepUp` 关闭保护 |
| 14 | Tab 4 WebAuthn Passkey 管理 | ✅ 真可用 | 注册/改名/删除 + 最后登录方式 `409 AUTH_LAST_METHOD_LOCKOUT` 保护 |

---

### 11. CF 探针墙预览（`/cf-edge`） — 6 / 8（75.0%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 双页面隔离预览切换 (`/` vs `/<uuid>`) | ✅ 真可用 | `CfEdgePreviewPage.tsx:215-255`；公开模式严格不渲染任何 SSH 按钮 |
| 2 | 顶部搜索框 & 「上次同步」时间徽章 | ⚠️ 假数据Mock | 搜索有效，但 `web/src/pages/CfEdgePreviewPage.tsx:206-210,294` 使用 `new Date().toLocaleTimeString()` 浏览器本地时钟而非真实 KV 同步时间 |
| 3 | Hero 左侧 `SYSTEM HEALTH` | ✅ 真可用 | 由 `useServers()` 实时计算（剔除 `hidden` 节点） |
| 4 | Hero 右侧 `LIVE TRAFFIC` | ⚠️ 假数据Mock | 曲线来自真实 `today_hourly`；但 `web/src/pages/CfEdgePreviewPage.tsx:199-201` 在 `net_out_total`/`net_in_total` 为 0 时按 `0.28 / 0.72` 伪造上下行拆分 |
| 5 | 过滤排序栏（`显示月费估算` / 5 排序 / 视图切换） | ✅ 真可用 | `CfEdgePreviewPage.tsx:423-475` 实时生效，与原型 `L1820-1843` 一致 |
| 6 | 节点卡片/列表 + 真实延迟质量条 | ✅ 真可用 | 真实 `s.latencies` 与丢包率进度条（零硬编码心跳数组） |
| 7 | 点击节点打开 `节点脱敏详情` 弹窗 | ✅ 真可用 | 展示脱敏规格与月流量，不泄露 IP/私密备注 |
| 8 | 管理模式 `🔐 2FA 开启 / 关闭 SSH` 弹窗 | ✅ 真可用 | 真实调用 `POST /api/v1/firewall/ssh/nodes/{uuid}/temp` |

---

### 11.5 `cf-pages/` 边缘端 — 12 / 13（92.3%）

| # | 路由 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | `PUBLIC_KV` 与 `SSH_SECRET_KV` 双命名空间隔离 | ✅ 真可用 | `cf-pages/functions/types.ts:12-41` 公开路由仅读 `PUBLIC_KV`，`SSH_SECRET_KV` 严格隔离 |
| 2 | 根路径 `/` 纯公开探针页隔离 | ✅ 真可用 | `[[path]].ts:26-45`, `lib/probeHtml.ts:25-166` 绝不渲染 SSH 按钮、`/api/ssh/knock` 或 `probe_admin_uuid` |
| 3 | 隐藏管理探针页 `/<probe_admin_uuid>` | ✅ 真可用 | 常量时间比对（最短 16 字符），不匹配一律 404，`X-Robots-Tag: noindex, nofollow` |
| 4 | `POST /api/ssh/knock` 服务端 Web Crypto TOTP | ✅ 真可用 | `crypto.subtle` HMAC-SHA1 ±1 窗 + 单调 `last_used_slot` 防重放 + 3m/5错限流 + 写 2m 过期 `ssh:cmd_queue`，与 `cf_bridge.go:569-708` 1:1 对齐 |
| 5 | 自定义 `SUB_PATH` 路由与 `/s/[token]` 404 | ✅ 真可用 | `[[path]].ts:49-53` & `s/[token].ts:4-25` 自定义前缀时 `/s/` 严格返回 404 |
| 6 | 8 级 UA 识别 + `?target=` + 响应头 | ✅ 真可用 | `lib/subscription.ts:9-71,757-816` 完整锁定响应头 |
| 7 | 浏览器只读订阅落地页 | ✅ 真可用 | `lib/subscription.ts:199-731` 具体节点+复制+纯 SVG 离线二维码+6端导入，**零轮换按钮/零 `fetch()`** |
| 8 | Legacy API `GET /api/public` | ✅ 真可用 | `api/public.ts` 与 `cf_bridge.go:140-203` 1:1 对齐 |
| 9 | Legacy API `GET /api/nodes` | ✅ 真可用 | `api/nodes.ts` 合并 `probe:meta` 与 `probe:live` |
| 10 | Legacy API `GET /api/recent` | ✅ 真可用 | `api/recent.ts` 支持 `?uuid=` |
| 11 | Legacy API `GET /api/records/load` | ✅ 真可用 | `api/records/load.ts` 对齐 `probe:history` |
| 12 | Legacy API `GET /api/records/ping` | ✅ 真可用 | `api/records/ping.ts` 对齐 `probe:history`（*注：5 个 Legacy API 的 `JSON.parse` 未包 `try/catch`*） |
| 13 | 边缘探针页 HTML 视觉布局 (`probeHtml.ts`) | 🎨 样式偏离原型 | `cf-pages/functions/lib/probeHtml.ts:232-298,391-427` 对比原型 `L1689-1846`：排序/视图置于顶栏非过滤栏、缺「分布 N 个区域」、Hero 流量 SVG 缺渐变面积填充、卡片正面缺月流量条 |

---

### 12. 网络监控（`/monitor`） — 11 / 14（78.6%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 顶部双 Tab (`延迟监控` / `回程线路监控`) | ✅ 真可用 | `GET /api/v1/monitor/bindings/by-target?kind=`，样式与原型一致 |
| 2 | 双视图切换 (`🖥️ 服务器视图` ↔ `📡 监控节点视图`) | ✅ 真可用 | 纯配置聚焦并保留实时指标与快捷探测 |
| 3 | 服务器视图 — 单目标绑定/解绑 (`✓`/`+`) | ✅ 真可用 | `PUT /api/v1/monitor/bindings/by-target/{id}` 事务更新 |
| 4 | 服务器视图 — `全选` / `清空` 批量操作 | ✅ 真可用 | 批量更新并保留既有 `cn_reachability_nodes` |
| 5 | 监控节点视图 — 单服务器绑定/解绑 | ✅ 真可用 | 实时落库 |
| 6 | 监控节点视图 — 卡片 `全选` / `编辑` / `删除` | ✅ 真可用 | `DELETE /api/v1/monitor/targets/{id}` FK 级联清理 |
| 7 | Tab 2 `大陆可达性联合判定` 开关与批量保留 | ✅ 真可用 | 写 `check_cn_reachability` 且单/批量绑定完整保留 |
| 8 | 实时 RTT / 回程线路徽标 (`metricBadge`) | ✅ 真可用 | 15s 轮询聚合 `avg_rtt_ms`/`loss_pct`/`current_route` |
| 9 | `+ 新增监控目标` / `✏️ 编辑改名` 弹窗 | ✅ 真可用 | `UpdateMonitorTarget` (`ops/monitor.go:159-197`) 严格保留 `monitor_bindings`；新服务器自动挂载 `default_on`/`apply_to_new` |
| 10 | `zstaticcdn.com` 31 省 × 三网 × 双栈中文搜索 | ✅ 真可用 | 前后端 186 项一致，输 `北京电信` 首位命出 `bj-ct-v4.ip.zstaticcdn.com:80` + `tcping` |
| 11 | `⚡` 立即探测 — 延迟目标 (`POST /monitor/ping`) | ✅ 真可用 | WSS `net.ping` → `tcping`/`icmp`/`httping` + 重传毛刺过滤，写回 `RecordPingResult` |
| 12 | `⚡` 立即探测 — 回程目标 (`POST /monitor/traceroute`) | 🔌 前后端路径或字段不匹配 | `agent/internal/diag/traceroute.go:23,40,51` 出错返回 `hops: null`，`web/src/pages/MonitorPage.tsx:115,118` 直接读 `res.hops.length` 抛 `TypeError` 掩盖真实 `res.error` |
| 13 | 后台 `StartMonitorProbeLoop` + EWMA 4 状态告警 | 🔌 前后端路径或字段不匹配 | 丢包告警正常；但 `panel/internal/ops/alerts.go:878-879` 设 `WindowSec=300, MinSamples=30`，而 `monitor_scheduler.go:18,97,237` 限 `interval_sec>=15s`（默认 60s），300s 最多 21 样本（默认 5 个），EWMA 数学上永不触发 |
| 14 | 后台 3 层 ASN 回程分类 + 切线/恢复 1 次通知 + 日报 | 🔌 前后端路径或字段不匹配 | 边沿 1 次通知、大陆可达性及 00:00 CST 日报均已接通；但 `panel/internal/ops/monitor.go:696` 与 `monitor_scheduler.go:162` 传 `extra=nil` 且 `agent/internal/diag/traceroute.go:81-104` 不填 `hop.ASN`，致 Tier-2/3 未接通且 Tier-1 (`ops/alerts.go:1234-1243`) 缺 `AS58807`/`AS10099` (`CMIN2`/`CUG VIP`/`CUG 优化`) |

---

### 13. 通知管理（`/notify`） — 7 / 8（87.5%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 独立侧边栏菜单 (`通知管理` + `TG` 徽标) | ✅ 真可用 | 左右 5/7 列布局与原型 `L1386-1478` 一致 |
| 2 | Telegram 通道总开关 (`enabled`) | ✅ 真可用 | 开启时强制校验 `bot_token` 与 `chat_id` |
| 3 | Telegram Bot 配置表单 + `保存配置` | ✅ 真可用 | `bot_token` AES-256-GCM 加密存库（留空保留）、可选 `message_thread_id`/`api_base_url`、3 次指数退避重试 |
| 4 | `发送测试消息` 按钮 (`POST /notify/telegram/test`) | 🔌 前后端路径或字段不匹配 | `panel/internal/notify/telegram.go:59-66,351-405` 已支持 `TestMessageRequest` 传入未保存表单字段进行保存前测通，但 `web/src/api/endpoints.ts:1431-1438` 与 `NotifyPage.tsx:121-132` 仅发空 POST 请求体 |
| 5 | 5 档全局静默控制 (`关闭`/`24h`/`3天`/`7天`/`永久`) | ✅ 真可用 | `notify/telegram.go:280-301` 强制 `EventLogin`/`IsRecovery`/`SeverityRecovery` 永不静默（*注：切换档位需点左侧保存落库*） |
| 6 | 4 大核心事件规则开关 | ✅ 真可用 | 严格锁定登录/上下线/到期续费/回程切线 4 类（*注：切换后需点左侧保存落库*） |
| 7 | `预览文案` 按钮 × 4 + 实时 Telegram 预览框 | ✅ 真可用 | `POST /api/v1/notify/telegram/preview` 后端实时返回 CST 预览，前端零硬编码文案 |
| 8 | 4 大核心事件后端真实触发链路 | ✅ 真可用 | 登录+锁定、180s 离线宽限+带离线时长恢复、09:00 CST 到期+自动续费、回程 1 次边沿触发均已接入 `app.go` |

---

### 14. 成本中心（`/billing`） — 9 / 10（90.0%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 零红冲 / 零日摊 / 零 `BillingPriceVersion` 红线 | ✅ 真可用 | 仅 3 张账单表 (`0001_init.sql:603-631`)、`type` 限 4 类、`amount_micros >= 0` 双重拦截 |
| 2 | 单行顶部栏（双 Tab + 币种切换 + `+ 新增消费记录`） | ✅ 真可用 | `BillingPage.tsx:467-513` 与原型 `L1147-1160` 一致 |
| 3 | FX 汇率展示、`↻` 立即刷新与 Tab 1 币种折算 | 🔌 前后端路径或字段不匹配 | 无快照时 `panel/internal/billing/fx.go:128-134` 返回 `{rates:{USD:"1"}, freshness:"unavailable"}`，`web/src/pages/BillingPage.tsx:117-121` 因 `rates` 非空跳过兜底汇率，致顶栏显 `7.25` 而 Tab 1 `convertMicros` (`web/src/lib/billing.ts:100-104`) 按 1:1 返回；且 Tab 1 (`BillingPage.tsx:199,1006`) 未用后端按付款日 `fx_rate_usd` 算好的 `display_amount_micros` |
| 4 | `+ 新增消费记录` 弹窗（含 `CAD` 6 币种） | ✅ 真可用 | `POST /api/v1/billing/records` 整数微元落库 |
| 5 | Tab 1 左 5 列统一汇总大卡 | ✅ 真可用 | `BillingPage.tsx:529-671` 与原型 1:1 对齐 |
| 6 | Tab 1 右 7 列轻量交互日历（月/日视图 + 双击下钻） | ✅ 真可用 | `BillingPage.tsx:674-914` 单击筛选、双击下钻至日视图 |
| 7 | Tab 1 底部全宽消费明细表 & 直接 `删除` | ✅ 真可用 | `DELETE /api/v1/billing/records/{id}` 物理删行并刷新 `['billing']`/`['dashboard']` 即时重算 |
| 8 | Tab 2 下月续费计算器（月末截断 + `big.Rat` + 每 T 单价） | ✅ 真可用 | `billing/renewal_plan.go:45-67,113-261` + `money.go:49-241` 验证 `Dec 29 → Jan 29 → Feb 28 → Mar 29` 不漂移 |
| 9 | Tab 2 续费勾选 (`全选续费`/`全部跳过` + 4 KPI 卡) | ✅ 真可用 | `PUT /api/v1/billing/renewal-plan/selections` 持久化并实时刷新 KPI |
| 10 | 后台调度（在线自动续费 + 09:00 CST 到期提醒 + FX 刷新） | ✅ 真可用 | `app.go:265-266` 与上线即时触发 `RunAutoRenewal` (`ops/telemetry.go:332`) 均已接入 |

---

### 15. AI 控制层（`/ai` + `panel/internal/ai/` + `cmd/lite-ctl/`） — 8 / 11（72.7%）

| # | 控件 / 功能 | 状态 | 全链路证据与问题定位 (`file:line`) |
|---:|---|---|---|
| 1 | 顶部 3-Tab 导航与架构说明卡 | ✅ 真可用 | `web/src/pages/AiControlPage.tsx:270-766` 覆盖原型 `view-ai` 并扩展实时 MCP 调试与审计 |
| 2 | Tab 1 签发分级 API Token & 一次性明文复制 | ✅ 真可用 | 4 级 Scope (`ai:read`/`ai:operate`/`ai:admin`/`site:api`)，HMAC-SHA256 存库 + `copyText` 安全剪贴板 |
| 3 | Tab 1 Token 列表与 `吊销` 按钮 | ✅ 真可用 | `DELETE /api/v1/tokens/{id}` 真实吊销 |
| 4 | Tab 1 Token 列表 `site:api` Scope Pill 配色 | 🎨 样式偏离原型 | `web/src/pages/AiControlPage.tsx:318,359-369` 顶部说明用 `muted`，表格落入默认分支渲染为 `success` |
| 5 | Tab 1 `/api/v1/tokens` Session-Only 鉴权隔离 | ✅ 真可用 | Bearer 访问返回 `403 AUTH_SESSION_ONLY`（实机验证通过） |
| 6 | Tab 2 17 个高内聚 MCP 工具列表 (`GET /ai/tools`) | ✅ 真可用 | `panel/internal/ai/tools.go:17-759` 注册 10 读 + 7 写工具 |
| 7 | Tab 2 实时 MCP 工具调试 (`POST /ai/mcp`, `dry_run`, `idempotency_key`) | ✅ 真可用 | JSON-RPC 2.0 + SSE + Scope 拦截 `-32003 AUTH_FORBIDDEN_SCOPE` + 24h SHA256 幂等/冲突检测 |
| 8 | Tab 2 CLI 使用示例命令框 | ❌ 空壳按钮 | `web/src/pages/AiControlPage.tsx:228` 示例写 `lite-ctl outbound probe --tag 芝加哥家宽 --json`，但 `cmd/lite-ctl/main.go:342-358` 仅支持 `--id`/`--node`/`--test-url`/`--timeout`，复制执行必报 `flag provided but not defined: -tag` |
| 9 | Tab 3 AI 结构化脱敏审计日志查看器 | ✅ 真可用 | `GET /api/v1/audit-logs?actor_type=ai` 实时记录 `token_id`/`client_name` 并脱敏 |
| 10 | `cmd/lite-ctl` 全域 `--json`/`--dry-run`/`migrate-legacy-subs` | ✅ 真可用 | `cmd/lite-ctl/main.go:38-778` 覆盖全管理域与旧库只读迁移 |
| 11 | `cmd/lite-ctl` 默认自签 HTTPS 面板连接能力 | 🔌 前后端路径或字段不匹配 | `cmd/lite-ctl/main.go:48,725-755` 使用默认 `http.Client` 无 `--ca-cert` 或 `--insecure-tls`，直连默认自签 IP-HTTPS 面板报 x509 错误 |

---

### 16. Agent 运行时与双内核（`agent/**`） — 14 / 18（77.8%）

| # | 组件 / 检查项 | 状态 | 代码定位 (`file:line`) 与审计结论 |
|---:|---|---|---|
| 1 | WSS-only 强制 & 自定义 CA/SNI | ✅ 真可用 | `agent/internal/wsclient/client.go:50-104` 拒绝 `ws://`，强制 TLS 1.2+ |
| 2 | 4 级 PriorityQueue / 512 去重环 / 退避抖动 / Ping | ✅ 真可用 | `client.go:25-30,144-154,289-300,362-430` |
| 3 | `pending-usage.json` 持久化与 `ack(batch_id)` | ✅ 真可用 | `pending_usage.go:26-139`, `client.go:205-244,345`（上限 1024 批，断网补传） |
| 4 | 零 `reflect` / `unsafe` 硬约束 | ✅ 真可用 | `agent/**` 全目录 `0` 处导入 |
| 5 | 真实内嵌 `sing-box v1.14.3` + `xray-core v26.6.27` | ✅ 真可用 | `runner_singbox.go:133-157`, `runner_xray.go:103-145`, `embed_live_test.go:124-315` 实机套接字全绿 |
| 6 | AnyTLS 连接池 Drain & 热重载回滚 | ✅ 真可用 | `singbox_anytls.go:29-243`, `manager.go:151-195,225-249` |
| 7 | 统一单层 `Interceptor`（流量/域名/IP/限速/踢人） | ✅ 真可用 | `interceptor.go:165-798`, `runner_singbox.go:173-220`, `xray_dispatcher.go:41-294`（禁 splice，eTLD+1 Top-30） |
| 8 | 证书热加载 & Geodata 流式校验同步 | ✅ 真可用 | `certwatch.go:81-234`, `geodata.go:79-222` |
| 9 | 内置双回环伪装站 & A.1 反慢速基线 | ✅ 真可用 | `decoy/server.go:22-37,97-150,228-262,335-470`（`127.0.0.1:8443`&`8080`，禁 KA/3s/5s/128 并发/零停机切证） |
| 10 | Netlink/nftables 静态防火墙 & 6s 看门狗 | ✅ 真可用 | `firewall/manager.go:102-238`, `nft_script.go:15-179`（默认不锁 SSH、原生 TTL Set、3s 自愈） |
| 11 | Linux 防火墙纯 `iptables-restore` 回退 | ⚠️ 假数据Mock | `agent/internal/firewall/backend_linux.go:37-46,100-117`：`Detect` 识别无 `nft` 场景但 `ApplyNFT`/`ExecSSHTemp` 仍直调 `nft`，缺 `iptables-restore` 降级 |
| 12 | 动态防护 (`-200`) & L7 `LogWatcher` 文件尾随 | ✅ 真可用 | `protection/engine.go:16-396`, `agent/cmd/lite-agent/main.go:342-417,509-522` |
| 13 | L7 `journal:sshd` 实时尾随 | ⚠️ 假数据Mock | `agent/internal/protection/logwatch.go:338-345`：`TailFileOnce` 遇 `journal:` 前缀直接返回 `nil, nil`，缺 `journalctl` 消费循环 |
| 14 | 21 项系统探针采集 | ✅ 真可用 | `probe/collector.go:138-433`, `sys_linux.go:16-258`（含 ZFS/Btrfs 去重与容器 `/` 回退） |
| 15 | `net_static.json` 跨重启账本接入心跳 & NIC 过滤 | 🔌 前后端路径或字段不匹配 | `agent/cmd/lite-agent/main.go:136-158,524-526`, `probe/sys_linux.go:60-61`：`TrafficLedger` 已落盘但 `Collector.Collect()` 仍上报重启归零的 `/proc/net/dev` 原始值，且 `Ledger.Start` 传 `ReadHostNetBytes(nil, nil)` 忽略动态 NIC allow/denylist |
| 16 | GPU 探针 AMD `rocm-smi` 支持 | ⚠️ 假数据Mock | `agent/internal/probe/collector.go:392-405`：注释写支持 NVIDIA+AMD，实际仅调 `nvidia-smi` |
| 17 | 实时诊断 RPC（出站双指标 / REALITY / Ping / Traceroute） | ✅ 真可用 | `diag/outbound.go:58-675`, `reality.go:16-86`, `ping.go:18-211`, `traceroute.go:20-146` |
| 18 | 非 root `lite-agent` 3 Capabilities 脚本 & 内存护栏 | ✅ 真可用 | `install/scripts.go:54-344`, `runtime/memguard.go:36-116`, `thp_linux.go:11-17`（严禁改 `tcp_fastopen`） |

---

## 五、真实编译、自动化测试与 HTTPS 实机探活结果

### 1. 编译与自动化测试门禁（100% 全绿）
1. **Go 全量单测**（`golang:1.26-bookworm` 只读挂载）：
   `CGO_ENABLED=0 go test -count=1 -tags with_utls,with_quic,with_gvisor ./...` → **EXIT 0，27/27 测试包全部 `ok`**（含真实内嵌双内核实测 `agent/internal/proxy`、集成测试 `panel/internal/integration`、`panel/internal/ai`、`cmd/lite-ctl`）。
2. **Go 全量构建**：
   `CGO_ENABLED=0 go build -tags with_utls,with_quic,with_gvisor ./...` → **EXIT 0，零错误零警告**。
3. **Web 前端验证**：
   `npm run typecheck` (`tsc --noEmit`) → **OK**；`npm run lint` (`eslint .`) → **OK**；`npm run test` (`vitest run`) → **12/12 PASS**；`vite build` → **OK（128 modules）**。
4. **CF Pages 验证**：
   `npm run typecheck` → **OK**；`npm run test` → **7/7 PASS（2 suites）**。

### 2. 独立临时 SQLite HTTPS 实机启动探活（`https://127.0.0.1:19777`）
使用隔离临时目录与 `LITE_TLS_ENABLED=true` 自签证书启动编译产物 `lite-panel`（零触碰 `../lite-plus-data` 与本机 `28777` 端口），启动日志零报错，实打 **39 项**核心接口（**零 500、38 项全绿**；唯一 `404` 为探活脚本试探的 `/api/v1/stats/overview`，前端与后端实际路由为 `/api/v1/stats/{config,nodes,domains}`）：

| 类别 | 实测接口与场景 | HTTP 状态 | 结论 |
|---|---|---|---|
| 健康与安装 | `GET /api/v1/health`、`GET /install/status`（安装前后）、`POST /install/setup` | `200` / `201` | ✅ 启动与初始化闭环 |
| 认证与会话 | `POST /auth/login`、`GET /auth/me`、Bearer 调 Session-Only `GET /tokens` | `200` / `403` | ✅ `AUTH_SESSION_ONLY` 拦截生效 |
| 核心业务列表 | `/servers`、`/dashboard/summary`、`/inbounds`、`/outbounds`、`/routes`、`/geodata/{config,catalog}`、`/users`、`/decoys`、`/certs`、`/stats/config`、`/monitor/targets`、`/monitor/zstaticcdn?q=北京电信`、`/notify/telegram`、`/billing/{overview,renewal-plan}`、`/firewall/ssh/whitelist`、`/protection/groups`、`/cf/{credentials,edge-config}` | 全部 `200` | ✅ 全部路由可达零 500 |
| AI / MCP / 审计 | `GET/POST/DELETE /tokens`、`GET /ai/tools` (17 工具)、`POST /ai/mcp` (`initialize`/`tools/list`/`list_servers`/越权 `upsert_inbound`→`-32003`/`dry_run` `upsert_route`)、`GET /audit-logs?actor_type=ai` | 全部 `200` | ✅ Scope 鉴权、`dry_run` 与审计贯通 |
| 安装脚本与 SPA | `GET /install-agent.sh`、`GET /` | `200` / `200` | ✅ 静态前端与非 root 脚本正常返回 |
| 未注册探测路径 | `GET /api/v1/stats/overview` | `404` | ⚠️ 预期行为（真实路径为 `/stats/{config,nodes,domains}`） |
