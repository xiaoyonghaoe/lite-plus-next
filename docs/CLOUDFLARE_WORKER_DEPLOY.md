# Cloudflare Worker 边缘探针与订阅部署指南

Lite-Plus Next 的 `cf-worker/` 目录基于 **Cloudflare Workers + Static Assets + Workers KV** 构建，原生兼容 [CF-Server-Monitor (CFSM)](https://github.com/huilang-me/CF-Server-Monitor) 协议并内置 [CFSM-Theme-LuminaPlus](https://github.com/volcano-1025/CFSM-Theme-LuminaPlus) 默认主题，同时承载三类完全隔离的边缘能力：

1. **公开探针墙**（`/`）：只读读取 `PUBLIC_KV`（`probe:meta` / `probe:live` / `probe:history`），严禁暴露真实 IP、隐藏节点、私有备注或任何 SSH 入口；`/login` 与 `/admin` 强制返回 `404`。
2. **只读用户订阅分发**（`/<sub_path>/<token>`）：自动从 `PUBLIC_KV` 的 `probe:meta.sub_path` 读取面板配置的订阅前缀（无需手工改环境变量），支持 8 级客户端 UA 自动识别与只读浏览器落地页（零换链按钮、零主控回源）。
3. **隔离式 SSH 2FA 应急敲门页**（`/<probe_admin_uuid>` + `POST /api/ssh/knock`）：严格隔离在独立的 `SSH_SECRET_KV` 中；每次敲门必须在边缘端通过 HMAC-SHA1 TOTP 校验、单调时间槽防重放与 3 分钟 5 次失败封禁后才入队 2 分钟短时指令。

---

## 一、创建两个隔离 KV 命名空间

登录 [Cloudflare Dashboard](https://dash.cloudflare.com/) → 左侧 **存储和数据库 → Workers KV**：

1. 点击 **创建命名空间**，分别创建两个独立命名空间并记录各自的 **Namespace ID**（以及页面右侧的 **Account ID**）：
   - `lite-plus-public-kv`（用于公开探针与订阅缓存 → 对应 `PUBLIC_KV`）
   - `lite-plus-ssh-secret-kv`（用于 SSH 2FA 密钥与命令队列 → 对应 `SSH_SECRET_KV`，可选）

> **安全原则**：严禁将 `PUBLIC_KV` 与 `SSH_SECRET_KV` 指向同一个 KV 命名空间。

---

## 二、通过 Git 部署 Cloudflare Worker（默认 Workers 入口直连）

不需要分拆仓库，也不需要绕路去旧版 Pages 入口——直接使用 Cloudflare 默认的 **Workers** Git 集成即可：

1. 进入 Cloudflare Dashboard → **计算（Workers）→ Workers 和 Pages → 创建应用程序**。
2. 选择 **从现有 Git 存储库导入**，连接本仓库（`xiaoyonghaoe/lite-plus-next`）。
3. 在 **设置您的应用程序** 页面按如下配置：

| 配置项 | 推荐值 | 说明 |
|---|---|---|
| **项目名称（Worker 名称）** | `lite-plus-next` | 若自定义其他名称，需同步在下方构建变量中设置 `WORKER_NAME` |
| **根目录（Root directory）** | `cf-worker` | **必填**（展开下方路径/高级设置填写） |
| **构建命令（Build command）** | `node -v` | Cloudflare 表单要求非空；Worker 源码为零第三方运行时依赖的原生 TypeScript，Wrangler 内置编译 |
| **部署命令（Deploy command）** | `node scripts/deploy.mjs` | 自动从构建变量注入 `PUBLIC_KV` / `SSH_SECRET_KV` 绑定并调用 `npx wrangler deploy`，确保后续部署不会清空 KV 绑定且无需向 Git 提交私有 ID |
| **预览命令（Preview command）** | `node scripts/deploy.mjs preview` | 可选，用于 PR 预览部署 |
| **构建监视路径（Watch paths）** | `cf-worker/**` | **强烈推荐**：仅当 `cf-worker/` 目录代码变动时才触发重新部署；平时修改 Go 面板、前端或文档推送 GitHub **不会**触发 Worker 重复部署 |

4. 在同页面的 **构建变量（Build variables）** 中添加：

| 变量名 | 值 | 必填 |
|---|---|---|
| `PUBLIC_KV_ID` | `lite-plus-public-kv` 的 Namespace ID | **必填** |
| `SSH_SECRET_KV_ID` | `lite-plus-ssh-secret-kv` 的 Namespace ID | 启用 SSH 2FA 时必填 |
| `WORKER_NAME` | 自定义的 Worker 项目名称（若不是 `lite-plus-next`） | 可选 |

5. 点击 **部署**。部署完成后可在 Worker **设置 → 域和路由** 绑定自定义域名（例如 `status.example.com` 或 `sub.example.com`）。

> 若需要本机命令行手动部署：复制 `cf-worker/wrangler.toml.example` 为 `cf-worker/wrangler.local.toml`（已加入 `.gitignore`），填入真实 KV Namespace ID 后在 `cf-worker/` 目录执行 `npm run deploy`。

---

## 三、在主控面板关联 Cloudflare KV

1. 在 Cloudflare **我的个人资料 → API 令牌 → 创建令牌** 创建最小权限 Token：
   - 权限：**账户 → Workers KV 存储 → 编辑（Edit）**
   - 账户资源：选择当前账户
2. 登录 Lite-Plus Next 主控面板 → **设置与 CF 集成 → CF Edge / 探针与订阅分发**：
   - **订阅分发模式**：选择 **Cloudflare KV 边缘分发**
   - **订阅公开基础地址**：填入 Worker 域名（如 `https://status.example.com`，末尾不带 `/`）
   - **订阅路径前缀（`sub_path`）**：任意自定义前缀（如 `s` 或随机串）。保存后主控会自动将其写入 `PUBLIC_KV` 的 `probe:meta.sub_path`，Worker 自动识别生效，无需再手动配置 `SUB_PATH` 环境变量。
   - **Public KV**：填入 Account ID（留空时会自动从 Token 或其他 CF 凭证获取）、`lite-plus-public-kv` Namespace ID 与 API Token。
   - **SSH 隔离 KV（可选）**：填入 `lite-plus-ssh-secret-kv` Namespace ID 与 API Token，生成 `probe_admin_uuid` 与 TOTP 密钥并点击推送至隔离 KV。
3. 保存后，面板将自动把 `probe:meta`、`probe:live`、`probe:history` 及所有启用用户的 `sub:<token>` 推送到 `PUBLIC_KV`。

---

## 四、在线主题动态加载与零重新部署切换

本方案完全采用与 `CF-Server-Monitor` 一致的**纯在线 `theme_url` 动态代理 + Cloudflare Edge Cache** 架构（无 ZIP 上传、无 KV 多文件写入）：

- **默认内置主题**：`theme_url` 为空时，Worker 直接由内嵌静态资源 `cf-worker/public/` 提供 `LuminaPlus` 主题、国旗 `/flags/*.svg` 与系统图标 `/os-icons/*`。
- **在线切换第三方主题**：在主控面板 **边缘探针与主题 → CFSM 探针与主题库** 中选择主题商店版本或输入 `https://github.com/<owner>/<repo>/tree/<commit或分支>` 后点击切换：
  1. 主控仅向 `PUBLIC_KV` 更新 `probe:meta.theme_url`（1 次极小 JSON 写入）。
  2. Cloudflare Worker 收到 `/` 或 `/assets/*` 请求时，实时代理 `raw.githubusercontent.com` 对应文件并写入 Cloudflare 边缘缓存（`caches.default`：40 位 commit SHA 缓存 **24 小时**、分支缓存 **1 小时**，静态资源下发 `immutable` 缓存头）。
  3. **自动容灾回退**：若 GitHub 上游暂时不可达，Worker 自动回退渲染内置 `LuminaPlus`，探针永不白屏。
  4. **全程零重新部署**：切换主题、修改 `theme_options`、更改 `sub_path` 均实时生效，无需重新部署 Worker。

---

## 五、常见问题排查

| 现象 | 排查方式 |
|---|---|
| 访问 `/<sub_path>/<token>` 返回 `404 Not Found` | 1) 确认面板 **订阅分发模式** 已切为 `Cloudflare KV 边缘分发` 且点击过保存/同步；2) 确认 `PUBLIC_KV` 中已存在 `sub:<token>` 与 `probe:meta`（含最新 `sub_path`）；3) 确认 Worker 构建变量 `PUBLIC_KV_ID` 填写正确 |
| 推送其他代码导致 Worker 重复部署 | 在 Worker **设置 → 构建 → 路径（Watch paths）** 中仅保留 `cf-worker/**` |
| 每次重新部署后 KV 绑定消失 | 请将部署命令设为 `node scripts/deploy.mjs` 并在 **构建变量** 中填写 `PUBLIC_KV_ID` / `SSH_SECRET_KV_ID`（Wrangler 以配置文件为唯一真相源，仅在面板手动绑定的 KV 会在 `wrangler deploy` 时被覆盖） |
| 切换第三方主题后仍显示内置 LuminaPlus | 检查所填 GitHub 地址是否为 `https://github.com/<owner>/<repo>/tree/<commit或分支>` 且该分支根目录包含构建产物 `index.html` 与 `assets/` |
