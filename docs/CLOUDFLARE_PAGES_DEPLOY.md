# Cloudflare Pages 边缘探针与订阅部署指南

Lite-Plus Next 的 `cf-pages/` 目录基于 **Cloudflare Pages + Pages Functions + Workers KV** 构建，原生兼容 [CF-Server-Monitor (CFSM)](https://github.com/huilang-me/CF-Server-Monitor) 协议并内置 [CFSM-Theme-LuminaPlus](https://github.com/volcano-1025/CFSM-Theme-LuminaPlus) 主题，同时承载三类边缘能力：

| 路径 | 用途 | 数据源 | 安全属性 |
| --- | --- | --- | --- |
| `/` | 公开探针页（默认内置 LuminaPlus，支持热切换任意 CFSM 主题） | `PUBLIC_KV` | 严格只读；`/admin`、`/login` 强制返回 `404`；不暴露真实 IP 与隐藏节点 |
| `/<SUB_PATH>/<token>` | 代理订阅分发与多客户端只读落地页（默认 `SUB_PATH=s`） | `PUBLIC_KV` | 严格只读，无 Token 轮换与面板回源 |
| `/<probe_admin_uuid>` | 隐藏式 SSH 2FA 应急敲门页 | `SSH_SECRET_KV` | 高熵 UUID 路径 + `noindex` + 服务端 RFC 6238 TOTP 防重放校验 |

---

## 第一步：创建 2 个隔离的 KV 命名空间

1. 登录 [Cloudflare Dashboard](https://dash.cloudflare.com/)，进入左侧 **存储和数据库（Storage & Databases） → KV**。
2. 点击 **创建命名空间（Create a namespace）**，分别创建两个独立命名空间（**严禁混用**）：
   - `lite-plus-public-kv`：存放脱敏后的公开探针快照、订阅快照与自定义 CFSM 主题文件；
   - `lite-plus-ssh-secret-kv`：仅存放 `probe:admin_uuid`、`ssh:totp_secret`、`ssh:totp_guard`、`ssh:cmd_queue` 等高敏数据。
3. 记录下：
   - 两个命名空间的 **Namespace ID**；
   - **Account ID**（Cloudflare 后台页面右侧「帐户详细信息」或浏览器地址栏 `dash.cloudflare.com/<32位AccountID>`）。

---

## 第二步：创建 Cloudflare API Token

进入 Cloudflare 右上角头像 → **我的个人资料 → API 令牌（API Tokens） → 创建令牌 → 创建自定义令牌**：

| 权限项 | 级别 | 说明 |
| --- | --- | --- |
| `账户` → `Workers KV 存储` | `编辑（Edit）` | **必填**，用于主控面板推送探针、订阅、主题与 SSH 状态到 KV |
| `账户` → `帐户设置` | `读取（Read）` | 可选，用于面板留空 Account ID 时自动调用 `/accounts` 拉取 |
| `区域` → `DNS` | `编辑（Edit）` | 可选，若同一 Token 同时用于面板 DNS/ACME 证书自动化可一并勾选 |

> 安全建议：可将 `PUBLIC_KV` 与 `SSH_SECRET_KV` 分别配置最小权限凭证；如两者处于同一 Cloudflare 账号下，Account ID 为同一个 32 位 ID。

---

## 第三步：在 Cloudflare Pages 导入 GitHub 仓库

> [!IMPORTANT]
> Cloudflare 控制台将 Workers 与 Pages 合并在同一入口，默认展示的是 **Workers** 创建页（页面会出现 `npx wrangler deploy`）。**请勿在 Workers 页面直接部署**，否则会因缺少 Worker 入口报错。

1. 进入 **计算（Compute） → Workers 和 Pages → 创建应用程序**。
2. 切换到 **Pages** 标签页（或在页面底部点击「**想要部署 Pages？开始使用** / *Looking to deploy Pages? Get started*」），或直接访问：
   ```text
   https://dash.cloudflare.com/<你的32位AccountID>/pages/new/provider/github
   ```
3. 选择你的 GitHub 仓库（如 `xiaoyonghaoe/lite-plus-next`），按以下参数填写构建设置：

| 配置项 | 填写值 | 说明 |
| --- | --- | --- |
| **项目名称** | 自定义（如 `lite-plus-edge`） | 生成 `<项目名>.pages.dev` 默认域名 |
| **生产分支** | `main` | 跟随主分支自动更新 |
| **框架预设（Framework preset）** | `无（None）` | 无需前端框架构建 |
| **构建命令（Build command）** | **留空** | `cf-pages/public/` 已内置成品主题与图标；Pages Functions 由 CF 自动编译 |
| **构建输出目录（Build output directory）** | `public` | 相对于下方根目录 |
| **根路径（Root directory）** | `cf-pages` | **必填**，展开下方高级/构建路径设置填入，确保识别 `cf-pages/functions/` |

4. 点击 **保存并部署（Save and Deploy）** 完成首次构建。

---

## 第四步：绑定 KV 命名空间与自定义域名

1. 打开刚创建的 Pages 项目 → **设置（Settings） → 绑定（Bindings）**，添加 2 条 **KV 命名空间** 绑定（**变量名称必须严格区分大小写**）：
   - 变量名称：`PUBLIC_KV` → 选择 `lite-plus-public-kv`
   - 变量名称：`SSH_SECRET_KV` → 选择 `lite-plus-ssh-secret-kv`
2. （可选）在 **设置 → 环境变量（Variables and Secrets）** 中添加：
   - `SUB_PATH`：自定义订阅路径前缀（例如 `sub`），不填则默认为 `s`，需与主控面板保持一致。
3. 进入 **部署（Deployments）** → 点击最新一条部署右侧的 `...` → **重试部署（Retry deployment）**，使 KV 绑定与环境变量生效。
4. 进入 **自定义域（Custom domains）** 绑定自己的域名（例如 `status.example.com`，国内访问更稳定）。

---

## 第五步：在主控面板关联 Cloudflare KV

登录主控面板后台，进入 **设置与 CF 集成**：

1. **「公开 KV (订阅 & 探针墙)」标签页**：
   - 填入 **CF Account ID**（若已在「CF DNS 凭证池」配置过同账号凭证，留空也可自动复用）、**公开 KV Namespace ID** 与 **KV API Token**；
   - 订阅分发模式选择 **Cloudflare KV 边缘分发**，基础地址填你的 CF Pages 域名（如 `https://status.example.com`），路径前缀与 CF `SUB_PATH` 保持一致；
   - 按需点击「生成并保存 UUID」设置管理探针路径 `probe_admin_uuid`，点击 **保存配置**（保存后 Token 旁会显示脱敏前后缀，便于核对）。
2. **「SSH 2FA 隔离 KV」标签页**（如需应急 SSH 敲门功能）：
   - 填入 **SSH 隔离 KV Namespace ID** 与 **SSH_SECRET_KV API Token**；
   - **SSH 隔离 KV Account ID** 若与公开 KV / DNS 凭证在同一 CF 账号下，可直接留空自动复用；
   - 点击 **保存配置**，随后生成并推送 SSH 2FA TOTP 密钥至 `SSH_SECRET_KV`。

---

## 第六步：CFSM 主题商店、在线预览与 ZIP 主题热同步

在主控面板进入 **CF 边缘探针 → 探针主题商店**：

- **内置主题**：默认内置 `LuminaPlus`，CF Pages 直接由静态资源 `cf-pages/public/` 提供服务（零 KV 文件读取）。
- **版本加载与免安装预览**：在主题商店卡片上点击 **「点击加载版本」** 拉取 GitHub Commit 列表与更新日志，点击 **「预览」** 可在登录态下通过 `/?theme_url=<github-tree-url>` 使用真实节点数据实时预览。
- **一键切换与 ZIP 上传（无需重新部署 CF Pages）**：
  - 无论是在商店切换第三方 CFSM 主题、填写自定义 GitHub `tree/<commit>` 地址，还是本地 **上传 ZIP 主题包**，面板启用后都会自动将主题内的 `index.html` 与 `assets/*` 同步写入 `PUBLIC_KV`（带 `bundle_sha256` 去重，重复切换不消耗多余写入）；
  - CF Pages 会在请求 `/` 与 `/assets/*` 时自动从 `PUBLIC_KV` 接管渲染，实时生效。
- **ZIP 包规范与限制**：
  - 需符合 CF-Server-Monitor 构建规范，压缩包内包含 `index.html` 与 `assets/` 目录；
  - ZIP 上限 50 MB，单文件上限 20 MB（受 Cloudflare KV 单值 25 MB 限制）；
  - CF Pages 免费版 KV 每日写入限额 1,000 次（面板探针快照默认 3 分钟推送一次，约 ~600 次/天，留有充足余量）。

---

## 常见问题排查

| 现象 | 原因与解决方法 |
| --- | --- |
| 部署日志出现 `npx wrangler deploy` 并报错 | 误进入了 **Workers** 创建页；请退回并从 **Pages → 导入现有 Git 存储库** 重新创建，确保设置 `Root directory = cf-pages` 与输出目录 `public` |
| 面板保存/推送提示缺少 Account ID / `isolated SSH CF KV credentials` | 检查「SSH 隔离 KV」是否已填 Namespace ID 与 Token 并点击过保存；同账号下 Account ID 可留空自动复用公开 KV 或 DNS 凭证的 Account ID |
| 打开 CF 域名首页显示空节点或未生效 | 检查 CF Pages 是否绑定了变量名为 `PUBLIC_KV` 的 KV 并在绑定后执行了「重试部署」，再在面板触发一次同步 |
| CF 探针点击登录/后台没有反应或访问 `/admin` 返回 404 | 预期安全行为：CF Pages 边缘探针严格只读隔离，面板登录请直接访问主控面板地址 |
