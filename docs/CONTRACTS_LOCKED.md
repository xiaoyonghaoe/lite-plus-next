# Lite-Plus Next · Milestone 1 Locked Contracts (`CONTRACTS_LOCKED.md`)

> **Status**: LOCKED (Milestone 1 Complete)  
> **Scope**: Authoritative cross-module interface specification for Phase 2 Parallel Swarm Workers (A / B / C / D) and Phase 3 Integration.  
> **Rule**: Phase 2 workers MUST NOT break any locked schema, WSS frame, REST prefix, error format, or UI token below without coordinator approval.

---

## 1. Phase 2 Parallel Swarm Directory Ownership (Zero-Conflict Boundaries)

| Worker | Exclusive Ownership (Write Allowed) | Read-Only Shared Contracts | Strictly Forbidden |
|---|---|---|---|
| **Worker A** (`agent`) | `agent/**` | `shared/**`, `docs/CORE_FEATURES_SPEC.md`, `docs/CONTRACTS_LOCKED.md` | `panel/**`, `web/**`, `cf-pages/**`, `cmd/lite-ctl/**` |
| **Worker B** (`nodemgt-sub-cf`) | `panel/internal/nodemgt/**`, `panel/internal/sub/**`, `panel/internal/cf/**` | `shared/**`, `panel/internal/{db,auth,audit,ws,api,config}` | `agent/**`, `panel/internal/{ops,billing,notify}/**`, `web/**`, `cf-pages/**` |
| **Worker C** (`ops-billing-notify`) | `panel/internal/ops/**`, `panel/internal/billing/**`, `panel/internal/notify/**` | `shared/**`, `panel/internal/{db,auth,audit,ws,api,config}` | `agent/**`, `panel/internal/{nodemgt,sub,cf}/**`, `web/**`, `cf-pages/**` |
| **Worker D** (`web-cf-pages`) | `web/src/**`, `cf-pages/**` | `docs/openapi.yaml`, `docs/ui-prototype/frontend_ui_design.html`, `web/src/styles/*`, `web/src/components/ui/*` | `panel/**`, `agent/**`, `shared/**`, `cmd/**` |
| **Phase 3** (`integration-ai`) | `panel/internal/ai/**`, `cmd/lite-ctl/**`, `panel/cmd/lite-panel/main.go` (wiring modules) | All packages | Anything outside `lite-plus-next/` |

### Module Wiring Hook (Locked)
Phase 2 backend packages mount onto `panel/internal/api.Server` via `api.ModuleRegistrar`:
```go
type ModuleRegistrar func(mux *http.ServeMux, deps api.RouteDeps)
```
And attach WSS handlers via `deps.Hub.RegisterHandler(frameType, handler)` and `deps.Hub.OnNodeState(fn)`.

---

## 2. Locked Go Toolchain & Shared Contracts (`shared/`)

- **Single root `go.mod`**: `module github.com/lite-plus/lite-plus-next`, `go 1.22.12`, **ALWAYS `CGO_ENABLED=0`**.
- **`shared/apierr`**:
  - Structured JSON error: `{ "code", "field", "message", "suggestion", "allowed_values" }`.
  - Locked error codes: `AUTH_REQUIRED`, `AUTH_INVALID_CREDENTIALS`, `AUTH_RATE_LIMITED`, `AUTH_TOTP_REQUIRED`, `AUTH_TOTP_INVALID`, `AUTH_TOTP_REPLAYED`, `AUTH_PASSKEY_FAILED`, `AUTH_STEP_UP_REQUIRED`, `AUTH_FORBIDDEN_SCOPE`, `AUTH_SESSION_ONLY`, `AUTH_LAST_METHOD_LOCKOUT`, `INSTALL_ALREADY_COMPLETED`, `INSTALL_NOT_COMPLETED`, `INVALID_ARGUMENT`, `VALIDATION_FAILED`, `NOT_FOUND`, `CONFLICT`, `IDEMPOTENCY_CONFLICT`, `INTERNAL_ERROR`, `INBOUND_PORT_CONFLICT`, `CROSS_CORE_ROUTE_CONFLICT`, `FIREWALL_CAPABILITY_REQUIRED`, `CERT_IN_USE`, `AGENT_OFFLINE`, `AGENT_RPC_TIMEOUT`, `SSRF_BLOCKED`, `SSH_WHITELIST_LOCKOUT`.
- **`shared/crypto`** (ZERO legacy HMAC/UUIDv5/SS-2022 derivation formulas):
  - 32B MasterKey (`0600` file or `LITE_MASTER_KEY_HEX`) -> HKDF-SHA256 purpose-separated subkeys (`db-secrets`, `session-hmac`, `totp-secret`, `user-creds`, `cf-token`, `tg-token`, `cert-privkey`, `backup`, `api-token-hmac`, `agent-token-hmac`).
  - AES-256-GCM `"v1:<base64(nonce||ciphertext)>"` with mandatory context AAD.
  - CSPRNG generators: `NewUUIDv4`, `RandomBase62(22)`, `RandomHex(16)`, `RandomSS2022Key(cipher)` (`16B`/`32B` only; rejects `chacha20-poly1305`), `GenerateX25519Keypair`, `RandomRealityShortID`.
- **`shared/georule`**:
  - Prefix parsers: `geosite:`, `full:`, `keyword:`, `regexp:`, `domain:`, bare domain; `geoip:private`, `geoip:`, CIDR, exact IP; port ranges; network (`tcp`/`udp`/`tcp,udp`); protocols (`http`/`tls`/`quic`/`bittorrent`).
  - Built-in catalog: `BuiltinGeosites` (all 23 spec codes) + `BuiltinGeoIPs` (`private`, `lan`, `telegram`, `cn`).

---

## 3. Locked WSS Multiplexed Protocol (`shared/wsproto`)

- **Endpoint**: `wss://<panel>/api/agent/ws` (`Authorization: Bearer <agent_token>` + 24h rotation grace + optional `CF-Access-Client-Id`/`Secret`).
- **Envelope**: `{ "type", "request_id", "seq", "ts", "payload", "error" }`.
- **Locked Namespaces**:
  - Upstream Events & Ack: `metrics.system` (`interval_mode: "fast"|"idle"` + 21 metrics), `metrics.usage` (with `batch_id`, Top-30 root domains, online IPs), `metrics.usage.ack` (`ack(batch_id)`), `event.notify` (`public_ip_changed`, `firewall_tampered`, `cert_reloaded`, `protection_hit`).
  - Proxy & Decoy RPCs: `proxy.config.apply` (explicit plaintext `auth_user`/`uuid`/`password`, **zero Agent derivation**), `proxy.cert.apply`, `proxy.cert.csr`, `proxy.user.revoke`, `proxy.user.sync_quota`, `proxy.user.clear_ips`.
  - Instant Diagnostics: `proxy.outbound.probe` (8 standard `error_category` values + `tcp_rtt_ms`/`http_rtt_ms`/`egress_ip`), `proxy.reality.probe`, `net.ping`, `net.traceroute`.
  - Firewall & Protection: `firewall.apply`, `firewall.snapshot`, `firewall.ssh_temp`, `protection.apply`, `protection.ban`, `protection.group_snapshot`.
  - Agent Config: `agent.config.apply`.
- **Queue & Dedup Guarantees**:
  - 4-tier `PriorityQueue` (`Critical > High > Normal > Low`); full-state snapshots coalesce by frame type; `metrics.system` drops stale samples under backpressure.
  - 512-slot `RequestDedupRing` on Agent (`DefaultDedupRingSize = 512`).
  - `UsageDedupKey(nodeUUID, batchID, userID)` = `SHA256("usage:" + node + ":" + batchID + ":" + userID)`.

---

## 4. Locked SQLite Schema (`panel/internal/db/migrations/0001_init.sql`)

- Pure-Go `modernc.org/sqlite`, `PRAGMA foreign_keys = ON`, WAL mode, canonical UTC RFC3339Nano timestamps (`db.FormatUTC` / `db.ParseUTC`).
- **48 Tables Across 7 Domains**:
  1. **System/Auth/Audit (7)**: `system_settings`, `admins`, `admin_passkeys`, `admin_sessions`, `api_tokens`, `idempotency_keys`, `audit_logs`.
  2. **Servers/Traffic (5)**: `servers` (`ssh_port DEFAULT 22`, `ssh_whitelist_enabled DEFAULT 0`, NO server groups), `server_deployment_profiles`, `traffic_daily_ledgers`, `traffic_cycle_first_days`, `traffic_calibration_adjustments`.
  3. **NodeMgt (18)**: `certs`, `decoy_sites`, `inbounds`, `virtual_inbounds`, `proxy_users` (direct quota/limits, NO plans), `user_grants`, `user_inbound_credentials` (strict three-table separation with partial unique indexes for `virtual_inbound_id IS NULL` & `IS NOT NULL` and `ON DELETE CASCADE`), `user_subscriptions`, `user_extra_links`, `user_online_ips`, `quota_ledgers`, `traffic_stats_buckets`, `domain_stats_buckets`, `outbounds` (single-hop, NO `via_outbound`), `outbound_nodes`, `routes`, `route_nodes`, `route_sources`.
  4. **Firewall/SSH/Protection (7)**: `firewall_node_policies`, `firewall_rules`, `ssh_whitelist_entries`, `ssh_temp_grants`, `protection_groups`, `protection_node_configs`, `protection_bans`.
  5. **Monitor/Alerts/TG Notify (6)**: `monitor_targets`, `monitor_bindings`, `return_route_states`, `alert_rules`, `alert_events`, `notify_telegram_config` (single-channel Telegram Bot + 4 events).
  6. **Billing (3)**: `billing_records` (cash-basis `renewal`/`ip_change`/`traffic_reset`/`one_time`, NO red-ink/daily accrual/`BillingPriceVersion`), `fx_rate_snapshots`, `renewal_plan_selections`.
  7. **Cloudflare (2)**: `cf_credentials`, `cf_edge_config` (isolated `public_kv_*` vs `ssh_kv_*` + `probe_admin_uuid`).

---

## 5. Locked REST API Prefixes & Auth Scope Matrix (`docs/openapi.yaml`)

### Implemented in Milestone 1
- `GET /api/v1/health`
- `GET /api/v1/install/status`, `POST /api/v1/install/setup`
- `POST /api/v1/auth/login`, `POST /api/v1/auth/login/totp`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`, `POST /api/v1/auth/session/touch`
- `POST /api/v1/auth/totp/setup`, `POST /api/v1/auth/totp/confirm`, `POST /api/v1/auth/totp/disable` (session + step-up), `POST /api/v1/auth/step-up/totp`
- `POST /api/v1/auth/passkey/login/begin`, `POST /api/v1/auth/passkey/login/finish`
- `GET /api/v1/auth/passkeys`, `POST /api/v1/auth/passkeys/register/begin`, `POST /api/v1/auth/passkeys/register/finish`, `PATCH /api/v1/auth/passkeys/{id}`, `DELETE /api/v1/auth/passkeys/{id}`
- `GET /api/v1/tokens`, `POST /api/v1/tokens`, `DELETE /api/v1/tokens/{id}` (session-only)
- `GET /api/v1/audit-logs` (`ai:read`+)

### Reserved Prefixes for Phase 2 / 3
- Worker B: `/api/v1/inbounds`, `/api/v1/outbounds`, `/api/v1/routes`, `/api/v1/geodata`, `/api/v1/decoys`, `/api/v1/certs`, `/api/v1/users`, `/api/v1/stats`, `/api/v1/cf`
- Worker C: `/api/v1/servers`, `/api/v1/monitor`, `/api/v1/notify`, `/api/v1/billing`, `/api/v1/firewall`, `/api/v1/protection`
- Phase 3: `/api/v1/ai` (MCP Streamable HTTP / SSE)

### Auth Scope Matrix
- `session` (HttpOnly Cookie): Full interactive privileges; required for password/2FA/Passkey/token/firewall mutations.
- `ai:read`: Read-only queries, diagnostics, outbound probes, route testing, audit log reads.
- `ai:operate`: `ai:read` + proxy/route/user-grant mutations; **forbidden** on server delete, admin auth/2FA, token management, plaintext private key reads, full backups.
- `ai:admin`: Explicit elevated AI operations (still forbidden on `RequireSessionOnly` endpoints).
- `site:api`: Read-only / safe automation; **forbidden** on admin/security/token/firewall mutations.
- Mutating endpoints supporting AI MUST honor `dry_run: true` and `Idempotency-Key` (`idempotency_keys` table).

---

## 6. Locked UI Design System & CF Edge Isolation

- **Frontend (`web/`)**: React 19 + TypeScript (`@typescript-eslint/no-explicit-any: "error"`, `strict: true`, `noUncheckedIndexedAccess: true`) + Vite 6 + Tailwind 3.4 + TanStack Query 5 + React Hook Form 7 + Zod 3.24.
- **15 CSS Variables** (`web/src/styles/tokens.css`, light + `.dark`): `--background`, `--foreground`, `--card`, `--card-border`, `--content`, `--sidebar`, `--border`, `--muted-foreground`, `--primary`, `--primary-foreground`, `--primary-soft`, `--success`, `--warning`, `--error`, `--code-foreground`.
- **Locked Primitives**:
  - `.pill-primary` / `.pill-success` / `.pill-warning` / `.pill-error` / `.pill-muted` (`inline-flex`, `white-space: nowrap`, `flex-shrink: 0`).
  - Fixed-height centered modals: `.modal-lg` (`min(690px, 88vh)`), `.modal-md` (`min(560px, 84vh)`), `.modal-sm` (`min(500px, 82vh)`) via `web/src/components/ui/Modal.tsx`.
  - Exact **4-group 15-menu** navigation in `web/src/layouts/nav.ts`:
    1. 总览: `/dashboard`, `/servers`
    2. 代理与节点: `/inbounds`, `/outbounds`, `/routes`, `/users`, `/decoy`, `/stats`
    3. 运维与系统: `/monitor`, `/notify`, `/billing`, `/firewall`, `/ai`, `/settings-cf`
    4. 边缘公开端: `/cf-edge`
- **CF Pages Edge (`cf-pages/`)**:
  - Dual isolated KV namespaces: `PUBLIC_KV` (`sub:*`, `probe:live`, `probe:history`, `probe:meta`) vs `SSH_SECRET_KV` (`probe:admin_uuid`, `ssh:totp_secret`, `ssh:totp_guard`, `ssh:cmd_queue`, `ssh:status:*`).
  - `/` is strictly public read-only (NEVER renders SSH buttons or leaks admin UUID).
  - `/<probe_admin_uuid>` is the sole edge SSH 2FA knock UI; unknown paths return `404`.
  - `/<sub_path>/<token>` is strictly read-only (ZERO token rotation buttons, ZERO panel origin callbacks).

---

## 7. Hard Product-Subtraction Red Lines (NEVER Re-Introduce)

1. **NO** Plans (`套餐`), **NO** Subscription Templates (`订阅模板`), **NO** Forward Chains / `via_outbound`, **NO** One-Click Provisioning (`一键新机`), **NO** Temporary Traffic (`临时流量`), **NO** Server Groups (`服务器分组`), **NO** Financial Red-Ink / Daily Accrual / `BillingPriceVersion`, **NO** External Theme Market / MJPEG.
2. **NO** legacy credential derivation formulas (`liteplus:vinb:v1:`, HMAC/UUIDv5/SS-2022 derivation).
3. **NO** CF API Tokens stored on or sent to Agents.
4. **SSH tightening (`ssh_whitelist_enabled`) defaults to `0` (OFF)** on all newly deployed servers; Firewall Tab 1 NEVER displays SSH rules.
5. **Notifications**: Telegram Bot single-channel + 4 core events only (`login`, `node_online_offline`, `renewal_expiry`, `return_route` edge-triggered 1-time alert per anomaly).
6. **Workspace safety**: NEVER read/write/modify `../lite-plus-data`, legacy repositories, or local port `28777`.
