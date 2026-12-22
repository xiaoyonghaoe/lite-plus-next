import { useMemo, useState } from 'react';
import {
  useAiTools,
  useApiTokens,
  useAuditLogs,
  useCreateApiTokenMutation,
  useMcpToolCallMutation,
  useRevokeApiTokenMutation,
  useServers,
  type CreateTokenRequest,
} from '../api/endpoints';
import type { McpJsonRpcResponse } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { copyText, formatDateTime } from '../lib/format';

type AiTab = 'tokens' | 'cli_mcp' | 'audit';

interface DryRunToolPreset {
  tool: string;
  label: string;
  mutating: boolean;
  buildArgs: (firstNodeUuid: string) => Record<string, unknown>;
}

const DRY_RUN_TOOLS: readonly DryRunToolPreset[] = [
  {
    tool: 'upsert_inbound',
    label: 'upsert_inbound (dry_run 预演新建入站)',
    mutating: true,
    buildArgs: (nodeUuid) => ({
      node_uuid: nodeUuid,
      name: 'dryrun-preview-anytls',
      protocol: 'anytls',
      core: 'sing-box',
      port: 47879,
      security: 'reality',
      transport: 'tcp',
      firewall_allow: true,
      dry_run: true,
    }),
  },
  {
    tool: 'upsert_route',
    label: 'upsert_route (dry_run 预演分流规则)',
    mutating: true,
    buildArgs: (nodeUuid) => ({
      name: 'dryrun-preview-ai-route',
      priority: 15,
      enabled: true,
      node_uuids: nodeUuid ? [nodeUuid] : [],
      domains: ['geosite:openai', 'geosite:anthropic'],
      target_outbound_tag: 'direct',
      failover_policy: 'none',
      dry_run: true,
    }),
  },
  {
    tool: 'list_servers',
    label: 'list_servers (只读拉取节点列表)',
    mutating: false,
    buildArgs: () => ({}),
  },
  {
    tool: 'list_inbounds',
    label: 'list_inbounds (只读拉取入站列表)',
    mutating: false,
    buildArgs: () => ({}),
  },
  {
    tool: 'list_active_alerts',
    label: 'list_active_alerts (只读拉取告警与规则)',
    mutating: false,
    buildArgs: () => ({ limit: 20 }),
  },
  {
    tool: 'get_billing_renewal_plan',
    label: 'get_billing_renewal_plan (只读拉取本月续费计划)',
    mutating: false,
    buildArgs: () => ({ currency: 'CNY' }),
  },
];

export function AiControlPage() {
  const [tab, setTab] = useState<AiTab>('tokens');
  const [actorFilter, setActorFilter] = useState<string>('all');
  const [createOpen, setCreateOpen] = useState(false);
  const [tokenName, setTokenName] = useState('');
  const [tokenScope, setTokenScope] = useState<CreateTokenRequest['scope']>('ai:read');
  const [oneTimeSecret, setOneTimeSecret] = useState<string | null>(null);

  // Real MCP dry_run runner state
  const [selectedTool, setSelectedTool] = useState<string>('upsert_inbound');
  const [customArgsText, setCustomArgsText] = useState<string | null>(null);
  const [mcpResult, setMcpResult] = useState<{
    tool: string;
    latencyMs: number;
    executedAt: string;
    response: McpJsonRpcResponse;
  } | null>(null);

  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [secretCopyErr, setSecretCopyErr] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const tokensQuery = useApiTokens();
  const auditQuery = useAuditLogs(actorFilter);
  const aiToolsQuery = useAiTools();
  const serversQuery = useServers();
  const createTokenMutation = useCreateApiTokenMutation();
  const revokeTokenMutation = useRevokeApiTokenMutation();
  const mcpCallMutation = useMcpToolCallMutation();

  const tokens = tokensQuery.data ?? [];
  const auditEntries = auditQuery.data?.items ?? [];
  const mcpTools = aiToolsQuery.data ?? [];
  const firstServerUuid = serversQuery.data?.[0]?.uuid ?? '';

  const activePreset = useMemo(
    () => DRY_RUN_TOOLS.find((t) => t.tool === selectedTool) ?? DRY_RUN_TOOLS[0]!,
    [selectedTool],
  );

  const defaultArgsText = useMemo(
    () => JSON.stringify(activePreset.buildArgs(firstServerUuid), null, 2),
    [activePreset, firstServerUuid],
  );

  const effectiveArgsText = customArgsText ?? defaultArgsText;

  const handleCopy = async (text: string, key: string, label: string, inSecretModal = false) => {
    const ok = await copyText(text);
    if (ok) {
      setErrorState(null);
      setSecretCopyErr(null);
      setNotice(`已复制 ${label} ✓`);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1600);
    } else {
      const msg = '浏览器阻止了剪贴板写入，请直接选中文本手动复制';
      if (inSecretModal) {
        setSecretCopyErr(msg);
      } else {
        setNotice(null);
        setErrorState(new Error(msg));
      }
    }
  };

  const handleCreateToken = async () => {
    if (!tokenName.trim()) return;
    setErrorState(null);
    setNotice(null);
    try {
      const res = await createTokenMutation.mutateAsync({
        name: tokenName.trim(),
        scope: tokenScope,
      });
      setCreateOpen(false);
      setTokenName('');
      setSecretCopyErr(null);
      setOneTimeSecret(res.token);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleRunRealMcpDryRun = async () => {
    setErrorState(null);
    setNotice(null);
    let parsedArgs: Record<string, unknown>;
    try {
      const raw = JSON.parse(effectiveArgsText) as unknown;
      if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
        setErrorState(new Error('MCP arguments 必须为合法 JSON 对象'));
        return;
      }
      parsedArgs = { ...(raw as Record<string, unknown>) };
    } catch {
      setErrorState(new Error('参数 JSON 解析失败，请检查语法后重试'));
      return;
    }

    // Safety guardrail: always enforce dry_run: true for mutating tools in the preview runner
    if (activePreset.mutating) {
      parsedArgs['dry_run'] = true;
    }

    const t0 = performance.now();
    try {
      const response = await mcpCallMutation.mutateAsync({
        name: activePreset.tool,
        arguments: parsedArgs,
      });
      const latencyMs = Math.max(1, Math.round(performance.now() - t0));
      setMcpResult({
        tool: activePreset.tool,
        latencyMs,
        executedAt: new Date().toISOString(),
        response,
      });
      if (response.error) {
        setErrorState(new Error(`MCP 返回错误 (${response.error.code}): ${response.error.message}`));
      } else if (response.result?.isError) {
        setNotice(
          `已向真实 POST /api/v1/ai/mcp 执行 ${activePreset.tool}（${latencyMs} ms，服务端返回自解释校验详情）`,
        );
      } else {
        setNotice(
          `已向真实 POST /api/v1/ai/mcp 完成 ${activePreset.tool}${activePreset.mutating ? ' (dry_run: true 零落库)' : ''} 调用（${latencyMs} ms）`,
        );
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const panelOrigin = window.location.origin;
  const cliSnippet = `export LITE_PANEL_URL="${panelOrigin}"
export LITE_API_TOKEN="<paste-your-ai-token>"
# 若面板使用默认自签 IP-HTTPS 证书，请二选一（推荐 CA 证书）：
# export LITE_CA_CERT="/path/to/panel-tls.crt"
# 或单次调试传入 --insecure-tls

# 只读诊断
lite-ctl servers list --json
lite-ctl outbound probe --id <outbound-id> --json

# 变更前 dry_run 预演（零落库、零推送）
lite-ctl inbound upsert --node <uuid> --name "新入站" --protocol anytls --port 443 --dry-run --json`;

  const mcpSnippet = JSON.stringify(
    {
      mcpServers: {
        'lite-plus-next': {
          url: `${panelOrigin}/api/v1/ai/mcp`,
          headers: {
            Authorization: 'Bearer <paste-your-ai-token>',
          },
        },
      },
    },
    null,
    2,
  );

  const mcpRequestPreview = useMemo(() => {
    let parsed: unknown = {};
    try {
      parsed = JSON.parse(effectiveArgsText) as unknown;
    } catch {
      parsed = effectiveArgsText;
    }
    return JSON.stringify(
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: activePreset.tool,
          arguments: parsed,
        },
      },
      null,
      2,
    );
  }, [activePreset.tool, effectiveArgsText]);

  return (
    <section className="space-y-4 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold">
            AI 原生控制层（同一核心 API → 专用 CLI + 精简 MCP 双形态）
          </h2>
          <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
            彻底杜绝 AI 直接改库；所有变更操作支持 <code className="font-mono">dry_run</code> 预演、自解释报错、分级 Token 与{' '}
            <code className="font-mono">actor=ai</code> 审计
          </p>
        </div>
        <button
          type="button"
          onClick={() => setCreateOpen(true)}
          className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 transition"
        >
          + 创建分级 Token
        </button>
      </div>

      <PageTabs
        tabs={[
          { key: 'tokens', label: 'Scoped Token & MCP 工具', badge: String(tokens.length) },
          { key: 'cli_mcp', label: 'CLI dry_run 预演与接入' },
          { key: 'audit', label: '结构化审计日志', badge: String(auditQuery.data?.total ?? 0) },
        ]}
        active={tab}
        onChange={setTab}
      />

      <FeedbackBanner
        error={errorState || tokensQuery.error || auditQuery.error || aiToolsQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* TAB 1: Scoped API Tokens & MCP Tool Chips */}
      {tab === 'tokens' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            {[
              ['ai:read', '只读查询 / 测速 / 路由测试 / 审计日志', 'success'],
              ['ai:operate', '增改入站/出站/路由/用户授权；禁删机、禁改 2FA', 'primary'],
              ['ai:admin', '显式高权 AI 操作（仍受 RequireSessionOnly 保护）', 'warning'],
              ['site:api', '只读/安全自动化，强禁安全/Token/防火墙变更', 'muted'],
            ].map(([sc, desc, variant]) => (
              <div
                key={sc}
                className="p-3.5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-1"
              >
                <Pill variant={variant as 'success' | 'primary' | 'warning' | 'muted'}>{sc}</Pill>
                <div className="text-[11px] text-[var(--muted-foreground)] pt-1">{desc}</div>
              </div>
            ))}
          </div>

          {tokensQuery.isLoading ? (
            <LoadingBar text="正在加载 API Token..." />
          ) : tokens.length === 0 ? (
            <EmptyState
              title="暂无 API Token"
              description="创建分级 Token 供 lite-ctl CLI 或 MCP Server 安全接入"
            />
          ) : (
            <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[680px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-3 px-4 font-medium">名称</th>
                      <th className="py-3 px-4 font-medium">前缀</th>
                      <th className="py-3 px-4 font-medium">权限分级 (Scope)</th>
                      <th className="py-3 px-4 font-medium">最近使用 / 创建时间</th>
                      <th className="py-3 px-4 font-medium">状态</th>
                      <th className="py-3 px-4 font-medium text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {tokens.map((tok) => {
                      const revoked = Boolean(tok.revoked_at);
                      return (
                        <tr key={tok.id} className="hover:bg-[var(--content)]">
                          <td className="py-3 px-4 font-semibold">{tok.name}</td>
                          <td className="py-3 px-4 font-mono">{tok.prefix}••••</td>
                          <td className="py-3 px-4">
                            <Pill
                              variant={
                                tok.scope === 'ai:admin'
                                  ? 'warning'
                                  : tok.scope === 'ai:operate'
                                    ? 'primary'
                                    : tok.scope === 'site:api'
                                      ? 'muted'
                                      : 'success'
                              }
                            >
                              {tok.scope}
                            </Pill>
                          </td>
                          <td className="py-3 px-4 tabular-nums text-[var(--muted-foreground)]">
                            {tok.last_used_at ? formatDateTime(tok.last_used_at) : '未使用'} · 建于{' '}
                            {formatDateTime(tok.created_at).slice(0, 10)}
                          </td>
                          <td className="py-3 px-4">
                            <Pill variant={revoked ? 'error' : 'success'}>
                              {revoked ? '已吊销' : '启用中'}
                            </Pill>
                          </td>
                          <td className="py-3 px-4 text-right">
                            {!revoked && (
                              <button
                                type="button"
                                onClick={() => {
                                  if (window.confirm(`确认立即吊销 Token「${tok.name}」？`)) {
                                    revokeTokenMutation.mutate(tok.id, {
                                      onSuccess: () => setNotice(`Token「${tok.name}」已吊销`),
                                      onError: (err) => setErrorState(err),
                                    });
                                  }
                                }}
                                className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--error)] text-[var(--error)]"
                              >
                                吊销
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Square Code Chips for MCP Tools (live from GET /api/v1/ai/tools) */}
          <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-2.5">
            <div className="font-semibold">
              精简高内聚 MCP 复合工具（{mcpTools.length} 个）
            </div>
            {aiToolsQuery.isLoading ? (
              <LoadingBar text="正在加载 MCP 工具清单..." />
            ) : (
              <div className="flex flex-wrap gap-2 font-mono">
                {mcpTools.map((t) => (
                  <span
                    key={t.name}
                    title={`${t.description} [${t.required_scope}${t.mutating ? ' · mutating' : ' · read-only'}]`}
                    className="px-2.5 py-1 rounded border border-[var(--border)] bg-[var(--content)] text-[var(--code-foreground)]"
                  >
                    {t.name}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: Live MCP dry_run Runner + CLI & MCP Snippets */}
      {tab === 'cli_mcp' && (
        <div className="space-y-4">
          <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold">
                  真实 MCP <code className="font-mono">POST /api/v1/ai/mcp</code>{' '}
                  <code className="font-mono">dry_run</code> 预演测试器
                </h3>
                <p className="text-[11px] text-[var(--muted-foreground)] mt-0.5">
                  直接调用主控真实 JSON-RPC <code className="font-mono">tools/call</code> 接口；写操作强制注入{' '}
                  <code className="font-mono">dry_run: true</code>（零落库、零推送，同步记录审计日志）
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={selectedTool}
                  onChange={(e) => {
                    setSelectedTool(e.target.value);
                    setCustomArgsText(null);
                  }}
                  className="px-2.5 py-1.5 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)] font-mono"
                >
                  {DRY_RUN_TOOLS.map((item) => (
                    <option key={item.tool} value={item.tool}>
                      {item.label}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={mcpCallMutation.isPending}
                  onClick={() => void handleRunRealMcpDryRun()}
                  className="px-3.5 py-1.5 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium hover:opacity-90 transition disabled:opacity-50"
                >
                  {mcpCallMutation.isPending ? '正在调用后端 MCP...' : '运行真实 dry_run 预演'}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[11px] text-[var(--muted-foreground)]">
                  <span>
                    工具参数 <code className="font-mono">arguments</code> (可编辑 JSON)
                  </span>
                  {customArgsText !== null && (
                    <button
                      type="button"
                      onClick={() => setCustomArgsText(null)}
                      className="text-[var(--primary)] hover:underline"
                    >
                      重置默认参数
                    </button>
                  )}
                </div>
                <textarea
                  rows={10}
                  value={effectiveArgsText}
                  onChange={(e) => setCustomArgsText(e.target.value)}
                  spellCheck={false}
                  className="w-full p-3 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono text-[11px] text-[var(--code-foreground)] leading-relaxed"
                />
                <details className="text-[11px] text-[var(--muted-foreground)]">
                  <summary className="cursor-pointer hover:text-[var(--foreground)]">
                    查看完整 JSON-RPC 2.0 请求体
                  </summary>
                  <pre className="mt-1.5 p-3 rounded-lg bg-[var(--content)] border border-[var(--border)] overflow-x-auto font-mono text-[11px] text-[var(--code-foreground)] leading-relaxed">
                    {mcpRequestPreview}
                  </pre>
                </details>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[11px] text-[var(--muted-foreground)]">
                  <span>后端真实返回（POST /api/v1/ai/mcp）</span>
                  {mcpResult && (
                    <span className="tabular-nums">
                      {mcpResult.tool} · {mcpResult.latencyMs} ms ·{' '}
                      {formatDateTime(mcpResult.executedAt).slice(11, 19)}
                    </span>
                  )}
                </div>
                <pre className="p-3 rounded-lg bg-[var(--content)] border border-[var(--border)] overflow-auto max-h-[260px] font-mono text-[11px] text-[var(--code-foreground)] leading-relaxed">
                  {mcpCallMutation.isPending
                    ? '// 正在向 POST /api/v1/ai/mcp 发送真实 JSON-RPC tools/call 请求...'
                    : mcpResult
                      ? JSON.stringify(
                          mcpResult.response.result?.structuredContent ?? mcpResult.response,
                          null,
                          2,
                        )
                      : '// 点击右上角「运行真实 dry_run 预演」查看后端实时校验与规划结果'}
                </pre>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold">专用 CLI (lite-ctl --json)</h3>
                <button
                  type="button"
                  onClick={() => void handleCopy(cliSnippet, 'cli', 'CLI 示例')}
                  className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                >
                  {copiedKey === 'cli' ? '已复制 ✓' : '复制'}
                </button>
              </div>
              <pre className="p-3.5 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono text-[11px] text-[var(--code-foreground)] overflow-x-auto leading-relaxed">
                {cliSnippet}
              </pre>
            </div>

            <div className="p-5 rounded-xl bg-[var(--card)] border border-[var(--card-border)] space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold">MCP Server (Streamable HTTP / SSE)</h3>
                <button
                  type="button"
                  onClick={() => void handleCopy(mcpSnippet, 'mcp', 'MCP 配置')}
                  className="px-2.5 py-1 rounded border border-[var(--border)] hover:border-[var(--primary)] text-[var(--primary)]"
                >
                  {copiedKey === 'mcp' ? '已复制 ✓' : '复制 JSON'}
                </button>
              </div>
              <pre className="p-3.5 rounded-lg bg-[var(--content)] border border-[var(--border)] font-mono text-[11px] text-[var(--code-foreground)] overflow-x-auto leading-relaxed">
                {mcpSnippet}
              </pre>
              <div className="pt-2 border-t border-[var(--card-border)] space-y-2">
                <div className="font-semibold">高内聚意图级 MCP 工具 ({mcpTools.length} 个)</div>
                <div className="flex flex-wrap gap-1.5 font-mono">
                  {mcpTools.map((t) => (
                    <span
                      key={t.name}
                      title={`${t.description} [${t.required_scope}]`}
                      className="px-2.5 py-1 rounded border border-[var(--border)] bg-[var(--content)] text-[var(--code-foreground)]"
                    >
                      {t.name}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Structured Audit Log Viewer */}
      {tab === 'audit' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              {(['all', 'admin', 'ai', 'system', 'cf_edge'] as const).map((a) => (
                <button
                  key={a}
                  type="button"
                  onClick={() => setActorFilter(a)}
                  className={`px-3 py-1.5 rounded-lg border transition ${
                    actorFilter === a
                      ? 'pill-primary font-medium'
                      : 'border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]'
                  }`}
                >
                  {a === 'all' ? '全部主体' : a}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => void auditQuery.refetch()}
              className="px-3 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)]"
            >
              ↻ 刷新日志
            </button>
          </div>

          {auditQuery.isLoading ? (
            <LoadingBar text="正在加载审计日志..." />
          ) : auditEntries.length === 0 ? (
            <EmptyState title="暂无匹配审计日志" />
          ) : (
            <div className="rounded-xl bg-[var(--card)] border border-[var(--card-border)] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border-collapse min-w-[760px]">
                  <thead>
                    <tr className="border-b border-[var(--border)] text-[var(--muted-foreground)]">
                      <th className="py-2.5 px-4 font-medium">时间 (UTC)</th>
                      <th className="py-2.5 px-3 font-medium">主体 (actor_type)</th>
                      <th className="py-2.5 px-3 font-medium">动作</th>
                      <th className="py-2.5 px-3 font-medium">资源</th>
                      <th className="py-2.5 px-3 font-medium">IP</th>
                      <th className="py-2.5 px-4 font-medium text-right">状态</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--card-border)]">
                    {auditEntries.map((log) => (
                      <tr key={log.id} className="hover:bg-[var(--content)]">
                        <td className="py-2.5 px-4 font-mono tabular-nums text-[var(--muted-foreground)]">
                          {formatDateTime(log.created_at)}
                        </td>
                        <td className="py-2.5 px-3">
                          <Pill variant={log.actor_type === 'ai' ? 'primary' : 'muted'}>
                            {log.actor_type}
                          </Pill>
                          {log.client_name && (
                            <span className="ml-1.5 text-[var(--muted-foreground)]">
                              {log.client_name}
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 font-mono font-medium">{log.action}</td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--muted-foreground)]">
                          {log.resource_type}
                          {log.resource_id ? `:${log.resource_id}` : ''}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px]">{log.ip || '--'}</td>
                        <td className="py-2.5 px-4 text-right">
                          <Pill
                            variant={
                              log.status === 'ok'
                                ? 'success'
                                : log.status === 'denied'
                                  ? 'warning'
                                  : 'error'
                            }
                          >
                            {log.status}
                          </Pill>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Create Scoped Token Modal (.modal-sm) */}
      <Modal
        open={createOpen}
        size="sm"
        title="创建分级 API Token"
        subtitle="明文 Token 仅在创建成功时展示一次，数据库仅保存 HMAC-SHA256 哈希"
        onClose={() => setCreateOpen(false)}
        footer={
          <div className="w-full flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="px-3.5 py-2 rounded-lg border border-[var(--border)]"
            >
              取消
            </button>
            <button
              type="button"
              disabled={createTokenMutation.isPending || !tokenName.trim()}
              onClick={() => void handleCreateToken()}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium disabled:opacity-50"
            >
              创建 Token
            </button>
          </div>
        }
      >
        <div className="space-y-3">
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">Token 名称 *</span>
            <input
              type="text"
              value={tokenName}
              onChange={(e) => setTokenName(e.target.value)}
              placeholder="例如 claude-mcp-ops"
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            />
          </label>
          <label className="block space-y-1">
            <span className="text-[var(--muted-foreground)]">权限范围 (Scope)</span>
            <select
              value={tokenScope}
              onChange={(e) => setTokenScope(e.target.value as CreateTokenRequest['scope'])}
              className="w-full px-3 py-2 rounded-lg bg-[var(--background)] border border-[var(--border)] text-[var(--foreground)]"
            >
              <option value="ai:read">ai:read（仅查询 / 诊断 / 测速）</option>
              <option value="ai:operate">ai:operate（代理编排，禁删机与安全变更）</option>
              <option value="ai:admin">ai:admin（显式高权 AI 操作）</option>
              <option value="site:api">site:api（自动化读取）</option>
            </select>
          </label>
        </div>
      </Modal>

      {/* One-Time Copy Secret Modal (.modal-sm) */}
      <Modal
        open={Boolean(oneTimeSecret)}
        size="sm"
        title="请立即保存明文 Token（仅展示一次）"
        subtitle="关闭本弹窗后无法再次查看明文，若遗失请吊销并重新签发"
        onClose={() => setOneTimeSecret(null)}
        footer={
          <div className="w-full flex items-center justify-end">
            <button
              type="button"
              onClick={() => setOneTimeSecret(null)}
              className="px-4 py-2 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] font-medium"
            >
              我已妥善保存
            </button>
          </div>
        }
      >
        <div className="space-y-3">
          <div className="p-3 rounded-xl bg-[var(--content)] border border-[var(--border)] font-mono break-all select-all text-[var(--code-foreground)]">
            {oneTimeSecret}
          </div>
          {secretCopyErr && (
            <div className="text-[11px] text-[var(--error)]">{secretCopyErr}</div>
          )}
          <button
            type="button"
            onClick={() => {
              if (oneTimeSecret) {
                void handleCopy(oneTimeSecret, 'secret', '明文 Token', true);
              }
            }}
            className="w-full py-2 rounded-lg border border-[var(--primary)] text-[var(--primary)] font-medium"
          >
            {copiedKey === 'secret' ? '已复制 ✓' : '一键复制 Token'}
          </button>
        </div>
      </Modal>
    </section>
  );
}
