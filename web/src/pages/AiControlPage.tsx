import { Check, Copy, KeyRound, Play, Plus, RefreshCw, Terminal, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Button } from '@/components/ui/button';
import { confirmAction } from '@/components/ui/confirm-dialog';
import {
  Card,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/card';
import { Input, Label, Textarea } from '@/components/ui/input';
import { AppSelect } from '@/components/ui/select';
import { SegmentedTabs } from '@/components/ui/tabs';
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
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold flex items-center gap-1.5">
            <Terminal className="h-4 w-4 text-muted-foreground shrink-0" />
            <span>AI 原生控制层（同一核心 API → 专用 CLI + 精简 MCP 双形态）</span>
          </h2>
          <p className="text-xs text-muted-foreground mt-0.5 leading-relaxed">
            彻底杜绝 AI 直接改库；所有变更操作支持 <code className="font-mono">dry_run</code> 预演、自解释报错、分级 Token 与{' '}
            <code className="font-mono">actor=ai</code> 审计
          </p>
        </div>
        <Button onClick={() => setCreateOpen(true)} className="self-start sm:self-auto shrink-0">
          <Plus className="h-3.5 w-3.5" />
          <span>创建分级 Token</span>
        </Button>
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
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 sm:gap-3">
            {(
              [
                ['ai:read', '只读查询 / 测速 / 路由测试 / 审计日志', 'success'],
                ['ai:operate', '增改入站/出站/路由/用户授权；禁删机、禁改 2FA', 'primary'],
                ['ai:admin', '显式高权 AI 操作（仍受 RequireSessionOnly 保护）', 'warning'],
                ['site:api', '只读/安全自动化，强禁安全/Token/防火墙变更', 'muted'],
              ] as const
            ).map(([sc, desc, variant]) => (
              <Card key={sc} className="p-3.5 space-y-1">
                <Pill variant={variant}>{sc}</Pill>
                <div className="text-[11px] text-muted-foreground pt-1 leading-relaxed">{desc}</div>
              </Card>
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
            <>
              {/* Desktop Token Table */}
              <Card className="hidden md:block overflow-hidden">
                <Table className="min-w-[680px]">
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="px-4">名称</TableHead>
                      <TableHead className="px-4">前缀</TableHead>
                      <TableHead className="px-4">权限分级 (Scope)</TableHead>
                      <TableHead className="px-4">最近使用 / 创建时间</TableHead>
                      <TableHead className="px-4">状态</TableHead>
                      <TableHead className="px-4 text-right">操作</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {tokens.map((tok) => {
                      const revoked = Boolean(tok.revoked_at);
                      return (
                        <TableRow key={tok.id}>
                          <TableCell className="px-4 font-semibold">{tok.name}</TableCell>
                          <TableCell className="px-4 font-mono">{tok.prefix}••••</TableCell>
                          <TableCell className="px-4">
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
                          </TableCell>
                          <TableCell className="px-4 tabular-nums text-muted-foreground">
                            {tok.last_used_at ? formatDateTime(tok.last_used_at) : '未使用'} · 建于{' '}
                            {formatDateTime(tok.created_at).slice(0, 10)}
                          </TableCell>
                          <TableCell className="px-4">
                            <Pill variant={revoked ? 'error' : 'success'}>
                              {revoked ? '已吊销' : '启用中'}
                            </Pill>
                          </TableCell>
                          <TableCell className="px-4 text-right">
                            {!revoked && (
                              <Button
                                variant="ghost"
                                size="xs"
                                onClick={() => {
                                  void confirmAction({
                                    title: '吊销 API Token',
                                    description: `确认立即吊销 Token「${tok.name}」？`,
                                    confirmText: '立即吊销',
                                  }).then((ok) => {
                                    if (!ok) return;
                                    revokeTokenMutation.mutate(tok.id, {
                                      onSuccess: () => setNotice(`Token「${tok.name}」已吊销`),
                                      onError: (err) => setErrorState(err),
                                    });
                                  });
                                }}
                                className="text-destructive hover:text-destructive hover:bg-destructive/10"
                              >
                                <Trash2 className="h-3 w-3" />
                                <span>吊销</span>
                              </Button>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </Card>

              {/* Mobile Token Card List */}
              <div className="md:hidden space-y-2.5">
                {tokens.map((tok) => {
                  const revoked = Boolean(tok.revoked_at);
                  const scopeVariant =
                    tok.scope === 'ai:admin'
                      ? 'warning'
                      : tok.scope === 'ai:operate'
                        ? 'primary'
                        : tok.scope === 'site:api'
                          ? 'muted'
                          : 'success';

                  return (
                    <Card key={tok.id} className="p-3.5 space-y-2.5">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0 space-y-1">
                          <div className="font-semibold text-sm text-foreground truncate">
                            {tok.name}
                          </div>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Pill variant={scopeVariant}>{tok.scope}</Pill>
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {tok.prefix}••••
                            </span>
                          </div>
                        </div>
                        <Pill variant={revoked ? 'error' : 'success'} className="shrink-0">
                          {revoked ? '已吊销' : '启用中'}
                        </Pill>
                      </div>

                      <div className="grid grid-cols-1 gap-1 rounded-lg bg-muted/40 border border-border/70 px-2.5 py-2 text-[11px] tabular-nums">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-muted-foreground shrink-0">最近使用</span>
                          <span className="text-foreground">
                            {tok.last_used_at ? formatDateTime(tok.last_used_at) : '未使用'}
                          </span>
                        </div>
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-muted-foreground shrink-0">创建 / 到期</span>
                          <span className="text-foreground">
                            {formatDateTime(tok.created_at).slice(0, 10)}
                            {tok.expires_at
                              ? ` · 止 ${formatDateTime(tok.expires_at).slice(0, 10)}`
                              : ' · 长期有效'}
                          </span>
                        </div>
                      </div>

                      {!revoked && (
                        <div className="flex justify-end pt-2 border-t border-border/60">
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => {
                              void confirmAction({
                                title: '吊销 API Token',
                                description: `确认立即吊销 Token「${tok.name}」？`,
                                confirmText: '立即吊销',
                              }).then((ok) => {
                                if (!ok) return;
                                revokeTokenMutation.mutate(tok.id, {
                                  onSuccess: () => setNotice(`Token「${tok.name}」已吊销`),
                                  onError: (err) => setErrorState(err),
                                });
                              });
                            }}
                            className="text-destructive hover:text-destructive hover:bg-destructive/10"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            <span>吊销 Token</span>
                          </Button>
                        </div>
                      )}
                    </Card>
                  );
                })}
              </div>
            </>
          )}

          {/* Square Code Chips for MCP Tools (live from GET /api/v1/ai/tools) */}
          <Card className="p-4 sm:p-5 space-y-2.5">
            <div className="font-semibold flex items-center gap-1.5">
              <KeyRound className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
              <span>精简高内聚 MCP 复合工具（{mcpTools.length} 个）</span>
            </div>
            {aiToolsQuery.isLoading ? (
              <LoadingBar text="正在加载 MCP 工具清单..." />
            ) : (
              <div className="flex flex-wrap gap-1.5 sm:gap-2 font-mono">
                {mcpTools.map((t) => (
                  <span
                    key={t.name}
                    title={`${t.description} [${t.required_scope}${t.mutating ? ' · mutating' : ' · read-only'}]`}
                    className="px-2.5 py-1 rounded-md border border-border bg-muted/45 text-[11px] text-[var(--code-foreground)] break-all"
                  >
                    {t.name}
                  </span>
                ))}
              </div>
            )}
          </Card>
        </div>
      )}

      {/* TAB 2: Live MCP dry_run Runner + CLI & MCP Snippets */}
      {tab === 'cli_mcp' && (
        <div className="space-y-4">
          <Card className="p-4 sm:p-5 space-y-3.5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
              <div className="min-w-0">
                <h3 className="text-sm font-semibold">
                  真实 MCP <code className="font-mono break-all">POST /api/v1/ai/mcp</code>{' '}
                  <code className="font-mono">dry_run</code> 预演测试器
                </h3>
                <p className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
                  直接调用主控真实 JSON-RPC <code className="font-mono">tools/call</code> 接口；写操作强制注入{' '}
                  <code className="font-mono">dry_run: true</code>（零落库、零推送，同步记录审计日志）
                </p>
              </div>
              <div className="flex flex-col sm:flex-row sm:items-center gap-2 w-full sm:w-auto">
                <AppSelect
                  value={selectedTool}
                  onValueChange={(next) => {
                    setSelectedTool(next);
                    setCustomArgsText(null);
                  }}
                  ariaLabel="选择 MCP 预演工具"
                  className="w-full sm:w-72 font-mono"
                  options={DRY_RUN_TOOLS.map((item) => ({
                    value: item.tool,
                    label: item.label,
                  }))}
                />
                <Button
                  disabled={mcpCallMutation.isPending}
                  onClick={() => void handleRunRealMcpDryRun()}
                  className="w-full sm:w-auto shrink-0"
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{mcpCallMutation.isPending ? '正在调用后端 MCP...' : '运行真实 dry_run 预演'}</span>
                </Button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              <div className="space-y-1.5 min-w-0">
                <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                  <span>
                    工具参数 <code className="font-mono">arguments</code> (可编辑 JSON)
                  </span>
                  {customArgsText !== null && (
                    <Button
                      variant="link"
                      size="xs"
                      onClick={() => setCustomArgsText(null)}
                      className="h-auto p-0 text-primary shrink-0"
                    >
                      重置默认参数
                    </Button>
                  )}
                </div>
                <Textarea
                  rows={10}
                  value={effectiveArgsText}
                  onChange={(e) => setCustomArgsText(e.target.value)}
                  spellCheck={false}
                  className="p-3 bg-muted/45 font-mono text-[11px] text-[var(--code-foreground)] leading-relaxed"
                />
                <details className="text-[11px] text-muted-foreground">
                  <summary className="cursor-pointer hover:text-foreground">
                    查看完整 JSON-RPC 2.0 请求体
                  </summary>
                  <pre className="mt-1.5 p-3 rounded-lg bg-muted/45 border border-border overflow-x-auto max-w-full font-mono text-[11px] text-[var(--code-foreground)] leading-relaxed">
                    {mcpRequestPreview}
                  </pre>
                </details>
              </div>

              <div className="space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-1.5 text-[11px] text-muted-foreground">
                  <span>后端真实返回（POST /api/v1/ai/mcp）</span>
                  {mcpResult && (
                    <span className="tabular-nums">
                      {mcpResult.tool} · {mcpResult.latencyMs} ms ·{' '}
                      {formatDateTime(mcpResult.executedAt).slice(11, 19)}
                    </span>
                  )}
                </div>
                <pre className="p-3 rounded-lg bg-muted/45 border border-border overflow-x-auto overflow-y-auto max-w-full max-h-[260px] font-mono text-[11px] text-[var(--code-foreground)] leading-relaxed">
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
          </Card>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card className="p-4 sm:p-5 space-y-3 min-w-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold flex items-center gap-1.5">
                  <Terminal className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                  <span>专用 CLI (lite-ctl --json)</span>
                </h3>
                <Button
                  variant="outline"
                  size="xs"
                  onClick={() => void handleCopy(cliSnippet, 'cli', 'CLI 示例')}
                >
                  {copiedKey === 'cli' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  <span>{copiedKey === 'cli' ? '已复制' : '复制'}</span>
                </Button>
              </div>
              <pre className="p-3.5 rounded-lg bg-muted/45 border border-border font-mono text-[11px] text-[var(--code-foreground)] overflow-x-auto max-w-full leading-relaxed">
                {cliSnippet}
              </pre>
            </Card>

            <Card className="p-4 sm:p-5 space-y-3 min-w-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold">MCP Server (Streamable HTTP / SSE)</h3>
                <Button
                  variant="outline"
                  size="xs"
                  onClick={() => void handleCopy(mcpSnippet, 'mcp', 'MCP 配置')}
                >
                  {copiedKey === 'mcp' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  <span>{copiedKey === 'mcp' ? '已复制' : '复制 JSON'}</span>
                </Button>
              </div>
              <pre className="p-3.5 rounded-lg bg-muted/45 border border-border font-mono text-[11px] text-[var(--code-foreground)] overflow-x-auto max-w-full leading-relaxed">
                {mcpSnippet}
              </pre>
              <div className="pt-2 border-t border-border space-y-2">
                <div className="font-semibold">高内聚意图级 MCP 工具 ({mcpTools.length} 个)</div>
                <div className="flex flex-wrap gap-1.5 font-mono">
                  {mcpTools.map((t) => (
                    <span
                      key={t.name}
                      title={`${t.description} [${t.required_scope}]`}
                      className="px-2.5 py-1 rounded-md border border-border bg-muted/45 text-[11px] text-[var(--code-foreground)] break-all"
                    >
                      {t.name}
                    </span>
                  ))}
                </div>
              </div>
            </Card>
          </div>
        </div>
      )}

      {/* TAB 3: Structured Audit Log Viewer */}
      {tab === 'audit' && (
        <div className="space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="overflow-x-auto max-w-full">
              <SegmentedTabs
                value={actorFilter}
                onValueChange={setActorFilter}
                tabs={(['all', 'admin', 'ai', 'system', 'cf_edge'] as const).map((a) => ({
                  key: a,
                  label: a === 'all' ? '全部主体' : a,
                }))}
              />
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void auditQuery.refetch()}
              className="self-start sm:self-auto shrink-0"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${auditQuery.isFetching ? 'animate-spin' : ''}`} />
              <span>刷新日志</span>
            </Button>
          </div>

          {auditQuery.isLoading ? (
            <LoadingBar text="正在加载审计日志..." />
          ) : auditEntries.length === 0 ? (
            <EmptyState title="暂无匹配审计日志" />
          ) : (
            <>
              {/* Desktop Audit Log Table */}
              <Card className="hidden md:block overflow-hidden">
                <Table className="min-w-[760px]">
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="px-4">时间 (UTC)</TableHead>
                      <TableHead>主体 (actor_type)</TableHead>
                      <TableHead>动作</TableHead>
                      <TableHead>资源</TableHead>
                      <TableHead>IP</TableHead>
                      <TableHead className="px-4 text-right">状态</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {auditEntries.map((log) => (
                      <TableRow key={log.id}>
                        <TableCell className="px-4 font-mono tabular-nums text-muted-foreground">
                          {formatDateTime(log.created_at)}
                        </TableCell>
                        <TableCell>
                          <Pill variant={log.actor_type === 'ai' ? 'primary' : 'muted'}>
                            {log.actor_type}
                          </Pill>
                          {log.client_name && (
                            <span className="ml-1.5 text-muted-foreground">{log.client_name}</span>
                          )}
                        </TableCell>
                        <TableCell className="font-mono font-medium">{log.action}</TableCell>
                        <TableCell className="font-mono text-[11px] text-muted-foreground">
                          {log.resource_type}
                          {log.resource_id ? `:${log.resource_id}` : ''}
                        </TableCell>
                        <TableCell className="font-mono text-[11px]">{log.ip || '--'}</TableCell>
                        <TableCell className="px-4 text-right">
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
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Card>

              {/* Mobile Audit Log Card List */}
              <div className="md:hidden space-y-2.5">
                {auditEntries.map((log) => {
                  const target = log.resource_type
                    ? `${log.resource_type}${log.resource_id ? `:${log.resource_id}` : ''}`
                    : '--';
                  return (
                    <Card key={log.id} className="p-3.5 space-y-2">
                      <div className="flex items-start justify-between gap-2">
                        <span className="font-mono font-semibold text-xs text-foreground break-all">
                          {log.action}
                        </span>
                        <Pill
                          variant={
                            log.status === 'ok'
                              ? 'success'
                              : log.status === 'denied'
                                ? 'warning'
                                : 'error'
                          }
                          className="shrink-0"
                        >
                          {log.status}
                        </Pill>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                        <Pill variant={log.actor_type === 'ai' ? 'primary' : 'muted'}>
                          {log.actor_type}
                        </Pill>
                        {log.client_name && (
                          <span className="text-foreground font-medium truncate">
                            {log.client_name}
                          </span>
                        )}
                      </div>

                      <div className="rounded-lg bg-muted/40 border border-border/70 px-2.5 py-2 space-y-1 text-[11px]">
                        <div className="flex items-start justify-between gap-2">
                          <span className="text-muted-foreground shrink-0">目标资源</span>
                          <span className="font-mono text-foreground text-right break-all">
                            {target}
                          </span>
                        </div>
                        <div className="flex items-center justify-between gap-2 tabular-nums">
                          <span className="text-muted-foreground shrink-0">时间 / IP</span>
                          <span className="font-mono text-muted-foreground text-right">
                            {formatDateTime(log.created_at)} · {log.ip || '--'}
                          </span>
                        </div>
                      </div>
                    </Card>
                  );
                })}
              </div>
            </>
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
          <>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button
              disabled={createTokenMutation.isPending || !tokenName.trim()}
              onClick={() => void handleCreateToken()}
            >
              创建 Token
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">Token 名称 *</Label>
            <Input
              type="text"
              value={tokenName}
              onChange={(e) => setTokenName(e.target.value)}
              placeholder="例如 claude-mcp-ops"
            />
          </div>
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">权限范围 (Scope)</Label>
            <AppSelect
              value={tokenScope}
              onValueChange={(v) => setTokenScope(v as CreateTokenRequest['scope'])}
              ariaLabel="权限范围"
              options={[
                { value: 'ai:read', label: 'ai:read（仅查询 / 诊断 / 测速）' },
                { value: 'ai:operate', label: 'ai:operate（代理编排，禁删机与安全变更）' },
                { value: 'ai:admin', label: 'ai:admin（显式高权 AI 操作）' },
                { value: 'site:api', label: 'site:api（自动化读取）' },
              ]}
            />
          </div>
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
          <Button onClick={() => setOneTimeSecret(null)}>我已妥善保存</Button>
        }
      >
        <div className="space-y-3">
          <div className="p-3 rounded-xl bg-muted/45 border border-border font-mono break-all select-all text-[var(--code-foreground)]">
            {oneTimeSecret}
          </div>
          {secretCopyErr && (
            <div className="text-[11px] text-[var(--error)]">{secretCopyErr}</div>
          )}
          <Button
            variant="outline"
            className="w-full"
            onClick={() => {
              if (oneTimeSecret) {
                void handleCopy(oneTimeSecret, 'secret', '明文 Token', true);
              }
            }}
          >
            {copiedKey === 'secret' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            <span>{copiedKey === 'secret' ? '已复制' : '一键复制 Token'}</span>
          </Button>
        </div>
      </Modal>
    </section>
  );
}
