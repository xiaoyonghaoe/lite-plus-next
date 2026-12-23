import {
  BookOpen,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  KeyRound,
  Play,
  Plug,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
} from 'lucide-react';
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
import type { AiToolDefinition, McpJsonSchema, McpJsonRpcResponse, McpSchemaProperty } from '../api/types';
import { EmptyState, FeedbackBanner, LoadingBar, PageTabs } from '../components/ui/Feedback';
import { Modal } from '../components/ui/Modal';
import { Pill } from '../components/ui/Pill';
import { copyText, formatDateTime } from '../lib/format';

type AiTab = 'tools' | 'connect' | 'tokens' | 'audit';
type ToolCategoryFilter = 'all' | 'read' | 'write';
type ClientGuideTab = 'cursor' | 'claude_code' | 'sse' | 'cli';

const PRESET_ARG_BUILDERS: Record<string, (nodeUuid: string) => Record<string, unknown>> = {
  list_servers: () => ({}),
  get_server_metrics: (nodeUuid) => ({ node_uuid: nodeUuid || '<node-uuid>' }),
  list_inbounds: () => ({}),
  list_outbounds: () => ({}),
  probe_outbound_latency: (nodeUuid) => ({
    outbound_id: '<outbound-uuid>',
    node_uuids: nodeUuid ? [nodeUuid] : [],
    timeout_sec: 8,
  }),
  test_route: (nodeUuid) => ({
    node_uuid: nodeUuid || '<node-uuid>',
    target: 'google.com',
    port: 443,
    network: 'tcp',
  }),
  query_traffic_stats: () => ({ range: '7d', window: '24h' }),
  get_billing_renewal_plan: () => ({ currency: 'CNY' }),
  list_active_alerts: () => ({ limit: 20 }),
  get_audit_logs: () => ({ actor_type: 'ai', limit: 20 }),
  upsert_inbound: (nodeUuid) => ({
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
  upsert_outbound: (nodeUuid) => ({
    tag: 'dryrun-preview-direct',
    protocol: 'direct',
    node_uuids: nodeUuid ? [nodeUuid] : [],
    enabled: true,
    dry_run: true,
  }),
  upsert_route: (nodeUuid) => ({
    name: 'dryrun-preview-ai-route',
    priority: 15,
    enabled: true,
    node_uuids: nodeUuid ? [nodeUuid] : [],
    domains: ['geosite:openai', 'geosite:anthropic'],
    target_outbound_tag: 'direct',
    failover_policy: 'none',
    dry_run: true,
  }),
  upsert_decoy_site: (nodeUuid) => ({
    node_uuid: nodeUuid,
    domain: 'decoy-preview.example.com',
    template: 'corporate',
    enabled: true,
    dry_run: true,
  }),
  manage_user_grant: () => ({
    user_id: '<user-uuid>',
    action: 'grant',
    inbound_id: '<inbound-uuid>',
    dry_run: true,
  }),
  manage_firewall_rule: (nodeUuid) => ({
    operation: 'create',
    node_uuid: nodeUuid,
    action: 'allow',
    protocol: 'tcp',
    port: '8443',
    stack: 'v4',
    priority: 100,
    comment: 'dryrun-preview',
    dry_run: true,
  }),
  toggle_ssh_access: (nodeUuid) => ({
    node_uuid: nodeUuid,
    action: 'open',
    scope: 'my_ip',
    ttl_sec: 1800,
    dry_run: true,
  }),
};

function formatSchemaType(prop: McpSchemaProperty): string {
  const base =
    prop.type === 'array' && prop.items?.type
      ? `${prop.items.type}[]`
      : prop.type || 'any';
  const extras: string[] = [];
  if (prop.enum && prop.enum.length > 0) {
    extras.push(prop.enum.join(' | '));
  }
  if (prop.minimum !== undefined || prop.maximum !== undefined) {
    extras.push(`${prop.minimum ?? ''}..${prop.maximum ?? ''}`);
  }
  return extras.length > 0 ? `${base} (${extras.join(', ')})` : base;
}

function getSchemaRows(schema?: McpJsonSchema) {
  const props = schema?.properties ?? {};
  const requiredSet = new Set(schema?.required ?? []);
  return Object.entries(props).map(([key, prop]) => ({
    name: key,
    typeText: formatSchemaType(prop),
    required: requiredSet.has(key),
    description: prop.description || '--',
  }));
}

function buildDefaultArgsForTool(tool: AiToolDefinition | undefined, firstNodeUuid: string): Record<string, unknown> {
  if (!tool) return {};
  const custom = PRESET_ARG_BUILDERS[tool.name];
  if (custom) {
    return custom(firstNodeUuid);
  }
  const out: Record<string, unknown> = {};
  const props = tool.inputSchema?.properties ?? {};
  const reqs = new Set(tool.inputSchema?.required ?? []);
  for (const [k, prop] of Object.entries(props)) {
    if (!reqs.has(k) && k !== 'dry_run') continue;
    if (k === 'dry_run') {
      out[k] = true;
    } else if (k === 'node_uuid') {
      out[k] = firstNodeUuid || '<node-uuid>';
    } else if (prop.enum && prop.enum.length > 0) {
      out[k] = prop.enum[0];
    } else if (prop.type === 'integer' || prop.type === 'number') {
      out[k] = prop.minimum ?? 1;
    } else if (prop.type === 'boolean') {
      out[k] = true;
    } else if (prop.type === 'array') {
      out[k] = [];
    } else {
      out[k] = `<${k}>`;
    }
  }
  if (tool.mutating) {
    out['dry_run'] = true;
  }
  return out;
}

export function AiControlPage() {
  const [tab, setTab] = useState<AiTab>('tools');
  const [toolFilter, setToolFilter] = useState<ToolCategoryFilter>('all');
  const [toolSearch, setToolSearch] = useState('');
  const [expandedTools, setExpandedTools] = useState<Record<string, boolean>>({
    list_servers: true,
  });
  const [clientGuide, setClientGuide] = useState<ClientGuideTab>('cursor');

  const [actorFilter, setActorFilter] = useState<string>('all');
  const [createOpen, setCreateOpen] = useState(false);
  const [tokenName, setTokenName] = useState('');
  const [tokenScope, setTokenScope] = useState<CreateTokenRequest['scope']>('ai:read');
  const [oneTimeSecret, setOneTimeSecret] = useState<string | null>(null);

  // Real MCP dry_run runner state
  const [selectedToolName, setSelectedToolName] = useState<string>('upsert_inbound');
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
  const activeTokensCount = tokens.filter((t) => !t.revoked_at).length;
  const auditEntries = auditQuery.data?.items ?? [];
  const mcpTools = useMemo(() => aiToolsQuery.data ?? [], [aiToolsQuery.data]);
  const firstServerUuid = serversQuery.data?.[0]?.uuid ?? '';

  const readToolsCount = useMemo(() => mcpTools.filter((t) => !t.mutating).length, [mcpTools]);
  const writeToolsCount = useMemo(() => mcpTools.filter((t) => t.mutating).length, [mcpTools]);

  const filteredTools = useMemo(() => {
    const q = toolSearch.trim().toLowerCase();
    return mcpTools.filter((t) => {
      if (toolFilter === 'read' && t.mutating) return false;
      if (toolFilter === 'write' && !t.mutating) return false;
      if (!q) return true;
      const inputKeys = Object.keys(t.inputSchema?.properties ?? {}).join(' ');
      const outputKeys = Object.keys(t.outputSchema?.properties ?? {}).join(' ');
      const haystack = `${t.name} ${t.description} ${t.required_scope} ${inputKeys} ${outputKeys}`.toLowerCase();
      return haystack.includes(q);
    });
  }, [mcpTools, toolFilter, toolSearch]);

  const selectedToolObj = useMemo(
    () => mcpTools.find((t) => t.name === selectedToolName) ?? mcpTools[0],
    [mcpTools, selectedToolName],
  );

  const defaultArgsText = useMemo(
    () => JSON.stringify(buildDefaultArgsForTool(selectedToolObj, firstServerUuid), null, 2),
    [selectedToolObj, firstServerUuid],
  );

  const effectiveArgsText = customArgsText ?? defaultArgsText;

  const allFilteredExpanded =
    filteredTools.length > 0 && filteredTools.every((t) => Boolean(expandedTools[t.name]));

  const toggleToolExpand = (name: string) => {
    setExpandedTools((prev) => ({ ...prev, [name]: !prev[name] }));
  };

  const toggleExpandAllFiltered = () => {
    const nextState = !allFilteredExpanded;
    setExpandedTools((prev) => {
      const next = { ...prev };
      for (const t of filteredTools) {
        next[t.name] = nextState;
      }
      return next;
    });
  };

  const jumpToPlayground = (toolName: string) => {
    setSelectedToolName(toolName);
    setCustomArgsText(null);
    setMcpResult(null);
    setTab('connect');
  };

  const handleCopy = async (text: string, key: string, label: string, inSecretModal = false) => {
    const ok = await copyText(text);
    if (ok) {
      setErrorState(null);
      setSecretCopyErr(null);
      setNotice(`已复制 ${label}`);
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
    if (!selectedToolObj) return;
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

    if (selectedToolObj.mutating) {
      parsedArgs['dry_run'] = true;
    }

    const t0 = performance.now();
    try {
      const response = await mcpCallMutation.mutateAsync({
        name: selectedToolObj.name,
        arguments: parsedArgs,
      });
      const latencyMs = Math.max(1, Math.round(performance.now() - t0));
      setMcpResult({
        tool: selectedToolObj.name,
        latencyMs,
        executedAt: new Date().toISOString(),
        response,
      });
      if (response.error) {
        setErrorState(new Error(`MCP 返回错误 (${response.error.code}): ${response.error.message}`));
      } else if (response.result?.isError) {
        setNotice(
          `已执行 ${selectedToolObj.name}（${latencyMs} ms，服务端返回参数/校验提示详情）`,
        );
      } else {
        setNotice(
          `已通过 POST /api/v1/ai/mcp 完成 ${selectedToolObj.name}${selectedToolObj.mutating ? ' (dry_run: true 零落库)' : ''} 调用（${latencyMs} ms）`,
        );
      }
    } catch (err) {
      setErrorState(err);
    }
  };

  const panelOrigin = window.location.origin;
  const mcpEndpoint = `${panelOrigin}/api/v1/ai/mcp`;

  const cursorMcpSnippet = JSON.stringify(
    {
      mcpServers: {
        'lite-plus-next': {
          url: mcpEndpoint,
          headers: {
            Authorization: 'Bearer <替换为你的_API_TOKEN>',
          },
        },
      },
    },
    null,
    2,
  );

  const claudeCodeSnippet = `# 1. 一键注册 Streamable HTTP MCP Server（推荐 ai:read 或 ai:operate 令牌）
claude mcp add --transport http lite-plus-next "${mcpEndpoint}" \\
  --header "Authorization: Bearer <替换为你的_API_TOKEN>"

# 2. 查看已加载的工具列表
claude mcp list`;

  const sseRemoteSnippet = `{
  "mcpServers": {
    "lite-plus-next": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "${mcpEndpoint}",
        "--header",
        "Authorization: Bearer <替换为你的_API_TOKEN>"
      ]
    }
  }
}

# 说明：
# 1. 同时支持 Streamable HTTP (POST /api/v1/ai/mcp) 与 SSE (GET /api/v1/ai/mcp)
# 2. 若面板使用自签 HTTPS 证书，请为面板绑定受信任域名证书，或在客户端设置 NODE_EXTRA_CA_CERTS`;

  const cliSnippet = `export LITE_PANEL_URL="${panelOrigin}"
export LITE_API_TOKEN="<替换为你的_API_TOKEN>"
# 若面板使用自签 HTTPS 证书，推荐指定 CA 证书（或临时加 --insecure-tls）：
# export LITE_CA_CERT="/path/to/panel.crt"

# 只读诊断
lite-ctl servers list --json
lite-ctl outbounds probe --id <outbound-id> --json

# 变更前 dry_run 预演（零落库、零推送）
lite-ctl inbounds upsert --node <uuid> --name "新入站" --protocol anytls --port 443 --dry-run --json`;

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
          name: selectedToolObj?.name ?? selectedToolName,
          arguments: parsed,
        },
      },
      null,
      2,
    );
  }, [selectedToolObj, selectedToolName, effectiveArgsText]);

  const activeClientSnippet =
    clientGuide === 'cursor'
      ? cursorMcpSnippet
      : clientGuide === 'claude_code'
        ? claudeCodeSnippet
        : clientGuide === 'sse'
          ? sseRemoteSnippet
          : cliSnippet;

  const activeClientLabel =
    clientGuide === 'cursor'
      ? 'Cursor / Antigravity 配置'
      : clientGuide === 'claude_code'
        ? 'Claude Code 命令'
        : clientGuide === 'sse'
          ? 'Claude Desktop / mcp-remote 配置'
          : 'lite-ctl CLI 命令';

  return (
    <section className="space-y-4 text-xs">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold flex items-center gap-1.5 text-foreground">
              <Sparkles className="h-4 w-4 text-primary shrink-0" />
              <span>AI 控制与 MCP 接入中心</span>
            </h2>
            <Pill variant="primary">MCP 2024-11-05</Pill>
            <Pill variant="muted">{mcpTools.length} 个高内聚工具</Pill>
          </div>
          <p className="text-xs text-muted-foreground mt-1 leading-relaxed">
            同一核心控制面同时提供 <code className="font-mono">Streamable HTTP / SSE MCP</code> 与{' '}
            <code className="font-mono">lite-ctl</code> CLI；全部写操作内置{' '}
            <code className="font-mono">dry_run</code> 预演、分级 Token 鉴权与全量审计
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Button
            variant="outline"
            size="sm"
            onClick={() => void handleCopy(mcpEndpoint, 'endpoint', 'MCP 端点地址')}
          >
            {copiedKey === 'endpoint' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            <span>复制 MCP 地址</span>
          </Button>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <Plus className="h-3.5 w-3.5" />
            <span>创建分级 Token</span>
          </Button>
        </div>
      </div>

      <PageTabs
        tabs={[
          { key: 'tools', label: 'MCP 工具文档', badge: String(mcpTools.length) },
          { key: 'connect', label: '接入指南与在线预演' },
          { key: 'tokens', label: '分级 API Token', badge: String(activeTokensCount) },
          { key: 'audit', label: '操作审计日志', badge: String(auditQuery.data?.total ?? 0) },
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

      {/* TAB 1: Interactive 17 MCP Tools Documentation (Description + Input + Output) */}
      {tab === 'tools' && (
        <div className="space-y-3.5">
          {/* Quick Endpoint & Filter Toolbar */}
          <Card className="p-3.5 sm:p-4 space-y-3">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <SegmentedTabs
                  value={toolFilter}
                  onValueChange={(v) => setToolFilter(v as ToolCategoryFilter)}
                  tabs={[
                    { key: 'all', label: `全部工具 (${mcpTools.length})` },
                    { key: 'read', label: `只读诊断 (${readToolsCount})` },
                    { key: 'write', label: `变更编排 (${writeToolsCount})` },
                  ]}
                />
                <Button variant="ghost" size="xs" onClick={toggleExpandAllFiltered}>
                  {allFilteredExpanded ? '全部收起' : '全部展开'}
                </Button>
              </div>
              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                <div className="relative sm:w-64">
                  <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <Input
                    value={toolSearch}
                    onChange={(e) => setToolSearch(e.target.value)}
                    placeholder="搜索工具名、说明或参数字段..."
                    className="pl-8"
                  />
                </div>
                <Button variant="outline" size="sm" onClick={() => setTab('connect')}>
                  <Plug className="h-3.5 w-3.5" />
                  <span>查看接入指南</span>
                </Button>
              </div>
            </div>
          </Card>

          {aiToolsQuery.isLoading ? (
            <LoadingBar text="正在加载 MCP 工具清单与参数定义..." />
          ) : filteredTools.length === 0 ? (
            <EmptyState title="没有匹配的 MCP 工具" description="请尝试清除搜索词或切换分类筛选" />
          ) : (
            <div className="space-y-2.5">
              {filteredTools.map((tool) => {
                const isExpanded = Boolean(expandedTools[tool.name]);
                const inputRows = getSchemaRows(tool.inputSchema);
                const outputRows = getSchemaRows(tool.outputSchema);
                const requiredCount = inputRows.filter((r) => r.required).length;

                return (
                  <Card key={tool.name} className="overflow-hidden transition-colors">
                    {/* Clickable Summary Header */}
                    <div
                      onClick={() => toggleToolExpand(tool.name)}
                      className="px-4 py-3.5 cursor-pointer hover:bg-muted/30 transition-colors flex flex-col sm:flex-row sm:items-start justify-between gap-2.5"
                    >
                      <div className="flex items-start gap-2.5 min-w-0 flex-1">
                        <span className="mt-0.5 text-muted-foreground shrink-0">
                          {isExpanded ? (
                            <ChevronDown className="h-4 w-4" />
                          ) : (
                            <ChevronRight className="h-4 w-4" />
                          )}
                        </span>
                        <div className="min-w-0 space-y-1.5 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <code className="font-mono font-semibold text-[13px] text-foreground">
                              {tool.name}
                            </code>
                            <Pill variant={tool.mutating ? 'warning' : 'success'}>
                              {tool.mutating ? '变更 · 支持 dry_run' : '只读诊断'}
                            </Pill>
                            <Pill variant={tool.required_scope === 'ai:read' ? 'muted' : 'primary'}>
                              {tool.required_scope}
                            </Pill>
                            <span className="text-[11px] text-muted-foreground tabular-nums">
                              入参 {inputRows.length}
                              {requiredCount > 0 ? `（必填 ${requiredCount}）` : ''} · 出参{' '}
                              {outputRows.length}
                            </span>
                          </div>
                          <p className="text-xs text-muted-foreground leading-relaxed">
                            {tool.description}
                          </p>
                        </div>
                      </div>

                      <div
                        className="flex items-center gap-1.5 shrink-0 pl-6 sm:pl-0"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <Button
                          variant="outline"
                          size="xs"
                          onClick={() => jumpToPlayground(tool.name)}
                        >
                          <Play className="h-3 w-3" />
                          <span>在线预演</span>
                        </Button>
                      </div>
                    </div>

                    {/* Expanded Input & Output Tables */}
                    {isExpanded && (
                      <div className="border-t border-border bg-muted/15 p-4 space-y-3.5">
                        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                          {/* Input Schema Table */}
                          <div className="rounded-xl border border-border bg-card overflow-hidden">
                            <div className="px-3.5 py-2.5 border-b border-border bg-muted/35 flex items-center justify-between gap-2">
                              <span className="font-semibold text-foreground">
                                入参定义（Input）
                              </span>
                              <span className="text-[11px] text-muted-foreground tabular-nums">
                                共 {inputRows.length} 个字段
                              </span>
                            </div>
                            {inputRows.length === 0 ? (
                              <div className="p-4 text-center text-muted-foreground">
                                无需入参（传空对象 <code className="font-mono">{'{}'}</code> 即可）
                              </div>
                            ) : (
                              <div className="overflow-x-auto">
                                <Table>
                                  <TableHeader>
                                    <TableRow className="hover:bg-transparent">
                                      <TableHead className="px-3">字段名</TableHead>
                                      <TableHead className="px-3">类型 / 约束</TableHead>
                                      <TableHead className="px-3">说明</TableHead>
                                    </TableRow>
                                  </TableHeader>
                                  <TableBody>
                                    {inputRows.map((row) => (
                                      <TableRow key={row.name}>
                                        <TableCell className="px-3 font-mono whitespace-nowrap">
                                          <span className="font-medium text-foreground">
                                            {row.name}
                                          </span>
                                          {row.required && (
                                            <span className="ml-1 text-[10px] font-sans font-semibold text-destructive">
                                              *必填
                                            </span>
                                          )}
                                        </TableCell>
                                        <TableCell className="px-3 font-mono text-[11px] text-primary break-words">
                                          {row.typeText}
                                        </TableCell>
                                        <TableCell className="px-3 text-[11px] text-muted-foreground leading-relaxed">
                                          {row.description}
                                        </TableCell>
                                      </TableRow>
                                    ))}
                                  </TableBody>
                                </Table>
                              </div>
                            )}
                          </div>

                          {/* Output Schema Table */}
                          <div className="rounded-xl border border-border bg-card overflow-hidden">
                            <div className="px-3.5 py-2.5 border-b border-border bg-muted/35 flex items-center justify-between gap-2">
                              <span className="font-semibold text-foreground">
                                出参结构（Output / structuredContent）
                              </span>
                              <span className="text-[11px] text-muted-foreground tabular-nums">
                                共 {outputRows.length} 个字段
                              </span>
                            </div>
                            {outputRows.length === 0 ? (
                              <div className="p-4 text-center text-muted-foreground">
                                返回标准 JSON 对象（详见在线预演实际输出）
                              </div>
                            ) : (
                              <div className="overflow-x-auto">
                                <Table>
                                  <TableHeader>
                                    <TableRow className="hover:bg-transparent">
                                      <TableHead className="px-3">返回字段</TableHead>
                                      <TableHead className="px-3">类型</TableHead>
                                      <TableHead className="px-3">说明</TableHead>
                                    </TableRow>
                                  </TableHeader>
                                  <TableBody>
                                    {outputRows.map((row) => (
                                      <TableRow key={row.name}>
                                        <TableCell className="px-3 font-mono font-medium text-foreground whitespace-nowrap">
                                          {row.name}
                                        </TableCell>
                                        <TableCell className="px-3 font-mono text-[11px] text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
                                          {row.typeText}
                                        </TableCell>
                                        <TableCell className="px-3 text-[11px] text-muted-foreground leading-relaxed">
                                          {row.description}
                                        </TableCell>
                                      </TableRow>
                                    ))}
                                  </TableBody>
                                </Table>
                              </div>
                            )}
                          </div>
                        </div>

                        <details className="text-[11px] text-muted-foreground">
                          <summary className="cursor-pointer hover:text-foreground inline-flex items-center gap-1">
                            <BookOpen className="h-3 w-3" />
                            <span>查看原始 JSON Schema（inputSchema / outputSchema）</span>
                          </summary>
                          <div className="mt-2 grid grid-cols-1 xl:grid-cols-2 gap-3">
                            <pre className="p-3 rounded-lg bg-card border border-border overflow-x-auto font-mono text-[11px] text-[var(--code-foreground)] leading-relaxed">
                              {JSON.stringify(tool.inputSchema ?? {}, null, 2)}
                            </pre>
                            <pre className="p-3 rounded-lg bg-card border border-border overflow-x-auto font-mono text-[11px] text-[var(--code-foreground)] leading-relaxed">
                              {JSON.stringify(tool.outputSchema ?? {}, null, 2)}
                            </pre>
                          </div>
                        </details>
                      </div>
                    )}
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: Integration Guide (3-step + multi-client snippets) & Live MCP Playground */}
      {tab === 'connect' && (
        <div className="space-y-4">
          {/* 3-Step Quick Onboarding */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {[
              {
                step: 'STEP 1',
                title: '签发最小权限 Token',
                desc: '在「分级 API Token」页签创建令牌：仅巡检排障选 ai:read，需要 AI 自动建入站/写路由选 ai:operate（绝不开放删机与改 2FA）。',
              },
              {
                step: 'STEP 2',
                title: '写入 AI 客户端 MCP 配置',
                desc: `将下方 MCP 端点（${mcpEndpoint}）与 Bearer Token 填入 Cursor、Claude Code、Antigravity 或 Claude Desktop。`,
              },
              {
                step: 'STEP 3',
                title: '先 dry_run 预演再正式下发',
                desc: '所有写工具支持 dry_run: true 校验冲突与影响范围；每次 AI 调用均以 actor=ai 写入操作审计日志，可随时吊销 Token。',
              },
            ].map((item) => (
              <Card key={item.step} className="p-4 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Pill variant="primary">{item.step}</Pill>
                </div>
                <div className="font-semibold text-foreground pt-0.5">{item.title}</div>
                <p className="text-[11px] text-muted-foreground leading-relaxed">{item.desc}</p>
              </Card>
            ))}
          </div>

          {/* Multi-Client Integration Snippets */}
          <Card className="overflow-hidden">
            <div className="px-4 py-3.5 border-b border-border flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <span className="w-8 h-8 rounded-lg pill-primary inline-flex items-center justify-center shrink-0">
                  <Plug className="h-4 w-4" />
                </span>
                <div className="min-w-0">
                  <div className="font-semibold text-foreground">客户端快速接入配置</div>
                  <div className="text-[11px] text-muted-foreground">
                    端点：<code className="font-mono text-foreground">{mcpEndpoint}</code>（支持
                    Streamable HTTP POST 与 SSE GET）
                  </div>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <SegmentedTabs
                  value={clientGuide}
                  onValueChange={(v) => setClientGuide(v as ClientGuideTab)}
                  tabs={[
                    { key: 'cursor', label: 'Cursor / Antigravity' },
                    { key: 'claude_code', label: 'Claude Code' },
                    { key: 'sse', label: 'Claude Desktop / SSE' },
                    { key: 'cli', label: 'lite-ctl CLI' },
                  ]}
                />
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void handleCopy(activeClientSnippet, clientGuide, activeClientLabel)}
                >
                  {copiedKey === clientGuide ? (
                    <Check className="h-3.5 w-3.5" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  <span>{copiedKey === clientGuide ? '已复制' : '复制配置'}</span>
                </Button>
              </div>
            </div>
            <div className="p-4 space-y-2.5">
              <pre className="p-3.5 rounded-xl bg-muted/45 border border-border font-mono text-[11px] text-[var(--code-foreground)] overflow-x-auto max-w-full leading-relaxed">
                {activeClientSnippet}
              </pre>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                <span>
                  提示：如果面板尚未绑定受信任 HTTPS 域名证书（使用自签证书），建议先在「伪装站与证书」签发证书，或在本地终端/客户端信任该 CA。
                </span>
                <Button variant="link" size="xs" className="h-auto p-0" onClick={() => setCreateOpen(true)}>
                  还没有 Token？立即创建 →
                </Button>
              </div>
            </div>
          </Card>

          {/* Live MCP Playground (All 17 tools) */}
          <Card className="p-4 sm:p-5 space-y-3.5">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="min-w-0">
                <h3 className="text-sm font-semibold flex items-center gap-1.5 text-foreground">
                  <Terminal className="h-4 w-4 text-primary shrink-0" />
                  <span>在线 MCP 实时预演测试器（支持全部 {mcpTools.length} 个工具）</span>
                </h3>
                <p className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
                  直接向主控真实 <code className="font-mono">POST /api/v1/ai/mcp</code> 发送 JSON-RPC{' '}
                  <code className="font-mono">tools/call</code>；变更类工具自动强制注入{' '}
                  <code className="font-mono">dry_run: true</code>（零落库、零推送）
                </p>
              </div>
              <div className="flex flex-col sm:flex-row sm:items-center gap-2 w-full lg:w-auto">
                <AppSelect
                  value={selectedToolObj?.name ?? selectedToolName}
                  onValueChange={(next) => {
                    setSelectedToolName(next);
                    setCustomArgsText(null);
                  }}
                  ariaLabel="选择 MCP 预演工具"
                  className="w-full sm:w-72 font-mono"
                  options={mcpTools.map((t) => ({
                    value: t.name,
                    label: `${t.name} (${t.mutating ? 'dry_run' : '只读'})`,
                  }))}
                />
                <Button
                  disabled={mcpCallMutation.isPending || !selectedToolObj}
                  onClick={() => void handleRunRealMcpDryRun()}
                  className="w-full sm:w-auto shrink-0"
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{mcpCallMutation.isPending ? '正在调用 MCP...' : '运行真实预演'}</span>
                </Button>
              </div>
            </div>

            {selectedToolObj && (
              <div className="rounded-xl bg-muted/35 border border-border/80 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <span className="text-muted-foreground leading-relaxed">
                  <strong className="text-foreground font-mono mr-1.5">
                    {selectedToolObj.name}
                  </strong>
                  {selectedToolObj.description}
                </span>
                <div className="flex items-center gap-1.5 shrink-0">
                  <Pill variant={selectedToolObj.mutating ? 'warning' : 'success'}>
                    {selectedToolObj.mutating ? '强制 dry_run' : '只读'}
                  </Pill>
                  <Pill variant="primary">{selectedToolObj.required_scope}</Pill>
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
              <div className="space-y-1.5 min-w-0">
                <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                  <span>
                    请求入参 <code className="font-mono">arguments</code>（可编辑 JSON）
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
                  rows={11}
                  value={effectiveArgsText}
                  onChange={(e) => setCustomArgsText(e.target.value)}
                  spellCheck={false}
                  className="p-3 bg-muted/45 font-mono text-[11px] text-[var(--code-foreground)] leading-relaxed"
                />
                <details className="text-[11px] text-muted-foreground">
                  <summary className="cursor-pointer hover:text-foreground">
                    查看完整 JSON-RPC 2.0 请求报文
                  </summary>
                  <pre className="mt-1.5 p-3 rounded-lg bg-muted/45 border border-border overflow-x-auto max-w-full font-mono text-[11px] text-[var(--code-foreground)] leading-relaxed">
                    {mcpRequestPreview}
                  </pre>
                </details>
              </div>

              <div className="space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-1.5 text-[11px] text-muted-foreground">
                  <span>后端真实返回（structuredContent）</span>
                  {mcpResult && (
                    <span className="tabular-nums">
                      {mcpResult.tool} · {mcpResult.latencyMs} ms ·{' '}
                      {formatDateTime(mcpResult.executedAt).slice(11, 19)}
                    </span>
                  )}
                </div>
                <pre className="p-3 rounded-lg bg-muted/45 border border-border overflow-x-auto overflow-y-auto max-w-full h-[238px] font-mono text-[11px] text-[var(--code-foreground)] leading-relaxed">
                  {mcpCallMutation.isPending
                    ? '// 正在向 POST /api/v1/ai/mcp 发送真实 JSON-RPC tools/call 请求...'
                    : mcpResult
                      ? JSON.stringify(
                          mcpResult.response.result?.structuredContent ?? mcpResult.response,
                          null,
                          2,
                        )
                      : '// 点击右上角「运行真实预演」查看后端实时校验与返回结构'}
                </pre>
              </div>
            </div>
          </Card>
        </div>
      )}

      {/* TAB 3: Scoped API Tokens */}
      {tab === 'tokens' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 sm:gap-3">
            {(
              [
                ['ai:read', '只读查询 / 测速 / 路由测试 / 审计日志', 'success'],
                ['ai:operate', '增改入站/出站/路由/用户授权；禁删机、禁改 2FA', 'primary'],
                ['ai:admin', '显式高权 AI 操作（仍受会话级操作保护）', 'warning'],
                ['site:api', '只读/安全自动化，强禁安全/Token/防火墙变更', 'muted'],
              ] as const
            ).map(([sc, desc, variant]) => (
              <Card key={sc} className="p-3.5 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <Pill variant={variant}>{sc}</Pill>
                  <ShieldCheck className="h-3.5 w-3.5 text-muted-foreground/60" />
                </div>
                <div className="text-[11px] text-muted-foreground pt-1 leading-relaxed">{desc}</div>
              </Card>
            ))}
          </div>

          {tokensQuery.isLoading ? (
            <LoadingBar text="正在加载 API Token..." />
          ) : tokens.length === 0 ? (
            <EmptyState
              title="暂无 API Token"
              description="点击右上角「创建分级 Token」签发供 MCP 客户端或 lite-ctl CLI 使用的令牌"
            />
          ) : (
            <>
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
        </div>
      )}

      {/* TAB 4: Structured Audit Log Viewer */}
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
              <Card className="hidden md:block overflow-hidden">
                <Table className="min-w-[760px]">
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="px-4">时间</TableHead>
                      <TableHead>主体</TableHead>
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

      {/* Create Scoped Token Modal */}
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
              <KeyRound className="h-3.5 w-3.5" />
              <span>创建 Token</span>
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

      {/* One-Time Copy Secret Modal */}
      <Modal
        open={Boolean(oneTimeSecret)}
        size="sm"
        title="请立即保存明文 Token（仅展示一次）"
        subtitle="关闭本弹窗后无法再次查看明文，若遗失请吊销并重新签发"
        onClose={() => setOneTimeSecret(null)}
        footer={<Button onClick={() => setOneTimeSecret(null)}>我已妥善保存</Button>}
      >
        <div className="space-y-3">
          <div className="p-3 rounded-xl bg-muted/45 border border-border font-mono break-all select-all text-[var(--code-foreground)]">
            {oneTimeSecret}
          </div>
          {secretCopyErr && <div className="text-[11px] text-[var(--error)]">{secretCopyErr}</div>}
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
