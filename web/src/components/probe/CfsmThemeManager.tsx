import {
  Check,
  Download,
  ExternalLink,
  Link2,
  Palette,
  RefreshCw,
  Search,
  Settings2,
  Star,
  Store,
  Trash2,
  Upload,
} from 'lucide-react';
import { useMemo, useRef, useState } from 'react';
import {
  useActivateProbeThemeMutation,
  useDeleteProbeThemeMutation,
  useInstallProbeThemeUrlMutation,
  useProbeThemeMarket,
  useProbeThemes,
  useSaveProbeThemeSettingsMutation,
  useSetProbeThemeMarketSourceMutation,
  useUploadProbeThemeMutation,
} from '@/api/endpoints';
import type { CFSMMarketTheme, InstalledProbeTheme } from '@/api/types';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { confirmAction } from '@/components/ui/confirm-dialog';
import { FeedbackBanner, LoadingBar } from '@/components/ui/Feedback';
import { Input, Label, Textarea } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { Pill } from '@/components/ui/Pill';
import { SegmentedTabs } from '@/components/ui/tabs';

export function CfsmThemeManager() {
  const themesQuery = useProbeThemes();
  const marketQuery = useProbeThemeMarket(true);
  const setMarketSourceMutation = useSetProbeThemeMarketSourceMutation();
  const installUrlMutation = useInstallProbeThemeUrlMutation();
  const uploadMutation = useUploadProbeThemeMutation();
  const activateMutation = useActivateProbeThemeMutation();
  const saveSettingsMutation = useSaveProbeThemeSettingsMutation();
  const deleteMutation = useDeleteProbeThemeMutation();

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [subTab, setSubTab] = useState<'installed' | 'market' | 'custom'>('installed');
  const [search, setSearch] = useState('');
  const [marketUrlInput, setMarketUrlInput] = useState('');
  const [installUrl, setInstallUrl] = useState('');
  const [activateOnInstall, setActivateOnInstall] = useState(true);
  const [installingId, setInstallingId] = useState<string | null>(null);

  const [optionsModalOpen, setOptionsModalOpen] = useState(false);
  const [optionsJsonText, setOptionsJsonText] = useState('{}');
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [previewKey, setPreviewKey] = useState(0);

  const installedThemes = useMemo(() => themesQuery.data?.themes ?? [], [themesQuery.data]);
  const installedMap = useMemo(() => {
    const m = new Map<string, InstalledProbeTheme>();
    for (const t of installedThemes) m.set(t.short.toLowerCase(), t);
    return m;
  }, [installedThemes]);

  const activeTheme = themesQuery.data?.active_theme ?? 'luminaplus';
  const currentMarketUrl =
    marketUrlInput || themesQuery.data?.market_url || marketQuery.data?.source_url || '';

  const filteredMarket = useMemo(() => {
    const list = marketQuery.data?.themes ?? [];
    const q = search.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (t) =>
        t.title.toLowerCase().includes(q) ||
        t.id.toLowerCase().includes(q) ||
        t.author.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        (t.tags ?? []).some((tag) => tag.toLowerCase().includes(q)),
    );
  }, [marketQuery.data, search]);

  const handleSaveMarketSource = async () => {
    setError(null);
    setFeedback(null);
    try {
      const res = await setMarketSourceMutation.mutateAsync(marketUrlInput.trim());
      setMarketUrlInput(res.market_url);
      setFeedback(`已更新 CFSM 主题商店源：${res.market_url}`);
    } catch (e) {
      setError(e);
    }
  };

  const handleInstallMarketTheme = async (theme: CFSMMarketTheme) => {
    setError(null);
    setFeedback(null);
    setInstallingId(theme.id);
    try {
      const res = await installUrlMutation.mutateAsync({
        url: theme.tree_url || theme.url,
        id: theme.id,
        title: theme.title || theme.name,
        description: theme.description,
        author: theme.author,
        branch: theme.branch,
        cover: theme.cover,
        tags: theme.tags,
        activate: true,
      });
      setPreviewKey((k) => k + 1);
      setFeedback(`已安装并启用 CFSM 主题「${res.name}」，并已触发 Cloudflare KV 同步`);
    } catch (e) {
      setError(e);
    } finally {
      setInstallingId(null);
    }
  };

  const handleInstallCustomUrl = async () => {
    if (!installUrl.trim()) return;
    setError(null);
    setFeedback(null);
    try {
      const res = await installUrlMutation.mutateAsync({
        url: installUrl.trim(),
        activate: activateOnInstall,
      });
      setInstallUrl('');
      setPreviewKey((k) => k + 1);
      setFeedback(
        `已安装 CFSM 主题「${res.name}」${res.active ? ' 并立即启用（已同步 CF KV）' : ''}`,
      );
    } catch (e) {
      setError(e);
    }
  };

  const handleUploadZip = async (file: File) => {
    setError(null);
    setFeedback(null);
    try {
      const res = await uploadMutation.mutateAsync({ file, activate: activateOnInstall });
      setPreviewKey((k) => k + 1);
      setFeedback(`已上传安装 CFSM 主题「${res.name}」${res.active ? ' 并启用' : ''}`);
    } catch (e) {
      setError(e);
    }
  };

  const handleActivate = async (short: string) => {
    setError(null);
    setFeedback(null);
    try {
      await activateMutation.mutateAsync(short);
      setPreviewKey((k) => k + 1);
      setFeedback(`已切换探针主题为「${short}」，并已触发 Cloudflare KV 同步`);
    } catch (e) {
      setError(e);
    }
  };

  const handleDelete = async (theme: InstalledProbeTheme) => {
    const ok = await confirmAction({
      title: '卸载 CFSM 主题',
      description: `确认删除主题「${theme.name}」（${theme.short}）？若当前正在使用，将自动切回内置 LuminaPlus 主题。`,
      confirmText: '确认删除',
      destructive: true,
    });
    if (!ok) return;
    setError(null);
    setFeedback(null);
    try {
      await deleteMutation.mutateAsync(theme.short);
      setPreviewKey((k) => k + 1);
      setFeedback(`已卸载主题「${theme.name}」`);
    } catch (e) {
      setError(e);
    }
  };

  const openOptionsModal = () => {
    setOptionsJsonText(JSON.stringify(themesQuery.data?.theme_options ?? {}, null, 2));
    setOptionsModalOpen(true);
  };

  const handleSaveThemeOptions = async () => {
    setError(null);
    setFeedback(null);
    try {
      const parsed = JSON.parse(optionsJsonText || '{}') as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('theme_options 必须是 JSON 对象，例如 {"desktopNodeViewMode":"compact"}');
      }
      await saveSettingsMutation.mutateAsync({
        short: activeTheme,
        settings: parsed as Record<string, unknown>,
      });
      setOptionsModalOpen(false);
      setPreviewKey((k) => k + 1);
      setFeedback('已保存 CFSM theme_options 并同步至 Cloudflare KV');
    } catch (e) {
      setError(e);
    }
  };

  return (
    <div className="space-y-4">
      <FeedbackBanner error={error} success={feedback} />

      <Card className="p-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Palette className="h-4 w-4 text-primary" />
              <span>CF-Server-Monitor (CFSM) 主题中心</span>
              <Pill variant="primary">当前启用：{activeTheme}</Pill>
            </div>
            <p className="text-xs text-muted-foreground">
              原生兼容 <code className="font-mono">huilang-me/CF-Server-Monitor</code> 协议（
              <code className="font-mono">/api/config</code>、<code className="font-mono">/api/servers</code>、
              <code className="font-mono">/api/server</code>、<code className="font-mono">/api/history/all</code>、
              <code className="font-mono">/api/ws</code>），内置 <strong>LuminaPlus</strong> 主题并支持 CFSM 主题商店实时切换与 Cloudflare KV 自动同步。
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0 flex-wrap">
            <Button variant="outline" size="sm" onClick={openOptionsModal}>
              <Settings2 className="h-3.5 w-3.5" />
              <span>theme_options</span>
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => window.open('/', '_blank', 'noopener,noreferrer')}
            >
              <ExternalLink className="h-3.5 w-3.5" />
              <span>打开探针首页</span>
            </Button>
          </div>
        </div>

        <div className="mt-4 pt-3 border-t flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <SegmentedTabs
            value={subTab}
            onValueChange={(v) => setSubTab(v as 'installed' | 'market' | 'custom')}
            tabs={[
              { value: 'installed', label: `已安装主题 (${installedThemes.length})` },
              { value: 'market', label: `CFSM 主题商店 (${marketQuery.data?.themes.length ?? 0})` },
              { value: 'custom', label: 'GitHub 链接 / ZIP 安装' },
            ]}
          />
          {subTab === 'market' && (
            <div className="relative w-full sm:w-64">
              <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索 CFSM 主题名称/作者..."
                className="pl-8 h-8 text-xs"
              />
            </div>
          )}
        </div>
      </Card>

      {/* TAB 1: Installed Themes */}
      {subTab === 'installed' && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {themesQuery.isLoading ? (
            <div className="col-span-full">
              <LoadingBar text="正在加载已安装的 CFSM 主题..." />
            </div>
          ) : (
            installedThemes.map((t) => (
              <Card
                key={t.short}
                className={`p-4 flex flex-col justify-between gap-3 ${
                  t.active ? 'border-primary/60 ring-1 ring-primary/20' : ''
                }`}
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold text-sm truncate">{t.name}</span>
                        {t.builtin && <Pill variant="primary">原生内置</Pill>}
                        {t.active && <Pill variant="success">使用中</Pill>}
                      </div>
                      <div className="text-[11px] text-muted-foreground font-mono mt-0.5">
                        {t.short}
                        {t.version ? ` · v${t.version}` : ''}
                        {t.author ? ` · by ${t.author}` : ''}
                      </div>
                    </div>
                  </div>
                  <p className="text-xs text-muted-foreground leading-relaxed line-clamp-3">
                    {t.description || 'CF-Server-Monitor 兼容主题'}
                  </p>
                  {t.tags && t.tags.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {t.tags.map((tag) => (
                        <Pill key={tag} variant="muted">
                          {tag}
                        </Pill>
                      ))}
                    </div>
                  )}
                </div>

                <div className="flex items-center justify-between gap-2 pt-2 border-t">
                  <div className="flex items-center gap-1.5">
                    {t.active ? (
                      <Button size="sm" variant="secondary" disabled className="h-7 text-xs">
                        <Check className="h-3.5 w-3.5" />
                        <span>已启用</span>
                      </Button>
                    ) : (
                      <Button
                        size="sm"
                        className="h-7 text-xs"
                        disabled={activateMutation.isPending}
                        onClick={() => void handleActivate(t.short)}
                      >
                        <span>启用主题</span>
                      </Button>
                    )}
                    {t.url && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 px-2 text-xs"
                        onClick={() => window.open(t.url, '_blank', 'noopener,noreferrer')}
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </Button>
                    )}
                  </div>
                  {!t.builtin && (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs text-destructive hover:text-destructive"
                      disabled={deleteMutation.isPending}
                      onClick={() => void handleDelete(t)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  )}
                </div>
              </Card>
            ))
          )}
        </div>
      )}

      {/* TAB 2: Official CFSM Theme Store */}
      {subTab === 'market' && (
        <div className="space-y-3">
          <Card className="p-3.5">
            <div className="flex flex-col sm:flex-row sm:items-end gap-2">
              <div className="flex-1 space-y-1">
                <Label className="text-xs">CFSM 主题商店源（themes.json）</Label>
                <Input
                  value={currentMarketUrl}
                  onChange={(e) => setMarketUrlInput(e.target.value)}
                  placeholder="https://raw.githubusercontent.com/huilang-me/CFSM-Theme-Store/refs/heads/main/themes.json"
                  className="h-8 text-xs font-mono"
                />
              </div>
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  className="h-8 text-xs"
                  disabled={setMarketSourceMutation.isPending}
                  onClick={() => void handleSaveMarketSource()}
                >
                  保存源
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-8 text-xs"
                  onClick={() => void marketQuery.refetch()}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${marketQuery.isFetching ? 'animate-spin' : ''}`} />
                  <span>刷新</span>
                </Button>
              </div>
            </div>
          </Card>

          {marketQuery.isLoading ? (
            <LoadingBar text="正在拉取 CFSM 主题商店..." />
          ) : marketQuery.isError ? (
            <FeedbackBanner error={marketQuery.error} />
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {filteredMarket.map((t) => {
                const existing = installedMap.get(t.id.toLowerCase());
                const isBusy = installingId === t.id;
                return (
                  <Card key={t.id} className="overflow-hidden flex flex-col justify-between">
                    <div>
                      {t.cover ? (
                        <div className="aspect-[16/9] bg-muted/40 overflow-hidden border-b">
                          <img
                            src={t.cover}
                            alt={t.title}
                            loading="lazy"
                            className="w-full h-full object-cover"
                          />
                        </div>
                      ) : (
                        <div className="aspect-[16/9] bg-muted/40 border-b flex items-center justify-center text-muted-foreground">
                          <Store className="h-7 w-7 opacity-40" />
                        </div>
                      )}
                      <div className="p-4 space-y-2">
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <div className="font-semibold text-sm truncate flex items-center gap-2">
                              <span>{t.title}</span>
                              {existing?.active && <Pill variant="success">使用中</Pill>}
                              {existing && !existing.active && <Pill variant="primary">已安装</Pill>}
                            </div>
                            <div className="text-[11px] text-muted-foreground font-mono mt-0.5">
                              {t.author} · {t.branch}
                            </div>
                          </div>
                          {typeof t.stars === 'number' && t.stars > 0 && (
                            <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground shrink-0">
                              <Star className="h-3 w-3 text-amber-500" />
                              {t.stars}
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-muted-foreground line-clamp-3 leading-relaxed">
                          {t.description || 'CF-Server-Monitor 社区主题'}
                        </p>
                      </div>
                    </div>

                    <div className="px-4 py-2.5 border-t bg-muted/15 flex items-center justify-between gap-2">
                      {existing?.builtin ? (
                        <Button
                          size="sm"
                          variant={existing.active ? 'secondary' : 'default'}
                          disabled={existing.active || activateMutation.isPending}
                          className="h-7 text-xs"
                          onClick={() => void handleActivate(existing.short)}
                        >
                          {existing.active ? '内置使用中' : '切换为内置版'}
                        </Button>
                      ) : (
                        <Button
                          size="sm"
                          className="h-7 text-xs"
                          disabled={isBusy || installUrlMutation.isPending}
                          onClick={() => void handleInstallMarketTheme(t)}
                        >
                          <Download className="h-3.5 w-3.5" />
                          <span>{isBusy ? '安装中...' : existing ? '更新并启用' : '安装并启用'}</span>
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 px-2 text-xs"
                        onClick={() => window.open(t.tree_url || t.url, '_blank', 'noopener,noreferrer')}
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: Custom GitHub Tree URL or ZIP Upload */}
      {subTab === 'custom' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <Card className="p-4 space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Link2 className="h-4 w-4 text-primary" />
              <span>通过 GitHub 分支/Commit 链接安装</span>
            </div>
            <p className="text-xs text-muted-foreground">
              支持标准 CFSM 主题链接（例如{' '}
              <code className="font-mono">
                https://github.com/volcano-1025/CFSM-Theme-LuminaPlus/tree/6c9c78e314b887a9b9a1907017594c9c1f601a2c
              </code>
              ）或包含 <code className="font-mono">index.html + assets/</code> 的 ZIP 链接。
            </p>
            <div className="space-y-1.5">
              <Label className="text-xs">GitHub Tree URL 或 ZIP 链接</Label>
              <Input
                value={installUrl}
                onChange={(e) => setInstallUrl(e.target.value)}
                placeholder="https://github.com/owner/repo/tree/dist"
                className="text-xs font-mono"
              />
            </div>
            <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer">
              <Checkbox
                checked={activateOnInstall}
                onCheckedChange={(v) => setActivateOnInstall(v === true)}
              />
              <span>安装完成后立即启用并同步到 Cloudflare KV</span>
            </label>
            <Button
              size="sm"
              disabled={!installUrl.trim() || installUrlMutation.isPending}
              onClick={() => void handleInstallCustomUrl()}
            >
              <Download className="h-3.5 w-3.5" />
              <span>{installUrlMutation.isPending ? '正在拉取安装...' : '拉取并安装'}</span>
            </Button>
          </Card>

          <Card className="p-4 space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Upload className="h-4 w-4 text-primary" />
              <span>本地上传 CFSM 主题 ZIP</span>
            </div>
            <p className="text-xs text-muted-foreground">
              上传构建好的 CFSM 主题压缩包（包含 <code className="font-mono">index.html</code> 与{' '}
              <code className="font-mono">assets/</code> 目录，上限 50MB）。
            </p>
            <input
              ref={fileInputRef}
              type="file"
              accept=".zip"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleUploadZip(file);
                e.target.value = '';
              }}
            />
            <Button
              variant="outline"
              size="sm"
              disabled={uploadMutation.isPending}
              onClick={() => fileInputRef.current?.click()}
            >
              <Upload className="h-3.5 w-3.5" />
              <span>{uploadMutation.isPending ? '正在上传...' : '选择 .zip 主题包'}</span>
            </Button>
          </Card>
        </div>
      )}

      {/* Live Preview Iframe */}
      <Card className="overflow-hidden">
        <div className="px-4 py-2.5 border-b bg-muted/20 flex items-center justify-between gap-2">
          <div className="text-xs font-medium text-muted-foreground">
            实时探针预览（当前启用：<span className="font-mono text-foreground">{activeTheme}</span>）
          </div>
          <div className="flex items-center gap-2">
            <Button
              size="sm"
              variant="ghost"
              className="h-7 px-2 text-xs"
              onClick={() => setPreviewKey((k) => k + 1)}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>刷新预览</span>
            </Button>
            <Button
              size="sm"
              variant="ghost"
              className="h-7 px-2 text-xs"
              onClick={() => window.open('/', '_blank', 'noopener,noreferrer')}
            >
              <ExternalLink className="h-3.5 w-3.5" />
              <span>新窗口打开</span>
            </Button>
          </div>
        </div>
        <iframe
          key={previewKey}
          src="/"
          title={`CFSM Probe Preview: ${activeTheme}`}
          className="w-full h-[640px] border-0 bg-background"
        />
      </Card>

      {/* Theme Options JSON Modal */}
      <Modal
        open={optionsModalOpen}
        onClose={() => setOptionsModalOpen(false)}
        title="编辑 CFSM theme_options（主题运行时配置）"
        footer={
          <>
            <Button variant="outline" size="sm" onClick={() => setOptionsModalOpen(false)}>
              取消
            </Button>
            <Button
              size="sm"
              disabled={saveSettingsMutation.isPending}
              onClick={() => void handleSaveThemeOptions()}
            >
              {saveSettingsMutation.isPending ? '保存中...' : '保存并同步 KV'}
            </Button>
          </>
        }
      >
        <div className="space-y-2">
          <p className="text-xs text-muted-foreground">
            LuminaPlus 也支持登录后直接在探针页内打开主题设置（<code className="font-mono">/#/theme-manage</code>）自动通过{' '}
            <code className="font-mono">POST /api/theme_options</code> 保存此配置。
          </p>
          <Textarea
            value={optionsJsonText}
            onChange={(e) => setOptionsJsonText(e.target.value)}
            rows={10}
            className="font-mono text-xs"
          />
        </div>
      </Modal>
    </div>
  );
}
