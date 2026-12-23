import {
  AlertTriangle,
  ArrowLeftRight,
  Calendar,
  ExternalLink,
  Eye,
  FolderArchive,
  Loader2,
  Package,
  RefreshCw,
  RotateCcw,
  Search,
  Settings2,
  Star,
  Store,
  Trash2,
  Upload,
} from 'lucide-react';
import { useMemo, useRef, useState } from 'react';
import {
  fetchProbeThemeCommits,
  useActivateProbeThemeMutation,
  useDeleteProbeThemeMutation,
  useInstallProbeThemeUrlMutation,
  useProbeThemeMarket,
  useProbeThemes,
  useSaveProbeThemeSettingsMutation,
  useSetProbeThemeMarketSourceMutation,
  useUploadProbeThemeMutation,
} from '@/api/endpoints';
import type { CFSMMarketTheme, CFSMThemeCommit, InstalledProbeTheme } from '@/api/types';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { confirmAction } from '@/components/ui/confirm-dialog';
import { FeedbackBanner, LoadingBar } from '@/components/ui/Feedback';
import { Input, Label, Textarea } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';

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

  const [customUrl, setCustomUrl] = useState('');
  const [search, setSearch] = useState('');
  const [sortByStars, setSortByStars] = useState(false);

  // Per-theme commit versions loaded on demand via "点击加载版本"
  const [commitsByTheme, setCommitsByTheme] = useState<Record<string, CFSMThemeCommit[]>>({});
  const [selectedCommitByTheme, setSelectedCommitByTheme] = useState<Record<string, string>>({});
  const [loadingVersionId, setLoadingVersionId] = useState<string | null>(null);
  const [versionErrors, setVersionErrors] = useState<Record<string, string>>({});
  const [applyingId, setApplyingId] = useState<string | null>(null);

  // Modals for secondary power tools (keeps main Theme Store canvas ultra-clean)
  const [installedModalOpen, setInstalledModalOpen] = useState(false);
  const [optionsModalOpen, setOptionsModalOpen] = useState(false);
  const [optionsJsonText, setOptionsJsonText] = useState('{}');
  const [sourceModalOpen, setSourceModalOpen] = useState(false);
  const [marketUrlInput, setMarketUrlInput] = useState('');

  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);

  const installedThemes = useMemo(() => themesQuery.data?.themes ?? [], [themesQuery.data]);
  const activeTheme = themesQuery.data?.active_theme ?? 'luminaplus';
  const activeThemeUrl =
    themesQuery.data?.active_theme_url ||
    'https://github.com/volcano-1025/CFSM-Theme-LuminaPlus/tree/6c9c78e314b887a9b9a1907017594c9c1f601a2c';

  const marketThemes = useMemo(() => marketQuery.data?.themes ?? [], [marketQuery.data]);

  const visibleMarketThemes = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? marketThemes.filter(
          (t) =>
            t.title.toLowerCase().includes(q) ||
            t.id.toLowerCase().includes(q) ||
            t.author.toLowerCase().includes(q) ||
            t.description.toLowerCase().includes(q) ||
            (t.tags ?? []).some((tag) => tag.toLowerCase().includes(q)),
        )
      : [...marketThemes];
    if (sortByStars) {
      list.sort((a, b) => (b.stars ?? 0) - (a.stars ?? 0));
    }
    return list;
  }, [marketThemes, search, sortByStars]);

  const isMarketThemeActive = (theme: CFSMMarketTheme): boolean => {
    if (activeTheme === 'luminaplus' && theme.id.toLowerCase() === 'luminaplus') return true;
    if (activeTheme.toLowerCase() === theme.id.toLowerCase()) return true;
    const repoPrefix = (theme.url || '').replace(/\/+$/, '').toLowerCase();
    return Boolean(repoPrefix && activeThemeUrl.toLowerCase().startsWith(repoPrefix));
  };

  const getSelectedCommit = (theme: CFSMMarketTheme): CFSMThemeCommit | null => {
    const list = commitsByTheme[theme.id];
    if (!list || list.length === 0) return null;
    const selectedId = selectedCommitByTheme[theme.id];
    return list.find((c) => c.commit_id === selectedId) ?? list[0] ?? null;
  };

  const handleLoadVersions = async (theme: CFSMMarketTheme) => {
    setLoadingVersionId(theme.id);
    setVersionErrors((prev) => ({ ...prev, [theme.id]: '' }));
    try {
      const res = await fetchProbeThemeCommits(theme.url, theme.branch);
      const list = res.commits ?? [];
      if (list.length === 0) {
        setVersionErrors((prev) => ({ ...prev, [theme.id]: '该分支暂无可用提交记录' }));
      } else {
        setCommitsByTheme((prev) => ({ ...prev, [theme.id]: list }));
        setSelectedCommitByTheme((prev) => ({ ...prev, [theme.id]: list[0]!.commit_id }));
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : '加载版本失败';
      setVersionErrors((prev) => ({ ...prev, [theme.id]: msg }));
    } finally {
      setLoadingVersionId(null);
    }
  };

  const openThemePreview = (treeUrl: string) => {
    const trimmed = treeUrl.trim();
    if (!trimmed) return;
    window.open(`/?theme_url=${encodeURIComponent(trimmed)}`, '_blank', 'noopener,noreferrer');
  };

  const handleSwitchMarketTheme = async (theme: CFSMMarketTheme) => {
    const selected = getSelectedCommit(theme);
    if (!selected) return;
    setError(null);
    setFeedback(null);
    setApplyingId(theme.id);
    try {
      const res = await installUrlMutation.mutateAsync({
        url: selected.tree_url,
        id: theme.id,
        title: theme.title || theme.name,
        description: theme.description,
        author: theme.author,
        branch: selected.short_sha,
        cover: theme.cover,
        tags: theme.tags,
        activate: true,
      });
      setCustomUrl(selected.tree_url);
      setFeedback(`已切换至「${res.name}」（${selected.short_sha}），并已触发 Cloudflare KV 同步`);
    } catch (e) {
      setError(e);
    } finally {
      setApplyingId(null);
    }
  };

  const handleApplyCustomUrl = async () => {
    const target = customUrl.trim();
    if (!target) return;
    setError(null);
    setFeedback(null);
    setApplyingId('__custom__');
    try {
      const res = await installUrlMutation.mutateAsync({
        url: target,
        activate: true,
      });
      setFeedback(`已应用自定义主题「${res.name}」，并已触发 Cloudflare KV 同步`);
    } catch (e) {
      setError(e);
    } finally {
      setApplyingId(null);
    }
  };

  const handleUseBuiltin = async () => {
    setError(null);
    setFeedback(null);
    setApplyingId('__builtin__');
    try {
      await activateMutation.mutateAsync('luminaplus');
      setFeedback('已切回内置 LuminaPlus 主题，并已触发 Cloudflare KV 同步');
    } catch (e) {
      setError(e);
    } finally {
      setApplyingId(null);
    }
  };

  const handleActivateInstalled = async (short: string) => {
    setError(null);
    setFeedback(null);
    try {
      await activateMutation.mutateAsync(short);
      setFeedback(`已切换探针主题为「${short}」，并已触发 Cloudflare KV 同步`);
    } catch (e) {
      setError(e);
    }
  };

  const handleDeleteInstalled = async (theme: InstalledProbeTheme) => {
    const ok = await confirmAction({
      title: '卸载 CFSM 主题',
      description: `确认删除本地主题「${theme.name}」（${theme.short}）？若当前正在使用，将自动切回内置 LuminaPlus。`,
      confirmText: '确认删除',
      destructive: true,
    });
    if (!ok) return;
    setError(null);
    setFeedback(null);
    try {
      await deleteMutation.mutateAsync(theme.short);
      setFeedback(`已删除主题「${theme.name}」`);
    } catch (e) {
      setError(e);
    }
  };

  const handleUploadZip = async (file: File) => {
    setError(null);
    setFeedback(null);
    try {
      const res = await uploadMutation.mutateAsync({ file, activate: true });
      setFeedback(`已上传并启用本地主题「${res.name}」（已同步 CF KV）`);
    } catch (e) {
      setError(e);
    }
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
      setFeedback('已保存 CFSM theme_options 并同步至 Cloudflare KV');
    } catch (e) {
      setError(e);
    }
  };

  const handleSaveMarketSource = async () => {
    setError(null);
    setFeedback(null);
    try {
      const res = await setMarketSourceMutation.mutateAsync(marketUrlInput.trim());
      setMarketUrlInput(res.market_url);
      setSourceModalOpen(false);
      setFeedback(`已更新主题商店源：${res.market_url}`);
    } catch (e) {
      setError(e);
    }
  };

  return (
    <div className="space-y-4">
      <FeedbackBanner error={error} success={feedback} />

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

      {/* 1. Security Warning Banner */}
      <div className="rounded-xl border border-amber-500/35 bg-amber-500/[0.06] px-4 py-3 flex items-start gap-3">
        <AlertTriangle className="h-4 w-4 text-amber-500 shrink-0 mt-0.5" />
        <div className="space-y-0.5 min-w-0">
          <div className="text-xs font-semibold text-amber-600 dark:text-amber-400">
            以下为第三方主题，未经验证
          </div>
          <p className="text-xs text-muted-foreground leading-relaxed">
            第三方主题可能包含恶意代码，请在确认来源可靠或审核源码后再使用。使用第三方主题造成的任何后果由使用者自行承担。
          </p>
        </div>
      </div>

      {/* 2. Current Active Theme Card */}
      <Card className="p-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-xs text-muted-foreground">当前主题</span>
              <Pill variant="success">{activeTheme === 'luminaplus' ? '内置 LuminaPlus' : activeTheme}</Pill>
            </div>
            <div className="text-xs sm:text-[13px] font-mono text-foreground break-all">
              {activeThemeUrl}
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap shrink-0">
            <Button
              variant="outline"
              size="sm"
              className="h-8 text-xs"
              onClick={() => setInstalledModalOpen(true)}
            >
              <Package className="h-3.5 w-3.5" />
              <span>已安装 ({installedThemes.length})</span>
            </Button>
            <Button
              variant="outline"
              size="sm"
              className="h-8 text-xs"
              disabled={uploadMutation.isPending}
              onClick={() => fileInputRef.current?.click()}
            >
              <Upload className="h-3.5 w-3.5" />
              <span>{uploadMutation.isPending ? '上传中...' : '上传 ZIP'}</span>
            </Button>
            <Button
              variant="outline"
              size="sm"
              className="h-8 text-xs"
              onClick={() => {
                setOptionsJsonText(JSON.stringify(themesQuery.data?.theme_options ?? {}, null, 2));
                setOptionsModalOpen(true);
              }}
            >
              <Settings2 className="h-3.5 w-3.5" />
              <span>theme_options</span>
            </Button>
            <Button
              variant="outline"
              size="sm"
              className="h-8 text-xs"
              onClick={() => window.open('/', '_blank', 'noopener,noreferrer')}
            >
              <ExternalLink className="h-3.5 w-3.5" />
              <span>打开探针</span>
            </Button>
          </div>
        </div>
      </Card>

      {/* 3. Custom Theme URL Card */}
      <Card className="p-4 space-y-2.5">
        <div className="space-y-0.5">
          <div className="text-sm font-semibold">自定义主题 URL</div>
          <p className="text-xs text-muted-foreground">
            粘贴自定义第三方 GitHub 主题构建产物地址，建议使用 commit id 固定版本，例如{' '}
            <code className="font-mono text-foreground/80">
              https://github.com/Author/theme/tree/commitid
            </code>
          </p>
        </div>

        <div className="flex flex-col md:flex-row items-stretch md:items-center gap-2">
          <Input
            value={customUrl}
            onChange={(e) => setCustomUrl(e.target.value)}
            placeholder={activeThemeUrl}
            className="flex-1 h-9 text-xs font-mono"
            onKeyDown={(e) => {
              if (e.key === 'Enter' && customUrl.trim()) {
                void handleApplyCustomUrl();
              }
            }}
          />
          <div className="flex items-center gap-2 shrink-0 flex-wrap">
            <Button
              variant="outline"
              size="sm"
              className="h-9 text-xs"
              disabled={!customUrl.trim()}
              onClick={() => openThemePreview(customUrl)}
            >
              <Eye className="h-3.5 w-3.5" />
              <span>预览</span>
            </Button>
            <Button
              size="sm"
              className="h-9 text-xs"
              disabled={!customUrl.trim() || applyingId === '__custom__'}
              onClick={() => void handleApplyCustomUrl()}
            >
              {applyingId === '__custom__' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <ArrowLeftRight className="h-3.5 w-3.5" />
              )}
              <span>{applyingId === '__custom__' ? '应用中...' : '应用自定义'}</span>
            </Button>
            <Button
              variant="outline"
              size="sm"
              className="h-9 text-xs"
              disabled={activeTheme === 'luminaplus' || applyingId === '__builtin__'}
              onClick={() => void handleUseBuiltin()}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>使用内置主题</span>
            </Button>
          </div>
        </div>
      </Card>

      {/* 4. Theme Store Search & Filter Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
        <div className="flex items-center gap-2">
          <span className="text-sm font-semibold">主题列表</span>
          <Pill variant="muted">
            {visibleMarketThemes.length} / {marketThemes.length}
          </Pill>
          <Button
            variant="ghost"
            size="sm"
            className="h-7 px-2 text-xs text-muted-foreground"
            onClick={() => {
              setMarketUrlInput(
                themesQuery.data?.market_url || marketQuery.data?.source_url || '',
              );
              setSourceModalOpen(true);
            }}
          >
            <Store className="h-3.5 w-3.5" />
            <span>商店源</span>
          </Button>
        </div>

        <div className="flex items-center gap-3 flex-wrap">
          <label className="inline-flex items-center gap-2 text-xs text-muted-foreground cursor-pointer select-none">
            <Star className="h-3.5 w-3.5 text-amber-500" />
            <span>按 Star 排序</span>
            <Switch checked={sortByStars} onChange={setSortByStars} />
          </label>
          <div className="relative w-full sm:w-56">
            <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索主题名称 / 作者 / 标签..."
              className="pl-8 h-8 text-xs"
            />
          </div>
          <Button
            variant="outline"
            size="sm"
            className="h-8 px-2.5 text-xs"
            onClick={() => void marketQuery.refetch()}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${marketQuery.isFetching ? 'animate-spin' : ''}`} />
          </Button>
        </div>
      </div>

      {/* 5. 4-Column Responsive CFSM Theme Store Grid */}
      {marketQuery.isLoading ? (
        <LoadingBar text="正在拉取 CFSM 主题商店..." />
      ) : marketQuery.isError ? (
        <FeedbackBanner error={marketQuery.error} />
      ) : visibleMarketThemes.length === 0 ? (
        <Card className="p-8 text-center text-xs text-muted-foreground">
          未找到匹配的主题，请尝试更换搜索关键词
        </Card>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
          {visibleMarketThemes.map((theme) => {
            const commits = commitsByTheme[theme.id];
            const selectedCommit = getSelectedCommit(theme);
            const isLoadingVer = loadingVersionId === theme.id;
            const isApplying = applyingId === theme.id;
            const verErr = versionErrors[theme.id];
            const isActive = isMarketThemeActive(theme);

            return (
              <Card
                key={theme.id}
                className={`overflow-hidden flex flex-col transition-shadow hover:shadow-md ${
                  isActive ? 'border-primary/60 ring-1 ring-primary/20' : ''
                }`}
              >
                {/* Cover Preview */}
                <div className="relative aspect-[16/10] bg-muted/40 border-b overflow-hidden">
                  {theme.cover ? (
                    <img
                      src={theme.cover}
                      alt={theme.title}
                      loading="lazy"
                      className="w-full h-full object-cover"
                    />
                  ) : (
                    <div className="w-full h-full flex items-center justify-center text-muted-foreground">
                      <Store className="h-8 w-8 opacity-35" />
                    </div>
                  )}
                  {isActive && (
                    <span className="absolute top-2.5 right-2.5 inline-flex items-center gap-1 rounded-full bg-emerald-600/90 text-white px-2.5 py-0.5 text-[11px] font-medium shadow-sm backdrop-blur-sm">
                      <span className="h-1.5 w-1.5 rounded-full bg-white" />
                      使用中
                    </span>
                  )}
                </div>

                {/* Card Body */}
                <div className="p-4 flex-1 flex flex-col gap-2.5">
                  {/* Title + Short Commit SHA / Stars */}
                  <div className="flex items-start justify-between gap-2">
                    <h3 className="font-semibold text-[15px] leading-snug truncate">
                      {theme.title}
                    </h3>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {selectedCommit && (
                        <span className="rounded border bg-muted/50 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                          {selectedCommit.short_sha}
                        </span>
                      )}
                      {typeof theme.stars === 'number' && theme.stars > 0 && (
                        <span className="inline-flex items-center gap-0.5 text-[11px] text-muted-foreground">
                          <Star className="h-3 w-3 text-amber-500 fill-amber-500/20" />
                          {theme.stars}
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Tags */}
                  {theme.tags && theme.tags.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {theme.tags.slice(0, 4).map((tag) => (
                        <Pill key={tag} variant="primary">
                          {tag}
                        </Pill>
                      ))}
                    </div>
                  )}

                  {/* Description */}
                  <p className="text-xs text-muted-foreground leading-relaxed line-clamp-3">
                    {theme.description || 'CF-Server-Monitor 社区主题'}
                  </p>

                  {/* Author */}
                  <div className="text-[11px] text-muted-foreground">by {theme.author || 'unknown'}</div>

                  {/* Version Selector & Changelog */}
                  <div className="mt-auto pt-1 space-y-2">
                    {commits && commits.length > 0 && selectedCommit ? (
                      <>
                        <div className="flex items-center gap-2">
                          <span className="text-xs text-muted-foreground shrink-0">版本</span>
                          <div className="flex-1 min-w-0">
                            <AppSelect
                              value={selectedCommit.commit_id}
                              onValueChange={(val) =>
                                setSelectedCommitByTheme((prev) => ({
                                  ...prev,
                                  [theme.id]: val,
                                }))
                              }
                              options={commits.map((c) => ({
                                value: c.commit_id,
                                label: `${c.message || c.short_sha} (${c.release_date})`,
                              }))}
                            />
                          </div>
                        </div>

                        <div className="rounded-lg border bg-muted/30 p-2.5 space-y-1">
                          <div className="flex items-center gap-1.5 text-[11px] font-mono text-muted-foreground">
                            <Calendar className="h-3 w-3 shrink-0" />
                            <span>{selectedCommit.release_date || '--'}</span>
                            <span className="ml-auto opacity-75">{selectedCommit.short_sha}</span>
                          </div>
                          <div className="text-[11px] font-semibold text-primary">更新日志</div>
                          <div className="text-[11px] text-foreground/85 leading-relaxed break-words line-clamp-2">
                            {selectedCommit.message || '无提交说明'}
                          </div>
                        </div>
                      </>
                    ) : (
                      <div className="space-y-1.5">
                        <Button
                          variant="outline"
                          size="sm"
                          className="w-full h-8 text-xs"
                          disabled={isLoadingVer}
                          onClick={() => void handleLoadVersions(theme)}
                        >
                          {isLoadingVer && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                          <span>{isLoadingVer ? '加载版本中...' : '点击加载版本'}</span>
                        </Button>
                        {verErr && (
                          <div className="text-[11px] text-destructive leading-snug">{verErr}</div>
                        )}
                      </div>
                    )}

                    {/* Bottom 3 Action Buttons: 预览 | 切换主题 | 查看 */}
                    <div className="grid grid-cols-3 gap-1.5 pt-2 border-t">
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 px-2 text-xs"
                        disabled={!selectedCommit}
                        title={selectedCommit ? `预览 ${selectedCommit.short_sha}` : '请先点击加载版本'}
                        onClick={() => selectedCommit && openThemePreview(selectedCommit.tree_url)}
                      >
                        <Eye className="h-3.5 w-3.5 shrink-0" />
                        <span>预览</span>
                      </Button>
                      <Button
                        size="sm"
                        className="h-8 px-2 text-xs"
                        disabled={!selectedCommit || isApplying}
                        title={selectedCommit ? `切换至 ${selectedCommit.short_sha}` : '请先点击加载版本'}
                        onClick={() => void handleSwitchMarketTheme(theme)}
                      >
                        {isApplying ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin shrink-0" />
                        ) : (
                          <ArrowLeftRight className="h-3.5 w-3.5 shrink-0" />
                        )}
                        <span className="truncate">{isApplying ? '切换中' : '切换主题'}</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 px-2 text-xs"
                        onClick={() => window.open(theme.url, '_blank', 'noopener,noreferrer')}
                      >
                        <ExternalLink className="h-3.5 w-3.5 shrink-0" />
                        <span>查看</span>
                      </Button>
                    </div>
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      {/* Modal: Installed Local Themes */}
      <Modal
        open={installedModalOpen}
        onClose={() => setInstalledModalOpen(false)}
        title={`已安装的本地主题 (${installedThemes.length})`}
        footer={
          <Button variant="outline" size="sm" onClick={() => setInstalledModalOpen(false)}>
            关闭
          </Button>
        }
      >
        <div className="space-y-2.5 max-h-[60vh] overflow-y-auto pr-1">
          {installedThemes.map((t) => (
            <div
              key={t.short}
              className="rounded-lg border p-3 flex items-center justify-between gap-3"
            >
              <div className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-semibold text-xs">{t.name}</span>
                  {t.builtin && <Pill variant="primary">内置</Pill>}
                  {t.active && <Pill variant="success">使用中</Pill>}
                </div>
                <div className="text-[11px] font-mono text-muted-foreground truncate">
                  {t.short}
                  {t.version ? ` · ${t.version}` : ''}
                  {t.author ? ` · by ${t.author}` : ''}
                </div>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                {!t.active && (
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-xs"
                    disabled={activateMutation.isPending}
                    onClick={() => void handleActivateInstalled(t.short)}
                  >
                    启用
                  </Button>
                )}
                {!t.builtin && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-7 px-2 text-destructive hover:text-destructive"
                    disabled={deleteMutation.isPending}
                    onClick={() => void handleDeleteInstalled(t)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                )}
              </div>
            </div>
          ))}
          <div className="pt-2 border-t flex items-center justify-between text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <FolderArchive className="h-3.5 w-3.5" />
              支持上传含 index.html + assets/ 的 CFSM 主题 ZIP
            </span>
            <Button
              size="sm"
              variant="outline"
              className="h-7 text-xs"
              disabled={uploadMutation.isPending}
              onClick={() => fileInputRef.current?.click()}
            >
              <Upload className="h-3.5 w-3.5" />
              <span>上传 ZIP</span>
            </Button>
          </div>
        </div>
      </Modal>

      {/* Modal: theme_options JSON */}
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
            登录后也可以直接在 LuminaPlus 探针页内的主题设置（<code className="font-mono">/#/theme-manage</code>）自动通过{' '}
            <code className="font-mono">POST /api/theme_options</code> 保存。
          </p>
          <Textarea
            value={optionsJsonText}
            onChange={(e) => setOptionsJsonText(e.target.value)}
            rows={10}
            className="font-mono text-xs"
          />
        </div>
      </Modal>

      {/* Modal: Theme Store Source URL */}
      <Modal
        open={sourceModalOpen}
        onClose={() => setSourceModalOpen(false)}
        title="配置 CFSM 主题商店源"
        footer={
          <>
            <Button variant="outline" size="sm" onClick={() => setSourceModalOpen(false)}>
              取消
            </Button>
            <Button
              size="sm"
              disabled={setMarketSourceMutation.isPending}
              onClick={() => void handleSaveMarketSource()}
            >
              {setMarketSourceMutation.isPending ? '保存中...' : '保存并刷新'}
            </Button>
          </>
        }
      >
        <div className="space-y-2">
          <Label className="text-xs">themes.json 地址（留空恢复默认官方源）</Label>
          <Input
            value={marketUrlInput}
            onChange={(e) => setMarketUrlInput(e.target.value)}
            placeholder="https://raw.githubusercontent.com/huilang-me/CFSM-Theme-Store/refs/heads/main/themes.json"
            className="text-xs font-mono"
          />
        </div>
      </Modal>
    </div>
  );
}
