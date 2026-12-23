import {
  AlertTriangle,
  ArrowLeftRight,
  Calendar,
  ExternalLink,
  Eye,
  Image as ImageIcon,
  Loader2,
  RefreshCw,
  RotateCcw,
  Search,
  Settings2,
  Star,
  Store,
  Upload,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  fetchProbeThemeCommits,
  useActivateProbeThemeMutation,
  useProbeThemeMarket,
  useProbeThemes,
  useSaveProbeThemeSettingsMutation,
  useSetProbeThemeMarketSourceMutation,
} from '@/api/endpoints';
import type { CFSMMarketTheme, CFSMThemeCommit } from '@/api/types';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { FeedbackBanner, LoadingBar } from '@/components/ui/Feedback';
import { Input, Label, Textarea } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';

async function compressImageToDataUrl(file: File, maxWidth: number): Promise<string> {
  if (!file.type.startsWith('image/')) {
    throw new Error('请选择图片文件（JPG / PNG / WebP）');
  }
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('读取本地图片失败'));
    reader.readAsDataURL(file);
  });

  // Load into Image & resize via Canvas to keep KV payload compact (~100-300 KB)
  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const el = new Image();
    el.onload = () => resolve(el);
    el.onerror = () => reject(new Error('无法解析该图片文件'));
    el.src = dataUrl;
  });

  const scale = img.naturalWidth > maxWidth ? maxWidth / img.naturalWidth : 1;
  const w = Math.max(1, Math.round(img.naturalWidth * scale));
  const h = Math.max(1, Math.round(img.naturalHeight * scale));

  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d');
  if (!ctx) return dataUrl;
  ctx.drawImage(img, 0, 0, w, h);

  // Prefer WebP for smaller size, fall back to JPEG
  let out = canvas.toDataURL('image/webp', 0.82);
  if (!out.startsWith('data:image/webp')) {
    out = canvas.toDataURL('image/jpeg', 0.82);
  }
  if (out.length > 900_000) {
    out = canvas.toDataURL('image/jpeg', 0.68);
  }
  if (out.length > 1_200_000) {
    throw new Error('压缩后图片仍超过 1MB，请换一张分辨率较小的图片或改用外链 URL');
  }
  return out;
}

function isPreviewableBg(val: string): boolean {
  const s = val.trim();
  return (
    s.startsWith('https://') ||
    s.startsWith('http://') ||
    s.startsWith('/') ||
    s.startsWith('data:image/')
  );
}

export function CfsmThemeManager() {
  const themesQuery = useProbeThemes();
  const marketQuery = useProbeThemeMarket(true);
  const setMarketSourceMutation = useSetProbeThemeMarketSourceMutation();
  const activateMutation = useActivateProbeThemeMutation();
  const saveSettingsMutation = useSaveProbeThemeSettingsMutation();

  const desktopBgFileRef = useRef<HTMLInputElement | null>(null);
  const mobileBgFileRef = useRef<HTMLInputElement | null>(null);

  const [customUrl, setCustomUrl] = useState('');
  const [search, setSearch] = useState('');
  const [sortByStars, setSortByStars] = useState(false);

  // Per-theme commit versions loaded on demand via "点击加载版本"
  const [commitsByTheme, setCommitsByTheme] = useState<Record<string, CFSMThemeCommit[]>>({});
  const [selectedCommitByTheme, setSelectedCommitByTheme] = useState<Record<string, string>>({});
  const [loadingVersionId, setLoadingVersionId] = useState<string | null>(null);
  const [versionErrors, setVersionErrors] = useState<Record<string, string>>({});
  const [applyingId, setApplyingId] = useState<string | null>(null);

  const [optionsModalOpen, setOptionsModalOpen] = useState(false);
  const [customBgInput, setCustomBgInput] = useState('');
  const [customBgMobileInput, setCustomBgMobileInput] = useState('');
  const [compressingBg, setCompressingBg] = useState<'desktop' | 'mobile' | null>(null);
  const [optionsJsonText, setOptionsJsonText] = useState('{}');
  const [sourceModalOpen, setSourceModalOpen] = useState(false);
  const [marketUrlInput, setMarketUrlInput] = useState('');

  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);

  const activeTheme = themesQuery.data?.active_theme ?? 'luminaplus';
  const isBuiltin = themesQuery.data?.is_builtin ?? true;
  const activeThemeUrl = themesQuery.data?.active_theme_url ?? '';
  const builtinUrl =
    themesQuery.data?.builtin_url ||
    'https://github.com/volcano-1025/CFSM-Theme-LuminaPlus/tree/6c9c78e314b887a9b9a1907017594c9c1f601a2c';

  const savedCustomBg =
    typeof themesQuery.data?.theme_options?.custom_bg === 'string'
      ? themesQuery.data.theme_options.custom_bg
      : '';
  const savedCustomBgMobile =
    typeof themesQuery.data?.theme_options?.custom_bg_mobile === 'string'
      ? themesQuery.data.theme_options.custom_bg_mobile
      : '';

  // Auto-echo active online theme_url into the custom URL input on load / theme switch
  useEffect(() => {
    if (themesQuery.data) {
      setCustomUrl(themesQuery.data.active_theme_url || '');
    }
  }, [themesQuery.data]);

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
    if (isBuiltin) return theme.id.toLowerCase() === 'luminaplus';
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
      await activateMutation.mutateAsync({
        theme_url: selected.tree_url,
        name: `${theme.title || theme.name} (${selected.short_sha})`,
      });
      setCustomUrl(selected.tree_url);
      setFeedback(
        `已切换为在线主题「${theme.title || theme.name}」（${selected.short_sha}），主控与 Cloudflare Worker 将动态拉取并缓存生效`,
      );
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
      const res = await activateMutation.mutateAsync({ theme_url: target });
      setFeedback(`已应用在线主题「${res.active_theme}」，并已同步 theme_url 至 Cloudflare KV`);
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
      await activateMutation.mutateAsync({ theme_url: '' });
      setCustomUrl('');
      setFeedback('已切回内置 LuminaPlus 主题，并已同步至 Cloudflare KV');
    } catch (e) {
      setError(e);
    } finally {
      setApplyingId(null);
    }
  };

  const openOptionsModal = () => {
    const opts = { ...(themesQuery.data?.theme_options ?? {}) };
    setCustomBgInput(typeof opts.custom_bg === 'string' ? opts.custom_bg : '');
    setCustomBgMobileInput(typeof opts.custom_bg_mobile === 'string' ? opts.custom_bg_mobile : '');
    // Keep JSON editor clean by omitting huge base64 custom_bg fields (managed by dedicated controls above)
    delete opts.custom_bg;
    delete opts.custom_bg_mobile;
    setOptionsJsonText(JSON.stringify(opts, null, 2));
    setOptionsModalOpen(true);
  };

  const handlePickBgFile = async (target: 'desktop' | 'mobile', file: File) => {
    setError(null);
    setCompressingBg(target);
    try {
      const dataUrl = await compressImageToDataUrl(file, target === 'desktop' ? 1920 : 1080);
      if (target === 'desktop') setCustomBgInput(dataUrl);
      else setCustomBgMobileInput(dataUrl);
    } catch (e) {
      setError(e);
    } finally {
      setCompressingBg(null);
    }
  };

  const handleSaveThemeOptions = async () => {
    setError(null);
    setFeedback(null);
    try {
      const parsed = JSON.parse(optionsJsonText || '{}') as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('theme_options 必须是 JSON 对象，例如 {"accent":"blue"}');
      }
      const next = { ...(parsed as Record<string, unknown>) };
      const bg = customBgInput.trim();
      const bgMobile = customBgMobileInput.trim();
      if (bg) next.custom_bg = bg;
      else delete next.custom_bg;
      if (bgMobile) next.custom_bg_mobile = bgMobile;
      else delete next.custom_bg_mobile;
      await saveSettingsMutation.mutateAsync(next);
      setOptionsModalOpen(false);
      setFeedback('已保存背景图与 theme_options，并已同步至 Cloudflare KV');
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

  const activeBgPreview = savedCustomBg || savedCustomBgMobile;

  return (
    <div className="space-y-4">
      <FeedbackBanner error={error} success={feedback} />

      <input
        ref={desktopBgFileRef}
        type="file"
        accept="image/*"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void handlePickBgFile('desktop', f);
          e.target.value = '';
        }}
      />
      <input
        ref={mobileBgFileRef}
        type="file"
        accept="image/*"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void handlePickBgFile('mobile', f);
          e.target.value = '';
        }}
      />

      {/* 1. Security Warning Banner */}
      <div className="rounded-xl border border-amber-500/35 bg-amber-500/[0.06] px-4 py-3 flex items-start gap-3">
        <AlertTriangle className="h-4 w-4 text-amber-500 shrink-0 mt-0.5" />
        <div className="space-y-0.5 min-w-0">
          <div className="text-xs font-semibold text-amber-600 dark:text-amber-400">
            以下为第三方在线主题，未经验证
          </div>
          <p className="text-xs text-muted-foreground leading-relaxed">
            主控与 Cloudflare Worker 均通过在线 GitHub 链接动态拉取并缓存主题资源（无需上传 ZIP、无需重新部署 Worker）。第三方主题可能包含恶意代码，请确认来源可靠后再使用。
          </p>
        </div>
      </div>

      {/* 2. Current Active Theme & Wallpaper Echo Card */}
      <Card className="p-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            {activeBgPreview && isPreviewableBg(activeBgPreview) && (
              <button
                type="button"
                title="点击编辑背景图"
                onClick={openOptionsModal}
                className="relative h-12 w-20 rounded-lg border overflow-hidden shrink-0 bg-muted/40 hover:opacity-90 transition-opacity"
              >
                <img
                  src={activeBgPreview}
                  alt="当前背景图预览"
                  className="h-full w-full object-cover"
                />
              </button>
            )}
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-xs text-muted-foreground">当前主题</span>
                <Pill variant="success">
                  {isBuiltin ? '内置 LuminaPlus' : activeTheme}
                </Pill>
                {activeBgPreview && <Pill variant="primary">已配置照片背景</Pill>}
              </div>
              <div className="text-xs sm:text-[13px] font-mono text-foreground break-all">
                {isBuiltin ? `内置主题（${builtinUrl}）` : activeThemeUrl}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap shrink-0">
            <Button
              variant="outline"
              size="sm"
              className="h-8 text-xs"
              onClick={openOptionsModal}
            >
              <Settings2 className="h-3.5 w-3.5" />
              <span>背景图与外观</span>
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

      {/* 3. Custom Online Theme URL Card */}
      <Card className="p-4 space-y-2.5">
        <div className="space-y-0.5">
          <div className="text-sm font-semibold">自定义主题 URL</div>
          <p className="text-xs text-muted-foreground">
            粘贴第三方 GitHub 主题构建产物地址，建议使用 40 位 commit id 固定版本（Worker 边缘缓存 24 小时），例如{' '}
            <code className="font-mono text-foreground/80">
              https://github.com/Author/theme/tree/commitid
            </code>
          </p>
        </div>

        <div className="flex flex-col md:flex-row items-stretch md:items-center gap-2">
          <Input
            value={customUrl}
            onChange={(e) => setCustomUrl(e.target.value)}
            placeholder={builtinUrl}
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
              disabled={isBuiltin || applyingId === '__builtin__'}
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
                  <div className="text-[11px] text-muted-foreground">
                    by {theme.author || 'unknown'}
                  </div>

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
                        title={
                          selectedCommit ? `预览 ${selectedCommit.short_sha}` : '请先点击加载版本'
                        }
                        onClick={() => selectedCommit && openThemePreview(selectedCommit.tree_url)}
                      >
                        <Eye className="h-3.5 w-3.5 shrink-0" />
                        <span>预览</span>
                      </Button>
                      <Button
                        size="sm"
                        className="h-8 px-2 text-xs"
                        disabled={!selectedCommit || isApplying}
                        title={
                          selectedCommit
                            ? `切换至 ${selectedCommit.short_sha}`
                            : '请先点击加载版本'
                        }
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

      {/* Modal: Background Photo Upload / Preview & theme_options */}
      <Modal
        open={optionsModalOpen}
        onClose={() => setOptionsModalOpen(false)}
        title="背景图与外观设置（CFSM theme_options）"
        footer={
          <>
            <Button variant="outline" size="sm" onClick={() => setOptionsModalOpen(false)}>
              取消
            </Button>
            <Button
              size="sm"
              disabled={saveSettingsMutation.isPending || compressingBg !== null}
              onClick={() => void handleSaveThemeOptions()}
            >
              {saveSettingsMutation.isPending ? '保存中...' : '保存并同步 KV'}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          {/* Desktop Wallpaper */}
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <Label className="text-xs flex items-center gap-1.5">
                <ImageIcon className="h-3.5 w-3.5 text-primary" />
                <span>桌面端背景图片（custom_bg）</span>
              </Label>
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-7 px-2 text-xs"
                  disabled={compressingBg === 'desktop'}
                  onClick={() => desktopBgFileRef.current?.click()}
                >
                  {compressingBg === 'desktop' ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <Upload className="h-3 w-3" />
                  )}
                  <span>{compressingBg === 'desktop' ? '压缩中...' : '上传本地照片'}</span>
                </Button>
                {customBgInput && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-7 px-2 text-xs text-muted-foreground"
                    onClick={() => setCustomBgInput('')}
                  >
                    <X className="h-3 w-3" />
                    <span>清除</span>
                  </Button>
                )}
              </div>
            </div>
            <Input
              value={
                customBgInput.startsWith('data:image/')
                  ? `[已上传本地照片 · ${Math.round(customBgInput.length / 1024)} KB]`
                  : customBgInput
              }
              readOnly={customBgInput.startsWith('data:image/')}
              onChange={(e) => setCustomBgInput(e.target.value)}
              placeholder="粘贴图片 URL（https://...），或点击右上角「上传本地照片」"
              className="font-mono text-xs"
            />
            {isPreviewableBg(customBgInput) && (
              <div className="relative aspect-[16/7] w-full rounded-lg border overflow-hidden bg-muted/40">
                <img
                  src={customBgInput}
                  alt="桌面端背景图预览"
                  className="h-full w-full object-cover"
                />
              </div>
            )}
          </div>

          {/* Mobile Wallpaper */}
          <div className="space-y-2 pt-2 border-t">
            <div className="flex items-center justify-between gap-2">
              <Label className="text-xs">移动端背景图片（custom_bg_mobile，选填）</Label>
              <div className="flex items-center gap-1.5">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-7 px-2 text-xs"
                  disabled={compressingBg === 'mobile'}
                  onClick={() => mobileBgFileRef.current?.click()}
                >
                  {compressingBg === 'mobile' ? (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  ) : (
                    <Upload className="h-3 w-3" />
                  )}
                  <span>{compressingBg === 'mobile' ? '压缩中...' : '上传本地照片'}</span>
                </Button>
                {customBgMobileInput && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-7 px-2 text-xs text-muted-foreground"
                    onClick={() => setCustomBgMobileInput('')}
                  >
                    <X className="h-3 w-3" />
                    <span>清除</span>
                  </Button>
                )}
              </div>
            </div>
            <Input
              value={
                customBgMobileInput.startsWith('data:image/')
                  ? `[已上传本地照片 · ${Math.round(customBgMobileInput.length / 1024)} KB]`
                  : customBgMobileInput
              }
              readOnly={customBgMobileInput.startsWith('data:image/')}
              onChange={(e) => setCustomBgMobileInput(e.target.value)}
              placeholder="留空则自动复用桌面端背景图片"
              className="font-mono text-xs"
            />
            {isPreviewableBg(customBgMobileInput) && (
              <div className="relative h-24 w-40 rounded-lg border overflow-hidden bg-muted/40">
                <img
                  src={customBgMobileInput}
                  alt="移动端背景图预览"
                  className="h-full w-full object-cover"
                />
              </div>
            )}
          </div>

          {/* Advanced theme_options JSON */}
          <div className="space-y-1.5 pt-2 border-t">
            <Label className="text-xs">
              高级 theme_options JSON（如 accent / cardStyle / announcement / footer）
            </Label>
            <Textarea
              value={optionsJsonText}
              onChange={(e) => setOptionsJsonText(e.target.value)}
              rows={5}
              className="font-mono text-xs"
            />
          </div>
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
