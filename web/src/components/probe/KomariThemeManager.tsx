import {
  Check,
  Download,
  ExternalLink,
  Loader2,
  Palette,
  RefreshCw,
  Search,
  Settings2,
  Store,
  Trash2,
  Upload,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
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
import type { InstalledProbeTheme, KomariI18nText, KomariMarketTheme } from '@/api/types';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { confirmAction } from '@/components/ui/confirm-dialog';
import { EmptyState, FeedbackBanner, LoadingBar } from '@/components/ui/Feedback';
import { Input, Label } from '@/components/ui/input';
import { Modal } from '@/components/ui/Modal';
import { NumberInput } from '@/components/ui/NumberInput';
import { Pill } from '@/components/ui/Pill';
import { AppSelect } from '@/components/ui/select';
import { Switch } from '@/components/ui/Switch';
import { SegmentedTabs } from '@/components/ui/tabs';

const OFFICIAL_MARKET_URL =
  'https://raw.githubusercontent.com/komari-monitor/theme-market/main/v1.json';

function resolveText(v?: KomariI18nText, fallback = ''): string {
  if (!v) return fallback;
  if (typeof v === 'string') return v || fallback;
  return v['zh-CN'] || v.zh || v.en || v['zh-TW'] || Object.values(v)[0] || fallback;
}

export function KomariThemeManager() {
  const [subTab, setSubTab] = useState<'market' | 'installed'>('market');
  const themesQuery = useProbeThemes();
  const marketQuery = useProbeThemeMarket(true);
  const setMarketSourceMutation = useSetProbeThemeMarketSourceMutation();
  const installUrlMutation = useInstallProbeThemeUrlMutation();
  const uploadMutation = useUploadProbeThemeMutation();
  const activateMutation = useActivateProbeThemeMutation();
  const saveSettingsMutation = useSaveProbeThemeSettingsMutation();
  const deleteMutation = useDeleteProbeThemeMutation();

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [repoUrl, setRepoUrl] = useState('');
  const [marketUrlInput, setMarketUrlInput] = useState(OFFICIAL_MARKET_URL);
  const [marketSearch, setMarketSearch] = useState('');
  const [installingShort, setInstallingShort] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<unknown>(null);

  const [editingTheme, setEditingTheme] = useState<InstalledProbeTheme | null>(null);
  const [settingsDraft, setSettingsDraft] = useState<Record<string, unknown>>({});

  const data = themesQuery.data;
  const themes = useMemo(() => data?.themes ?? [], [data?.themes]);
  const activeTheme = data?.active_theme ?? 'default';
  const probeUrl = data?.probe_url ?? '/';
  const previewIframeSrc = probeUrl === '/' ? '/?preview=1' : `${probeUrl}?preview=1`;
  const configuredMarketUrl =
    marketQuery.data?.source_url || data?.market_url || OFFICIAL_MARKET_URL;

  useEffect(() => {
    setMarketUrlInput(configuredMarketUrl);
  }, [configuredMarketUrl]);

  const installedByShort = useMemo(
    () => new Map(themes.map((t) => [t.short.toLowerCase(), t])),
    [themes],
  );

  const marketThemes = useMemo(() => marketQuery.data?.themes ?? [], [marketQuery.data?.themes]);
  const filteredMarketThemes = useMemo(() => {
    const q = marketSearch.trim().toLowerCase();
    if (!q) return marketThemes;
    return marketThemes.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        t.short.toLowerCase().includes(q) ||
        t.author.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q),
    );
  }, [marketThemes, marketSearch]);

  const handleInstallUrl = async (targetUrl?: string, sha256?: string, shortTag?: string) => {
    const clean = (targetUrl ?? repoUrl).trim();
    if (!clean) return;
    setErrorState(null);
    setNotice(null);
    setInstallingShort(shortTag ?? '__manual__');
    try {
      const installed = await installUrlMutation.mutateAsync({
        url: clean,
        sha256,
        activate: true,
      });
      setNotice(
        `已安装并启用主题「${installed.name}」(v${installed.version || 'latest'})，后台已同步至面板探针与 CF KV`,
      );
    } catch (err) {
      setErrorState(err);
    } finally {
      setInstallingShort(null);
    }
  };

  const handleInstallMarketTheme = async (theme: KomariMarketTheme) => {
    const targetUrl = theme.download?.trim() || theme.url?.trim();
    if (!targetUrl) return;
    await handleInstallUrl(targetUrl, theme.sha256, theme.short);
  };

  const handleSaveMarketSource = async (overrideUrl?: string) => {
    setErrorState(null);
    setNotice(null);
    try {
      const res = await setMarketSourceMutation.mutateAsync(
        overrideUrl !== undefined ? overrideUrl : marketUrlInput.trim(),
      );
      setMarketUrlInput(res.market_url);
      await marketQuery.refetch();
      setNotice(`已更新主题市场源：${res.market_url}`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleUploadFile = async (file: File | undefined) => {
    if (!file) return;
    setErrorState(null);
    setNotice(null);
    try {
      const installed = await uploadMutation.mutateAsync({ file, activate: true });
      setNotice(
        `已上传并启用主题「${installed.name}」(v${installed.version || 'latest'})，后台已同步至 CF KV`,
      );
    } catch (err) {
      setErrorState(err);
    } finally {
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleActivate = async (short: string, label: string) => {
    setErrorState(null);
    setNotice(null);
    try {
      await activateMutation.mutateAsync(short);
      setNotice(`已切换公开探针主题为「${label}」，已部署的 CF Pages 探针将自动热切换无需重部署`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const handleDelete = async (theme: InstalledProbeTheme) => {
    const ok = await confirmAction({
      title: '卸载 Komari 主题',
      description: `确认卸载探针主题「${theme.name}」？若当前正在使用将自动切回内置默认主题。`,
      confirmText: '确认卸载',
    });
    if (!ok) return;
    setErrorState(null);
    setNotice(null);
    try {
      await deleteMutation.mutateAsync(theme.short);
      setNotice(`已卸载主题「${theme.name}」`);
    } catch (err) {
      setErrorState(err);
    }
  };

  const openSettings = (theme: InstalledProbeTheme) => {
    setEditingTheme(theme);
    setSettingsDraft({ ...(theme.settings ?? {}) });
  };

  const handleSaveSettings = async () => {
    if (!editingTheme) return;
    setErrorState(null);
    setNotice(null);
    try {
      await saveSettingsMutation.mutateAsync({
        short: editingTheme.short,
        settings: settingsDraft,
      });
      setEditingTheme(null);
      setNotice(`已保存「${editingTheme.name}」主题设置，并同步至面板探针与 CF KV`);
    } catch (err) {
      setErrorState(err);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      <FeedbackBanner
        error={errorState || themesQuery.error}
        success={notice}
        onDismiss={() => {
          setErrorState(null);
          setNotice(null);
        }}
      />

      {/* Top Header & Mode Switch */}
      <Card className="p-3.5 sm:p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div className="min-w-0">
            <div className="text-sm font-semibold text-foreground flex flex-wrap items-center gap-1.5 sm:gap-2">
              <Palette className="h-4 w-4 text-primary shrink-0" />
              <span>Komari 探针主题中心</span>
              <Pill variant="primary" className="max-w-full truncate">
                主题市场 v1.json · CF KV 热切换
              </Pill>
            </div>
            <p className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
              支持从 Komari 官方/自定义主题市场源一键安装，启用或修改主题配置后会自动将主题文件同步至 Cloudflare{' '}
              <code className="font-mono">PUBLIC_KV</code>，已部署到 CF Pages 的探针刷新即可热切换，无需重新部署。
            </p>
          </div>
          <Button variant="outline" size="sm" asChild className="w-full sm:w-auto shrink-0">
            <a href={probeUrl} target="_blank" rel="noreferrer">
              <ExternalLink className="h-3.5 w-3.5" />
              <span>打开公开探针 ({probeUrl})</span>
            </a>
          </Button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2.5 pt-1 border-t border-border/60">
          <SegmentedTabs
            value={subTab}
            onValueChange={setSubTab}
            tabs={[
              { key: 'market', label: `主题市场 (${marketThemes.length})` },
              { key: 'installed', label: `已安装 (${themes.length})` },
            ]}
          />
          <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <span>当前启用：</span>
            <Pill variant="success" className="font-mono">
              {activeTheme}
            </Pill>
          </div>
        </div>
      </Card>

      {/* TAB 1: Komari Theme Market (v1.json) */}
      {subTab === 'market' && (
        <div className="space-y-4">
          <Card className="p-3.5 sm:p-4 space-y-3">
            <div className="flex flex-col lg:flex-row lg:items-center gap-2">
              <div className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground shrink-0">
                <Store className="h-3.5 w-3.5 text-primary" />
                <span>主题市场源：</span>
              </div>
              <Input
                type="text"
                value={marketUrlInput}
                onChange={(e) => setMarketUrlInput(e.target.value)}
                placeholder={OFFICIAL_MARKET_URL}
                className="flex-1 font-mono min-w-0"
              />
              <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={setMarketSourceMutation.isPending || !marketUrlInput.trim()}
                  onClick={() => void handleSaveMarketSource()}
                >
                  {setMarketSourceMutation.isPending ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <RefreshCw className="h-3.5 w-3.5" />
                  )}
                  <span>保存并刷新</span>
                </Button>
                {marketUrlInput.trim() !== OFFICIAL_MARKET_URL && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={setMarketSourceMutation.isPending}
                    onClick={() => void handleSaveMarketSource('')}
                  >
                    恢复官方源
                  </Button>
                )}
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="relative flex-1 max-w-sm">
                <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <Input
                  type="text"
                  value={marketSearch}
                  onChange={(e) => setMarketSearch(e.target.value)}
                  placeholder="搜索主题名称、标识、作者或简介..."
                  className="pl-8"
                />
              </div>
              <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
                {marketQuery.data?.updated_at && (
                  <span className="tabular-nums">
                    源更新时间：{marketQuery.data.updated_at.slice(0, 10)}
                  </span>
                )}
                <Button
                  size="xs"
                  variant="ghost"
                  disabled={marketQuery.isFetching}
                  onClick={() => void marketQuery.refetch()}
                >
                  <RefreshCw
                    className={`h-3 w-3 ${marketQuery.isFetching ? 'animate-spin' : ''}`}
                  />
                  <span>刷新列表</span>
                </Button>
              </div>
            </div>
          </Card>

          {marketQuery.isLoading ? (
            <LoadingBar text="正在拉取 Komari 主题市场源..." />
          ) : marketQuery.error ? (
            <FeedbackBanner
              error={marketQuery.error}
              onDismiss={() => void marketQuery.refetch()}
            />
          ) : filteredMarketThemes.length === 0 ? (
            <EmptyState
              title="未找到匹配的主题"
              description="请尝试调整搜索关键词或检查主题市场源地址"
            />
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5 sm:gap-4">
              {filteredMarketThemes.map((item) => {
                const installed = installedByShort.get(item.short.toLowerCase());
                const isActive = Boolean(installed?.active);
                const hasUpdate = Boolean(
                  installed && item.version && installed.version && installed.version !== item.version,
                );
                const isThisInstalling =
                  installUrlMutation.isPending && installingShort === item.short;

                return (
                  <Card
                    key={`${item.short}-${item.version}`}
                    className={`overflow-hidden flex flex-col transition-all ${
                      isActive ? 'ring-2 ring-primary border-primary/50' : ''
                    }`}
                  >
                    <div className="h-36 bg-muted/40 border-b border-border relative flex items-center justify-center overflow-hidden">
                      {item.preview ? (
                        <img
                          src={item.preview}
                          alt={item.name}
                          loading="lazy"
                          className="w-full h-full object-cover"
                          onError={(e) => {
                            e.currentTarget.style.display = 'none';
                          }}
                        />
                      ) : (
                        <Palette className="h-7 w-7 text-muted-foreground/40" />
                      )}
                      <div className="absolute top-2.5 right-2.5 flex items-center gap-1">
                        {isActive ? (
                          <Pill variant="success" className="shadow-sm">
                            当前启用
                          </Pill>
                        ) : installed ? (
                          <Pill variant="primary" className="shadow-sm">
                            {hasUpdate ? '可更新' : '已安装'}
                          </Pill>
                        ) : null}
                        {item.version && (
                          <Pill variant="muted" className="font-mono bg-card/90 backdrop-blur">
                            v{item.version}
                          </Pill>
                        )}
                      </div>
                    </div>

                    <div className="p-3.5 flex-1 flex flex-col justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-sm text-foreground truncate">
                            {item.name}
                          </span>
                          <span className="font-mono text-[10px] text-muted-foreground shrink-0">
                            {item.short}
                          </span>
                        </div>
                        {item.author && (
                          <div className="text-[11px] text-muted-foreground">
                            作者：{item.author}
                          </div>
                        )}
                        {item.description && (
                          <p className="text-[11px] text-muted-foreground line-clamp-2 leading-relaxed">
                            {item.description}
                          </p>
                        )}
                      </div>

                      <div className="flex items-center justify-between gap-1.5 pt-2 border-t border-border/60">
                        {isActive && !hasUpdate ? (
                          <Button variant="secondary" size="xs" disabled>
                            <Check className="h-3 w-3" />
                            <span>已启用</span>
                          </Button>
                        ) : installed && !hasUpdate ? (
                          <Button
                            size="xs"
                            disabled={activateMutation.isPending}
                            onClick={() => void handleActivate(installed.short, installed.name)}
                          >
                            <span>启用主题</span>
                          </Button>
                        ) : (
                          <Button
                            size="xs"
                            disabled={installUrlMutation.isPending}
                            onClick={() => void handleInstallMarketTheme(item)}
                          >
                            {isThisInstalling ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <Download className="h-3 w-3" />
                            )}
                            <span>
                              {isThisInstalling
                                ? '安装中...'
                                : hasUpdate
                                  ? `更新至 v${item.version}`
                                  : '安装并启用'}
                            </span>
                          </Button>
                        )}

                        <div className="flex items-center gap-1">
                          {installed &&
                            installed.configuration?.type === 'managed' &&
                            (installed.configuration.data?.length ?? 0) > 0 && (
                              <Button
                                variant="outline"
                                size="xs"
                                onClick={() => openSettings(installed)}
                              >
                                <Settings2 className="h-3 w-3" />
                                <span>配置</span>
                              </Button>
                            )}
                          {item.url && (
                            <Button variant="ghost" size="icon" className="h-7 w-7" asChild>
                              <a
                                href={item.url}
                                target="_blank"
                                rel="noreferrer"
                                title="查看 GitHub 仓库"
                              >
                                <ExternalLink className="h-3.5 w-3.5" />
                              </a>
                            </Button>
                          )}
                        </div>
                      </div>
                    </div>
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: Installed Themes + Manual URL / ZIP Upload */}
      {subTab === 'installed' && (
        <div className="space-y-4">
          <Card className="p-3.5 sm:p-4 space-y-2.5">
            <div className="font-semibold text-foreground">手动安装（GitHub 仓库 / .zip 直链 / 本地上传）</div>
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
              <Input
                type="text"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                placeholder="输入 GitHub 仓库地址（如 https://github.com/JettHayes/komari-aperture）或 .zip 直链"
                className="flex-1 font-mono min-w-0"
              />
              <div className="grid grid-cols-2 sm:flex sm:items-center gap-2 shrink-0">
                <Button
                  disabled={installUrlMutation.isPending || !repoUrl.trim()}
                  onClick={() => void handleInstallUrl()}
                  className="w-full sm:w-auto"
                >
                  {installUrlMutation.isPending && installingShort === '__manual__' ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Download className="h-3.5 w-3.5" />
                  )}
                  <span>
                    {installUrlMutation.isPending && installingShort === '__manual__'
                      ? '拉取安装中...'
                      : '从链接安装'}
                  </span>
                </Button>

                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".zip,application/zip"
                  className="hidden"
                  onChange={(e) => void handleUploadFile(e.target.files?.[0])}
                />
                <Button
                  variant="outline"
                  disabled={uploadMutation.isPending}
                  onClick={() => fileInputRef.current?.click()}
                  className="w-full sm:w-auto"
                >
                  {uploadMutation.isPending ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Upload className="h-3.5 w-3.5" />
                  )}
                  <span>上传 .zip</span>
                </Button>
              </div>
            </div>
          </Card>

          {themesQuery.isLoading ? (
            <LoadingBar text="正在读取已安装的探针主题..." />
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5 sm:gap-4">
              {themes.map((theme) => {
                const hasConfig = Boolean(
                  theme.configuration?.type === 'managed' &&
                    (theme.configuration.data?.length ?? 0) > 0,
                );
                return (
                  <Card
                    key={theme.short}
                    className={`overflow-hidden flex flex-col transition-all ${
                      theme.active ? 'ring-2 ring-primary border-primary/50' : ''
                    }`}
                  >
                    <div className="h-32 bg-muted/40 border-b border-border relative flex items-center justify-center overflow-hidden">
                      {theme.preview_url ? (
                        <img
                          src={theme.preview_url}
                          alt={theme.name}
                          className="w-full h-full object-cover"
                        />
                      ) : (
                        <div className="text-center space-y-1 px-4">
                          <Palette className="h-7 w-7 mx-auto text-muted-foreground/50" />
                          <div className="text-[11px] font-medium text-muted-foreground">
                            {theme.builtin ? 'Lite-Plus Built-in' : theme.short}
                          </div>
                        </div>
                      )}
                      <div className="absolute top-2.5 right-2.5 flex items-center gap-1">
                        {theme.active && (
                          <Pill variant="success" className="shadow-sm">
                            当前启用
                          </Pill>
                        )}
                        {theme.version && (
                          <Pill variant="muted" className="font-mono bg-card/90 backdrop-blur">
                            v{theme.version}
                          </Pill>
                        )}
                      </div>
                    </div>

                    <div className="p-3.5 flex-1 flex flex-col justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-sm text-foreground truncate">
                            {theme.name}
                          </span>
                          <span className="font-mono text-[10px] text-muted-foreground shrink-0">
                            {theme.short}
                          </span>
                        </div>
                        {theme.author && (
                          <div className="text-[11px] text-muted-foreground">
                            作者：{theme.author}
                          </div>
                        )}
                        {theme.description && (
                          <p className="text-[11px] text-muted-foreground line-clamp-2 leading-relaxed">
                            {theme.description}
                          </p>
                        )}
                      </div>

                      <div className="flex items-center justify-between gap-1.5 pt-2 border-t border-border/60">
                        <Button
                          variant={theme.active ? 'secondary' : 'default'}
                          size="xs"
                          disabled={theme.active || activateMutation.isPending}
                          onClick={() => void handleActivate(theme.short, theme.name)}
                        >
                          {theme.active && <Check className="h-3 w-3" />}
                          <span>{theme.active ? '已启用' : '启用主题'}</span>
                        </Button>
                        <div className="flex items-center gap-1">
                          {hasConfig && (
                            <Button
                              variant="outline"
                              size="xs"
                              onClick={() => openSettings(theme)}
                            >
                              <Settings2 className="h-3 w-3" />
                              <span>配置</span>
                            </Button>
                          )}
                          {theme.url && (
                            <Button variant="ghost" size="icon" className="h-7 w-7" asChild>
                              <a href={theme.url} target="_blank" rel="noreferrer" title="主题仓库">
                                <ExternalLink className="h-3.5 w-3.5" />
                              </a>
                            </Button>
                          )}
                          {!theme.builtin && (
                            <Button
                              variant="ghost"
                              size="icon"
                              className="h-7 w-7 text-muted-foreground hover:text-destructive hover:bg-destructive/10"
                              onClick={() => void handleDelete(theme)}
                              title="卸载主题"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </Button>
                          )}
                        </div>
                      </div>
                    </div>
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Live iframe preview when a custom Komari theme is active */}
      {activeTheme !== 'default' && (
        <Card className="overflow-hidden">
          <div className="px-3.5 sm:px-4 py-2.5 border-b border-border bg-muted/20 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <span className="font-semibold text-foreground shrink-0">实时运行预览</span>
              <Pill variant="primary" className="font-mono max-w-full truncate">
                {activeTheme} · {probeUrl}
              </Pill>
            </div>
            <Button variant="ghost" size="xs" asChild className="shrink-0">
              <a href={probeUrl} target="_blank" rel="noreferrer">
                <ExternalLink className="h-3 w-3" />
                <span>全屏打开</span>
              </a>
            </Button>
          </div>
          <iframe
            key={activeTheme}
            src={previewIframeSrc}
            title={`Komari Theme Preview: ${activeTheme}`}
            className="w-full h-[480px] sm:h-[620px] border-0 bg-background"
          />
        </Card>
      )}

      {/* Dynamic komari-theme.json Managed Settings Modal */}
      <Modal
        open={Boolean(editingTheme)}
        size="md"
        title={`主题设置 · ${editingTheme?.name ?? ''}`}
        subtitle="由 komari-theme.json configuration.data 自动生成的托管主题配置"
        onClose={() => setEditingTheme(null)}
        footer={
          <>
            <Button variant="outline" onClick={() => setEditingTheme(null)}>
              取消
            </Button>
            <Button
              disabled={saveSettingsMutation.isPending}
              onClick={() => void handleSaveSettings()}
            >
              {saveSettingsMutation.isPending ? '保存中...' : '保存主题配置'}
            </Button>
          </>
        }
      >
        <div className="space-y-3.5">
          {(editingTheme?.configuration?.data ?? []).map((row, idx) => {
            const label = resolveText(row.name, row.key || '');
            const help = resolveText(row.help);
            if (row.type === 'title') {
              return (
                <div
                  key={`title-${idx}`}
                  className="pt-2 first:pt-0 pb-1 border-b border-border text-xs font-semibold text-foreground"
                >
                  {label}
                </div>
              );
            }
            const fieldKey = row.key;
            if (!fieldKey) return null;
            const currentVal = settingsDraft[fieldKey] ?? row.default;

            if (row.type === 'switch') {
              return (
                <div
                  key={fieldKey}
                  className="flex items-center justify-between gap-3 rounded-lg border border-border bg-muted/25 px-3 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-foreground">{label}</div>
                    {help && <div className="text-[11px] text-muted-foreground mt-0.5">{help}</div>}
                  </div>
                  <Switch
                    checked={Boolean(currentVal)}
                    onChange={(next) =>
                      setSettingsDraft((prev) => ({ ...prev, [fieldKey]: next }))
                    }
                    ariaLabel={label}
                  />
                </div>
              );
            }

            if (row.type === 'select' && row.options) {
              const opts = row.options
                .split(',')
                .map((s) => s.trim())
                .filter(Boolean)
                .map((opt) => ({ value: opt, label: opt }));
              return (
                <div key={fieldKey} className="space-y-1.5">
                  <Label>{label}</Label>
                  <AppSelect
                    value={String(currentVal ?? opts[0]?.value ?? '')}
                    onValueChange={(v) => setSettingsDraft((prev) => ({ ...prev, [fieldKey]: v }))}
                    options={opts}
                    ariaLabel={label}
                  />
                  {help && <div className="text-[11px] text-muted-foreground">{help}</div>}
                </div>
              );
            }

            if (row.type === 'number') {
              return (
                <div key={fieldKey} className="space-y-1.5">
                  <Label>{label}</Label>
                  <NumberInput
                    value={Number(currentVal) || 0}
                    onChange={(v) => setSettingsDraft((prev) => ({ ...prev, [fieldKey]: v }))}
                    className="flex h-8 w-full rounded-md border border-input bg-card px-2.5 py-1.5 text-xs font-mono tabular-nums text-foreground shadow-sm transition-colors hover:border-foreground/30 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                  />
                  {help && <div className="text-[11px] text-muted-foreground">{help}</div>}
                </div>
              );
            }

            return (
              <div key={fieldKey} className="space-y-1.5">
                <Label>{label}</Label>
                <Input
                  type="text"
                  value={String(currentVal ?? '')}
                  onChange={(e) =>
                    setSettingsDraft((prev) => ({ ...prev, [fieldKey]: e.target.value }))
                  }
                />
                {help && <div className="text-[11px] text-muted-foreground">{help}</div>}
              </div>
            );
          })}
        </div>
      </Modal>
    </div>
  );
}
