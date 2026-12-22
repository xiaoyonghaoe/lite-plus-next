import {
  Activity,
  ArrowDownToLine,
  ArrowUpRight,
  BarChart3,
  Bell,
  Check,
  ChevronDown,
  Cloud,
  GitBranch,
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Palette,
  Radio,
  Server,
  ShieldCheck,
  Sun,
  Terminal,
  Users,
  Wallet,
  X,
} from 'lucide-react';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { touchSession, useHealth, useLogoutMutation, type MeResponse } from '@/api/auth';
import {
  useDecoySites,
  useInbounds,
  useMonitorTargets,
  useOutbounds,
  useProxyUsers,
  useRoutes,
  useServers,
  useStatsConfig,
} from '@/api/endpoints';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/overlays';
import { Pill, type PillVariant } from '@/components/ui/Pill';
import { useTheme } from '@/lib/theme';
import { cn } from '@/lib/utils';
import { NAV_GROUPS, findNavItemByPath, type ViewKey } from './nav';

interface AppShellProps {
  me: MeResponse;
  children: ReactNode;
}

function renderNavIcon(key: ViewKey): ReactNode {
  const cls = 'h-[18px] w-[18px] shrink-0';
  switch (key) {
    case 'dashboard':
      return <LayoutDashboard className={cls} />;
    case 'servers':
      return <Server className={cls} />;
    case 'inbounds':
      return <ArrowDownToLine className={cls} />;
    case 'outbounds':
      return <ArrowUpRight className={cls} />;
    case 'routes':
      return <GitBranch className={cls} />;
    case 'users':
      return <Users className={cls} />;
    case 'decoy':
      return <Globe className={cls} />;
    case 'stats':
      return <BarChart3 className={cls} />;
    case 'monitor':
      return <Activity className={cls} />;
    case 'notify':
      return <Bell className={cls} />;
    case 'billing':
      return <Wallet className={cls} />;
    case 'firewall':
      return <ShieldCheck className={cls} />;
    case 'ai':
      return <Terminal className={cls} />;
    case 'settings_cf':
      return <KeyRound className={cls} />;
    case 'cf_edge':
      return <Cloud className={cls} />;
  }
}

export function AppShell({ me, children }: AppShellProps) {
  const location = useLocation();
  const activeItem = findNavItemByPath(location.pathname);
  const { data: health } = useHealth();
  const serversQuery = useServers();
  const inboundsQuery = useInbounds();
  const outboundsQuery = useOutbounds();
  const routesQuery = useRoutes();
  const usersQuery = useProxyUsers();
  const decoysQuery = useDecoySites();
  const monitorQuery = useMonitorTargets('latency');
  const statsConfigQuery = useStatsConfig();
  const logoutMutation = useLogoutMutation();
  const lastTouchRef = useRef<number>(0);

  // Slide idle session expiration while admin is actively interacting with the panel.
  useEffect(() => {
    const MIN_TOUCH_INTERVAL_MS = 5 * 60 * 1000;
    const maybeTouch = (force = false) => {
      if (document.visibilityState === 'hidden') return;
      const now = Date.now();
      if (!force && now - lastTouchRef.current < MIN_TOUCH_INTERVAL_MS) return;
      lastTouchRef.current = now;
      void touchSession().catch(() => {
        // 401 is handled globally by setUnauthorizedHandler -> redirect to /login
      });
    };

    maybeTouch(true);
    const onActivity = () => maybeTouch(false);
    window.addEventListener('pointerdown', onActivity, { passive: true });
    window.addEventListener('keydown', onActivity, { passive: true });
    const timer = window.setInterval(() => maybeTouch(false), MIN_TOUCH_INTERVAL_MS);
    return () => {
      window.removeEventListener('pointerdown', onActivity);
      window.removeEventListener('keydown', onActivity);
      window.clearInterval(timer);
    };
  }, [location.pathname]);

  const [mobileOpen, setMobileOpen] = useState(false);
  const {
    colorTheme,
    darkMode,
    themeOption,
    activeSwatch,
    themes,
    setColorTheme,
    toggleDarkMode,
  } = useTheme();

  const servers = serversQuery.data ?? [];
  const totalNodes = servers.length;
  const onlineNodes =
    totalNodes > 0 ? servers.filter((s) => s.online).length : (health?.online_nodes ?? 0);
  const enabledDecoys = (decoysQuery.data ?? []).filter((d) => d.enabled).length;
  const totalDecoys = (decoysQuery.data ?? []).length;

  const getSidebarBadge = (
    key: ViewKey,
    fallback?: string,
    fallbackVariant?: PillVariant,
  ): { text: string; variant: PillVariant } | null => {
    switch (key) {
      case 'dashboard':
        if (totalNodes > 0) {
          return {
            text: `${onlineNodes}/${totalNodes}`,
            variant: onlineNodes === totalNodes ? 'success' : 'warning',
          };
        }
        return null;
      case 'servers':
        return totalNodes > 0 ? { text: String(totalNodes), variant: 'muted' } : null;
      case 'inbounds':
        return inboundsQuery.data ? { text: String(inboundsQuery.data.length), variant: 'muted' } : null;
      case 'outbounds':
        return outboundsQuery.data
          ? { text: String(outboundsQuery.data.length), variant: 'muted' }
          : null;
      case 'routes':
        return routesQuery.data ? { text: String(routesQuery.data.length), variant: 'muted' } : null;
      case 'users':
        return usersQuery.data ? { text: String(usersQuery.data.length), variant: 'muted' } : null;
      case 'decoy':
        return totalDecoys > 0
          ? { text: `${enabledDecoys}/${totalDecoys}`, variant: 'success' }
          : null;
      case 'stats':
        if (statsConfigQuery.data !== undefined) {
          return statsConfigQuery.data.stats_enabled
            ? { text: '开启', variant: 'success' }
            : { text: '关闭', variant: 'muted' };
        }
        return null;
      case 'monitor':
        return monitorQuery.data
          ? { text: String(monitorQuery.data.length), variant: 'primary' }
          : null;
      default:
        return fallback ? { text: fallback, variant: fallbackVariant ?? 'muted' } : null;
    }
  };

  const topbarBadgeText =
    activeItem.key === 'dashboard' && totalNodes > 0
      ? onlineNodes === totalNodes
        ? `全部节点在线 ${onlineNodes}/${totalNodes}`
        : `节点在线 ${onlineNodes}/${totalNodes}`
      : activeItem.badgeText;

  const topbarBadgeVariant: PillVariant =
    activeItem.key === 'dashboard' && totalNodes > 0 && onlineNodes < totalNodes
      ? 'warning'
      : activeItem.badgeVariant;

  const wssRatio = totalNodes > 0 ? `${onlineNodes}/${totalNodes}` : `${onlineNodes}`;
  const adminName = me.admin?.username ?? 'admin';

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-background text-foreground">
      {/* Mobile Top Bar */}
      <header className="lg:hidden sticky top-0 z-30 flex items-center justify-between px-4 h-14 bg-card/95 backdrop-blur border-b border-border">
        <div className="flex items-center gap-2.5">
          <Button
            variant="outline"
            size="icon"
            className="h-8 w-8"
            onClick={() => setMobileOpen(true)}
            aria-label="打开菜单"
          >
            <Menu className="h-4 w-4" />
          </Button>
          <span className="font-bold tracking-tight text-sm">Lite-Plus Next</span>
        </div>
        <Pill variant="success" className="tabular-nums">
          WSS {wssRatio}
        </Pill>
      </header>

      {/* Mobile Sidebar Backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 modal-backdrop lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Left Sidebar (shadcn/ui Sidebar aesthetic · 4 Groups · 15 Menus) */}
      <aside
        className={cn(
          'fixed lg:sticky top-0 left-0 z-50 lg:z-20 h-screen w-[272px] shrink-0 bg-[var(--sidebar)] border-r border-border flex flex-col transform transition-transform duration-200',
          mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0',
        )}
      >
        <div className="px-4 h-16 border-b border-border flex items-center justify-between shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <div className="h-8 w-8 rounded-lg bg-primary text-primary-foreground flex items-center justify-center font-bold text-sm shadow-sm shrink-0">
              L+
            </div>
            <div className="min-w-0">
              <div className="text-[15px] font-bold leading-tight tracking-tight truncate">
                Lite-Plus Next
              </div>
              <div className="text-xs text-muted-foreground truncate mt-0.5">sing-box + Xray</div>
            </div>
          </div>
          <Button
            variant="ghost"
            size="icon"
            className="lg:hidden h-8 w-8"
            onClick={() => setMobileOpen(false)}
            aria-label="关闭菜单"
          >
            <X className="h-4 w-4" />
          </Button>
        </div>

        <nav className="flex-1 overflow-y-auto scrollbar-thin px-3 py-4 space-y-5">
          {NAV_GROUPS.map((group) => (
            <div key={group.title} className="space-y-1">
              <div className="text-xs font-semibold tracking-wide px-3 pb-1 text-muted-foreground">
                {group.title}
              </div>
              <div className="space-y-1">
                {group.items.map((item) => {
                  const badge = getSidebarBadge(
                    item.key,
                    item.sidebarBadge,
                    item.sidebarBadgeVariant,
                  );
                  return (
                    <NavLink
                      key={item.key}
                      to={item.path}
                      onClick={() => setMobileOpen(false)}
                      className={({ isActive }) =>
                        cn(
                          'nav-item w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm text-left transition-colors',
                          isActive ? 'nav-active' : 'text-muted-foreground hover:text-foreground',
                        )
                      }
                    >
                      <span className="flex items-center gap-3 min-w-0">
                        {renderNavIcon(item.key)}
                        <span className="truncate">{item.label}</span>
                      </span>
                      {badge && (
                        <Pill variant={badge.variant} className="text-[11px] px-2 py-0.5 tabular-nums">
                          {badge.text}
                        </Pill>
                      )}
                    </NavLink>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="p-3 border-t border-border space-y-2.5 text-xs shrink-0">
          <div className="px-3 py-2.5 rounded-lg bg-muted/60 border border-border flex items-center justify-between">
            <div className="min-w-0">
              <div className="font-medium text-xs text-foreground">Agent 沙箱状态</div>
              <div className="text-[11px] text-muted-foreground mt-0.5">lite-agent · 零 root</div>
            </div>
            <span
              className={cn(
                'h-2.5 w-2.5 rounded-full shrink-0',
                onlineNodes > 0
                  ? 'bg-[var(--success)]'
                  : totalNodes > 0
                    ? 'bg-[var(--warning)]'
                    : 'bg-muted-foreground',
              )}
            />
          </div>
          <div className="space-y-1.5 lg:hidden">
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="outline"
                  size="sm"
                  className="w-full h-8 justify-between px-2.5"
                  aria-label="切换主题配色"
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <Palette className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                    <span
                      className="h-2.5 w-2.5 rounded-full shrink-0 ring-1 ring-black/15 dark:ring-white/25"
                      style={{ backgroundColor: activeSwatch }}
                    />
                    <span className="truncate">{themeOption.name}</span>
                  </span>
                  <ChevronDown className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="start" side="top" className="w-52">
                <DropdownMenuLabel>主题配色</DropdownMenuLabel>
                <DropdownMenuSeparator />
                {themes.map((t) => {
                  const swatch = darkMode ? t.darkSwatch : t.lightSwatch;
                  const active = t.id === colorTheme;
                  return (
                    <DropdownMenuItem
                      key={t.id}
                      onSelect={() => setColorTheme(t.id)}
                      className="justify-between py-2"
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <span
                          className="h-3.5 w-3.5 rounded-full shrink-0 ring-1 ring-black/15 dark:ring-white/25"
                          style={{ backgroundColor: swatch }}
                        />
                        <span className={cn('truncate', active && 'font-semibold text-foreground')}>
                          {t.name}
                        </span>
                      </span>
                      {active && <Check className="h-3.5 w-3.5 text-primary shrink-0" />}
                    </DropdownMenuItem>
                  );
                })}
              </DropdownMenuContent>
            </DropdownMenu>
            <div className="flex items-center gap-1.5">
              <Button
                variant="outline"
                size="sm"
                className="flex-1 h-8"
                onClick={toggleDarkMode}
              >
                {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
                <span>{darkMode ? '浅色' : '暗色'}</span>
              </Button>
              <Button
                variant="outline"
                size="sm"
                className="flex-1 h-8 text-[var(--error)]"
                onClick={() => logoutMutation.mutate()}
                disabled={logoutMutation.isPending}
              >
                <LogOut className="h-3.5 w-3.5" />
                <span>退出</span>
              </Button>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="hidden lg:flex sticky top-0 z-20 h-16 items-center justify-between px-6 bg-card/85 backdrop-blur border-b border-border shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <h1 className="text-base font-semibold tracking-tight truncate">
              {activeItem.pageTitle}
            </h1>
            <Pill variant={topbarBadgeVariant} className="tabular-nums">
              {topbarBadgeText}
            </Pill>
          </div>
          <div className="flex items-center gap-2 text-xs">
            <div className="inline-flex items-center gap-1.5 h-8 px-2.5 rounded-md border border-border bg-background text-muted-foreground tabular-nums">
              <Radio
                className={cn(
                  'h-3.5 w-3.5',
                  onlineNodes > 0 ? 'text-[var(--success)]' : 'text-muted-foreground',
                )}
              />
              <span>WSS {wssRatio} 在线</span>
            </div>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  variant="outline"
                  size="default"
                  className="h-8 gap-2 px-2.5"
                  title="切换主题配色"
                  aria-label="切换主题配色"
                >
                  <Palette className="h-3.5 w-3.5 text-muted-foreground" />
                  <span
                    className="h-2.5 w-2.5 rounded-full shrink-0 ring-1 ring-black/15 dark:ring-white/25"
                    style={{ backgroundColor: activeSwatch }}
                  />
                  <span>{themeOption.name}</span>
                  <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-52">
                <DropdownMenuLabel>主题配色</DropdownMenuLabel>
                <DropdownMenuSeparator />
                {themes.map((t) => {
                  const swatch = darkMode ? t.darkSwatch : t.lightSwatch;
                  const active = t.id === colorTheme;
                  return (
                    <DropdownMenuItem
                      key={t.id}
                      onSelect={() => setColorTheme(t.id)}
                      className="justify-between py-2"
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <span
                          className="h-3.5 w-3.5 rounded-full shrink-0 ring-1 ring-black/15 dark:ring-white/25"
                          style={{ backgroundColor: swatch }}
                        />
                        <span className={cn('truncate', active && 'font-semibold text-foreground')}>
                          {t.name}
                        </span>
                      </span>
                      {active && <Check className="h-3.5 w-3.5 text-primary shrink-0" />}
                    </DropdownMenuItem>
                  );
                })}
              </DropdownMenuContent>
            </DropdownMenu>
            <Button
              variant="outline"
              size="icon"
              onClick={toggleDarkMode}
              title="切换深色/浅色主题"
              aria-label="切换深色/浅色主题"
              className="h-8 w-8"
            >
              {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="default" className="gap-1.5">
                  <span className="h-4 w-4 rounded-full bg-primary text-primary-foreground inline-flex items-center justify-center text-[10px] font-semibold uppercase">
                    {adminName.slice(0, 1)}
                  </span>
                  <span>{adminName}</span>
                  <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuLabel>管理员 · {adminName}</DropdownMenuLabel>
                <DropdownMenuSeparator />
                <DropdownMenuItem onSelect={toggleDarkMode}>
                  {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
                  <span>切换为{darkMode ? '浅色' : '深色'}模式</span>
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  className="text-[var(--error)] focus:text-[var(--error)]"
                  disabled={logoutMutation.isPending}
                  onSelect={() => logoutMutation.mutate()}
                >
                  <LogOut className="h-3.5 w-3.5" />
                  <span>退出登录</span>
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </header>

        <main className="flex-1 px-4 py-4 sm:px-5 sm:py-5 lg:px-6 lg:py-5 w-full space-y-5">
          {children}
        </main>
      </div>
    </div>
  );
}
