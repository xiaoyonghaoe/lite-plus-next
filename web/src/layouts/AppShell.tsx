import { useEffect, useRef, useState, type ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { touchSession, useHealth, useLogoutMutation, type MeResponse } from '../api/auth';
import {
  useDecoySites,
  useInbounds,
  useMonitorTargets,
  useOutbounds,
  useProxyUsers,
  useRoutes,
  useServers,
  useStatsConfig,
} from '../api/endpoints';
import type { PillVariant } from '../components/ui/Pill';
import { NAV_GROUPS, findNavItemByPath, type ViewKey } from './nav';

interface AppShellProps {
  me: MeResponse;
  children: ReactNode;
}

const pillClassMap: Record<PillVariant, string> = {
  primary: 'pill-primary',
  success: 'pill-success',
  warning: 'pill-warning',
  error: 'pill-error',
  muted: 'pill-muted',
};

function renderNavIcon(key: ViewKey): ReactNode {
  const svgProps = {
    className: 'w-4 h-4 shrink-0',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: '1.8',
    viewBox: '0 0 24 24',
    'aria-hidden': true as const,
  };

  switch (key) {
    case 'dashboard':
      return (
        <svg {...svgProps}>
          <rect x="3" y="3" width="7" height="7" rx="1.5" />
          <rect x="14" y="3" width="7" height="7" rx="1.5" />
          <rect x="3" y="14" width="7" height="7" rx="1.5" />
          <rect x="14" y="14" width="7" height="7" rx="1.5" />
        </svg>
      );
    case 'servers':
      return (
        <svg {...svgProps}>
          <rect x="3" y="4" width="18" height="6" rx="1.5" />
          <rect x="3" y="14" width="18" height="6" rx="1.5" />
          <circle cx="7" cy="7" r="1" />
          <circle cx="7" cy="17" r="1" />
        </svg>
      );
    case 'inbounds':
      return (
        <svg {...svgProps}>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M12 3v12m0 0l-4-4m4 4l4-4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"
          />
        </svg>
      );
    case 'outbounds':
      return (
        <svg {...svgProps}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M13 7h8m0 0v8m0-8l-8 8-4-4-6 6" />
        </svg>
      );
    case 'routes':
      return (
        <svg {...svgProps}>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M9 20l-5.447-2.724A1 1 0 013 16.382V5.618a1 1 0 011.447-.894L9 7m0 13l6-3m-6 3V7m6 10l4.553 2.276A1 1 0 0021 18.382V7.618a1 1 0 00-.553-.894L15 4m0 13V4m0 0L9 7"
          />
        </svg>
      );
    case 'users':
      return (
        <svg {...svgProps}>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0z"
          />
        </svg>
      );
    case 'decoy':
      return (
        <svg {...svgProps}>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9"
          />
        </svg>
      );
    case 'stats':
      return (
        <svg {...svgProps}>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z"
          />
        </svg>
      );
    case 'monitor':
      return (
        <svg {...svgProps}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M3 12h4l3-7 4 14 3-7h4" />
        </svg>
      );
    case 'notify':
      return (
        <svg {...svgProps}>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9"
          />
        </svg>
      );
    case 'billing':
      return (
        <svg {...svgProps}>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M12 8c-1.657 0-3 .895-3 2s1.343 2 3 2 3 .895 3 2-1.343 2-3 2m0-8c1.11 0 2.08.402 2.599 1M12 8V7m0 1v8m0 0v1m0-1c-1.11 0-2.08-.402-2.599-1M21 12a9 9 0 11-18 0 9 9 0 0118 0z"
          />
        </svg>
      );
    case 'firewall':
      return (
        <svg {...svgProps}>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"
          />
        </svg>
      );
    case 'ai':
      return (
        <svg {...svgProps}>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z"
          />
        </svg>
      );
    case 'settings_cf':
      return (
        <svg {...svgProps}>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z"
          />
        </svg>
      );
    case 'cf_edge':
      return (
        <svg {...svgProps}>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M3 15a4 4 0 004 4h9a5 5 0 10-.1-9.999 5.002 5.002 0 10-9.78 2.096A4.001 4.001 0 003 15z"
          />
        </svg>
      );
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
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    return window.localStorage.getItem('lite-plus-theme') === 'dark';
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    window.localStorage.setItem('lite-plus-theme', darkMode ? 'dark' : 'light');
  }, [darkMode]);

  const servers = serversQuery.data ?? [];
  const totalNodes = servers.length;
  const onlineNodes = totalNodes > 0 ? servers.filter((s) => s.online).length : (health?.online_nodes ?? 0);
  const enabledDecoys = (decoysQuery.data ?? []).filter((d) => d.enabled).length;
  const totalDecoys = (decoysQuery.data ?? []).length;

  const getSidebarBadge = (key: ViewKey, fallback?: string, fallbackVariant?: PillVariant): { text: string; variant: PillVariant } | null => {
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
        return outboundsQuery.data ? { text: String(outboundsQuery.data.length), variant: 'muted' } : null;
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
        return monitorQuery.data ? { text: String(monitorQuery.data.length), variant: 'primary' } : null;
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

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-[var(--background)] text-[var(--foreground)]">
      {/* Mobile Top Bar */}
      <header className="lg:hidden sticky top-0 z-30 flex items-center justify-between px-4 py-3 bg-[var(--sidebar)] border-b border-[var(--border)]">
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            className="p-1.5 rounded-lg border border-[var(--border)] text-[var(--foreground)]"
            aria-label="打开菜单"
          >
            <svg className="w-5 h-5" fill="none" stroke="currentColor" strokeWidth="2" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" d="M4 6h16M4 12h16M4 18h16" />
            </svg>
          </button>
          <span className="font-semibold tracking-tight text-sm">Lite-Plus Next</span>
        </div>
        <span className="text-xs px-2 py-1 rounded-full pill-success tabular-nums">WSS {wssRatio}</span>
      </header>

      {/* Mobile Sidebar Backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 modal-backdrop lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Left Sidebar (Exact 4-Group 15-Menu Structure) */}
      <aside
        className={`fixed lg:sticky top-0 left-0 z-50 lg:z-20 h-screen w-64 shrink-0 bg-[var(--sidebar)] border-r border-[var(--border)] flex flex-col transform transition-transform duration-200 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div className="px-4 py-4 border-b border-[var(--border)] flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-[var(--primary)] text-[var(--primary-foreground)] flex items-center justify-center font-bold text-sm shadow-sm">
              L+
            </div>
            <div>
              <div className="font-semibold text-sm leading-tight">Lite-Plus Next</div>
              <div className="text-xs text-[var(--muted-foreground)]">Go 全栈 · sing-box + Xray</div>
            </div>
          </div>
          <button
            type="button"
            className="lg:hidden p-1 text-[var(--muted-foreground)]"
            onClick={() => setMobileOpen(false)}
            aria-label="关闭菜单"
          >
            ✕
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto scrollbar-thin px-3 py-3 space-y-1 text-xs">
          {NAV_GROUPS.map((group, groupIdx) => (
            <div key={group.title} className={groupIdx > 0 ? 'pt-3.5' : ''}>
              <div className="px-2.5 pb-1 text-[11px] text-[var(--muted-foreground)] font-medium uppercase tracking-wider">
                {group.title}
              </div>
              <div className="space-y-1">
                {group.items.map((item) => {
                  const badge = getSidebarBadge(item.key, item.sidebarBadge, item.sidebarBadgeVariant);
                  return (
                    <NavLink
                      key={item.key}
                      to={item.path}
                      onClick={() => setMobileOpen(false)}
                      className={({ isActive }) =>
                        `nav-item w-full flex items-center justify-between px-3 py-2 rounded-lg text-left transition ${
                          isActive ? 'nav-active' : 'text-[var(--foreground)]'
                        }`
                      }
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        {renderNavIcon(item.key)}
                        <span className="truncate">{item.label}</span>
                      </span>
                      {badge && (
                        <span
                          className={`px-1.5 py-0.5 rounded tabular-nums ${pillClassMap[badge.variant]}`}
                        >
                          {badge.text}
                        </span>
                      )}
                    </NavLink>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="p-3 border-t border-[var(--border)] space-y-2 text-xs">
          <div className="p-2.5 rounded-lg bg-[var(--card)] border border-[var(--card-border)] flex items-center justify-between">
            <div>
              <div className="font-medium">Agent 沙箱状态</div>
              <div className="text-[var(--muted-foreground)] mt-0.5">lite-agent · 零 root</div>
            </div>
            <span
              className={`w-2.5 h-2.5 rounded-full ${
                onlineNodes > 0
                  ? 'bg-[var(--success)]'
                  : totalNodes > 0
                    ? 'bg-[var(--warning)]'
                    : 'bg-[var(--muted-foreground)]'
              }`}
            />
          </div>
          <div className="flex lg:hidden items-center gap-2">
            <button
              type="button"
              onClick={() => setDarkMode((prev) => !prev)}
              className="flex-1 px-2.5 py-2 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)] transition text-center"
            >
              {darkMode ? '☀️ 浅色' : '🌙 暗色'}
            </button>
            <button
              type="button"
              onClick={() => logoutMutation.mutate()}
              disabled={logoutMutation.isPending}
              className="flex-1 px-2.5 py-2 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--error)] hover:text-[var(--error)] transition text-center"
            >
              退出 ({me.admin?.username ?? 'admin'})
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="hidden lg:flex sticky top-0 z-20 items-center justify-between px-6 py-3.5 bg-[var(--card)] border-b border-[var(--border)]">
          <div className="flex items-center gap-3 min-w-0">
            <h1 className="text-base font-semibold tracking-tight truncate">{activeItem.pageTitle}</h1>
            <span
              className={`text-xs px-2.5 py-0.5 rounded-full tabular-nums ${pillClassMap[topbarBadgeVariant]}`}
            >
              {topbarBadgeText}
            </span>
          </div>
          <div className="flex items-center gap-2.5 text-xs">
            <span className="px-2.5 py-1.5 rounded-lg border border-[var(--border)] text-[var(--muted-foreground)] tabular-nums">
              Agent WSS · {wssRatio} 在线
            </span>
            <button
              type="button"
              onClick={() => setDarkMode((prev) => !prev)}
              className="px-2.5 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--primary)] text-[var(--foreground)] transition"
              title="切换深色/浅色主题"
            >
              {darkMode ? '☀️ 浅色' : '🌙 暗色'}
            </button>
            <button
              type="button"
              onClick={() => logoutMutation.mutate()}
              disabled={logoutMutation.isPending}
              className="px-2.5 py-1.5 rounded-lg border border-[var(--border)] bg-[var(--card)] hover:border-[var(--error)] hover:text-[var(--error)] text-[var(--muted-foreground)] transition"
            >
              退出 ({me.admin?.username ?? 'admin'})
            </button>
          </div>
        </header>

        <main className="flex-1 px-4 py-4 sm:px-5 sm:py-5 lg:px-6 lg:py-6 w-full space-y-5">
          {children}
        </main>
      </div>
    </div>
  );
}
