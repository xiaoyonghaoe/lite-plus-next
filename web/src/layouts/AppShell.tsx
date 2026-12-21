import { useEffect, useState, type ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { useHealth, useLogoutMutation, type MeResponse } from '../api/auth';
import { Pill } from '../components/ui/Pill';
import { NAV_GROUPS, findNavItemByPath } from './nav';

interface AppShellProps {
  me: MeResponse;
  children: ReactNode;
}

export function AppShell({ me, children }: AppShellProps) {
  const location = useLocation();
  const activeItem = findNavItemByPath(location.pathname);
  const { data: health } = useHealth();
  const logoutMutation = useLogoutMutation();

  const [mobileOpen, setMobileOpen] = useState(false);
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    return window.localStorage.getItem('lite-plus-theme') === 'dark';
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    window.localStorage.setItem('lite-plus-theme', darkMode ? 'dark' : 'light');
  }, [darkMode]);

  const onlineNodes = health?.online_nodes ?? 0;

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
        <Pill variant="success">WSS {onlineNodes}</Pill>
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
              <div className="space-y-0.5">
                {group.items.map((item) => (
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
                    <span className="truncate">{item.label}</span>
                    {item.sidebarBadge && (
                      <Pill variant={item.sidebarBadgeVariant ?? 'muted'} className="px-1.5 py-0 text-[10px]">
                        {item.sidebarBadge}
                      </Pill>
                    )}
                  </NavLink>
                ))}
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
            <span className="w-2.5 h-2.5 rounded-full bg-[var(--success)]" />
          </div>
          <div className="flex items-center gap-2">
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
            <Pill variant={activeItem.badgeVariant}>{activeItem.badgeText}</Pill>
          </div>
          <div className="flex items-center gap-2.5 text-xs">
            <span className="px-2.5 py-1.5 rounded-lg border border-[var(--border)] text-[var(--muted-foreground)] tabular-nums">
              Agent WSS · {onlineNodes} 在线
            </span>
            <span className="px-2.5 py-1.5 rounded-lg border border-[var(--border)] text-[var(--muted-foreground)] tabular-nums">
              v{health?.version ?? '2.0.0-m1'}
            </span>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-7 max-w-[1380px] w-full mx-auto space-y-5">
          {children}
        </main>
      </div>
    </div>
  );
}
