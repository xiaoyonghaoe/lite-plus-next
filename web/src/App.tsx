import { useQueryClient } from '@tanstack/react-query';
import { Loader2 } from 'lucide-react';
import { lazy, Suspense, useEffect } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Toaster } from 'sonner';
import { authKeys, useInstallStatus, useMe } from './api/auth';
import { setUnauthorizedHandler } from './api/client';
import { ConfirmDialogHost } from './components/ui/confirm-dialog';
import { LoadingBar } from './components/ui/Feedback';
import { TooltipProvider } from './components/ui/overlays';
import { AppShell } from './layouts/AppShell';
import { InstallPage } from './pages/InstallPage';
import { LoginPage } from './pages/LoginPage';
import { PublicProbePage } from './pages/PublicProbePage';

// Route-level code splitting for all 15 management SPA views
const DashboardPage = lazy(() =>
  import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })),
);
const ServersPage = lazy(() =>
  import('./pages/ServersPage').then((m) => ({ default: m.ServersPage })),
);
const InboundsPage = lazy(() =>
  import('./pages/InboundsPage').then((m) => ({ default: m.InboundsPage })),
);
const OutboundsPage = lazy(() =>
  import('./pages/OutboundsPage').then((m) => ({ default: m.OutboundsPage })),
);
const RoutesPage = lazy(() =>
  import('./pages/RoutesPage').then((m) => ({ default: m.RoutesPage })),
);
const UsersPage = lazy(() =>
  import('./pages/UsersPage').then((m) => ({ default: m.UsersPage })),
);
const DecoyPage = lazy(() =>
  import('./pages/DecoyPage').then((m) => ({ default: m.DecoyPage })),
);
const StatsPage = lazy(() =>
  import('./pages/StatsPage').then((m) => ({ default: m.StatsPage })),
);
const MonitorPage = lazy(() =>
  import('./pages/MonitorPage').then((m) => ({ default: m.MonitorPage })),
);
const NotifyPage = lazy(() =>
  import('./pages/NotifyPage').then((m) => ({ default: m.NotifyPage })),
);
const BillingPage = lazy(() =>
  import('./pages/BillingPage').then((m) => ({ default: m.BillingPage })),
);
const FirewallPage = lazy(() =>
  import('./pages/FirewallPage').then((m) => ({ default: m.FirewallPage })),
);
const AiControlPage = lazy(() =>
  import('./pages/AiControlPage').then((m) => ({ default: m.AiControlPage })),
);
const SettingsCfPage = lazy(() =>
  import('./pages/SettingsCfPage').then((m) => ({ default: m.SettingsCfPage })),
);
const CfEdgePreviewPage = lazy(() =>
  import('./pages/CfEdgePreviewPage').then((m) => ({ default: m.CfEdgePreviewPage })),
);

function RootGate() {
  const qc = useQueryClient();
  const installQuery = useInstallStatus();
  const installed = installQuery.data?.installed;
  const meQuery = useMe(installed === true);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      qc.setQueryData(authKeys.me, null);
    });
    return () => setUnauthorizedHandler(null);
  }, [qc]);

  if (installQuery.isLoading || (installed === true && meQuery.isLoading)) {
    return (
      <div className="min-h-screen flex items-center justify-center gap-2 bg-background text-muted-foreground text-xs">
        <Loader2 className="h-4 w-4 animate-spin" />
        <span>正在加载控制面状态...</span>
      </div>
    );
  }

  if (installed === false) {
    return (
      <Routes>
        <Route path="/install" element={<InstallPage />} />
        <Route path="*" element={<Navigate to="/install" replace />} />
      </Routes>
    );
  }

  const me = meQuery.data;
  if (!me) {
    return (
      <Routes>
        <Route path="/" element={<PublicProbePage />} />
        <Route path="/probe" element={<PublicProbePage />} />
        <Route path="/login" element={<LoginPage />} />
        <Route path="/admin" element={<Navigate to="/login" replace />} />
        <Route path="/admin/*" element={<Navigate to="/login" replace />} />
        <Route path="/dashboard" element={<Navigate to="/login" replace />} />
        <Route path="/servers" element={<Navigate to="/login" replace />} />
        <Route path="/inbounds" element={<Navigate to="/login" replace />} />
        <Route path="/outbounds" element={<Navigate to="/login" replace />} />
        <Route path="/routes" element={<Navigate to="/login" replace />} />
        <Route path="/users" element={<Navigate to="/login" replace />} />
        <Route path="/decoy" element={<Navigate to="/login" replace />} />
        <Route path="/stats" element={<Navigate to="/login" replace />} />
        <Route path="/monitor" element={<Navigate to="/login" replace />} />
        <Route path="/notify" element={<Navigate to="/login" replace />} />
        <Route path="/billing" element={<Navigate to="/login" replace />} />
        <Route path="/firewall" element={<Navigate to="/login" replace />} />
        <Route path="/ai" element={<Navigate to="/login" replace />} />
        <Route path="/settings-cf" element={<Navigate to="/login" replace />} />
        <Route path="/cf-edge" element={<Navigate to="/login" replace />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    );
  }

  return (
    <Routes>
      <Route path="/" element={<PublicProbePage />} />
      <Route path="/probe" element={<PublicProbePage />} />
      <Route path="/login" element={<Navigate to="/dashboard" replace />} />
      <Route path="/admin" element={<Navigate to="/dashboard" replace />} />
      <Route path="/admin/*" element={<Navigate to="/dashboard" replace />} />
      <Route
        path="*"
        element={
          <AppShell me={me}>
            <Suspense fallback={<LoadingBar text="正在加载视图..." />}>
              <Routes>
                <Route path="/dashboard" element={<DashboardPage />} />
                <Route path="/servers" element={<ServersPage />} />
                <Route path="/inbounds" element={<InboundsPage />} />
                <Route path="/outbounds" element={<OutboundsPage />} />
                <Route path="/routes" element={<RoutesPage />} />
                <Route path="/users" element={<UsersPage />} />
                <Route path="/decoy" element={<DecoyPage />} />
                <Route path="/stats" element={<StatsPage />} />
                <Route path="/monitor" element={<MonitorPage />} />
                <Route path="/notify" element={<NotifyPage />} />
                <Route path="/billing" element={<BillingPage />} />
                <Route path="/firewall" element={<FirewallPage />} />
                <Route path="/ai" element={<AiControlPage />} />
                <Route path="/settings-cf" element={<SettingsCfPage />} />
                <Route path="/cf-edge" element={<CfEdgePreviewPage />} />
                <Route path="*" element={<Navigate to="/dashboard" replace />} />
              </Routes>
            </Suspense>
          </AppShell>
        }
      />
    </Routes>
  );
}

export function App() {
  return (
    <TooltipProvider delayDuration={200}>
      <BrowserRouter>
        <RootGate />
        <ConfirmDialogHost />
        <Toaster
          position="top-center"
          richColors
          closeButton
          toastOptions={{
            className: 'text-xs font-sans',
          }}
        />
      </BrowserRouter>
    </TooltipProvider>
  );
}
