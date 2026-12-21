import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { useInstallStatus, useMe } from './api/auth';
import { AppShell } from './layouts/AppShell';
import { ALL_NAV_ITEMS } from './layouts/nav';
import { InstallPage } from './pages/InstallPage';
import { LoginPage } from './pages/LoginPage';
import { PlaceholderView } from './pages/PlaceholderView';

function RootGate() {
  const installQuery = useInstallStatus();
  const installed = installQuery.data?.installed;
  const meQuery = useMe(installed === true);

  if (installQuery.isLoading || (installed === true && meQuery.isLoading)) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[var(--background)] text-[var(--muted-foreground)] text-xs">
        正在加载控制面状态...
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
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }

  return (
    <AppShell me={me}>
      <Routes>
        {ALL_NAV_ITEMS.map((item) => (
          <Route key={item.key} path={item.path} element={<PlaceholderView item={item} />} />
        ))}
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Routes>
    </AppShell>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <RootGate />
    </BrowserRouter>
  );
}
