import React from 'react';
import { App as AntdApp, ConfigProvider, Spin, theme } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { SystemProvider, useSystem } from './context/SystemContext';
import { ConsoleLayout } from './layouts/ConsoleLayout';
import { AccountsPage } from './pages/AccountsPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { DashboardPage } from './pages/DashboardPage';
import { LoginPage } from './pages/LoginPage';
import { ProxiesPage } from './pages/ProxiesPage';
import { SecurityGroupsPage } from './pages/SecurityGroupsPage';
import { SecurityPage } from './pages/SecurityPage';
import { ServersPage } from './pages/ServersPage';
import { SetupWizardPage } from './pages/SetupWizardPage';
import { SshCredentialsPage } from './pages/SshCredentialsPage';
import { TerminalPage } from './pages/TerminalPage';

const AppRoutes: React.FC = () => {
  const { status, loading, darkMode } = useSystem();

  if (loading || !status) {
    return (
      <div className="auth-shell" data-theme={darkMode ? 'dark' : 'light'}>
        <div className="auth-shell-grid" aria-hidden="true" />
        <div className="auth-shell-glow" aria-hidden="true" />
        <Spin size="large" />
      </div>
    );
  }

  if (!status.initialized) {
    return (
      <Routes>
        <Route path="/setup" element={<SetupWizardPage />} />
        <Route path="*" element={<Navigate to="/setup" replace />} />
      </Routes>
    );
  }

  if (!status.authenticated || status.vaultSealed) {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }

  return (
    <Routes>
      <Route element={<ConsoleLayout />}>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/accounts" element={<AccountsPage />} />
        <Route path="/servers" element={<ServersPage />} />
        <Route path="/security-groups" element={<SecurityGroupsPage />} />
        <Route path="/proxies" element={<ProxiesPage />} />
        <Route path="/terminal" element={<TerminalPage />} />
        <Route path="/ssh-credentials" element={<SshCredentialsPage />} />
        <Route path="/settings/security" element={<SecurityPage />} />
        <Route path="/settings/audit" element={<AuditLogsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
};

const ThemedShell: React.FC = () => {
  const { darkMode } = useSystem();
  return (
    <ConfigProvider
      locale={zhCN}
      theme={{
        algorithm: darkMode ? theme.darkAlgorithm : theme.defaultAlgorithm,
        components: {
          Layout: darkMode
            ? {
                siderBg: '#141414',
                triggerBg: '#1f1f1f',
                triggerColor: 'rgba(255, 255, 255, 0.85)',
              }
            : {
                siderBg: '#ffffff',
                triggerBg: '#ffffff',
                triggerColor: 'rgba(0, 0, 0, 0.88)',
              },
          Menu: darkMode
            ? {
                darkItemBg: '#141414',
                darkSubMenuItemBg: '#141414',
              }
            : {},
        },
      }}
    >
      <AntdApp>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </AntdApp>
    </ConfigProvider>
  );
};

export const App: React.FC = () => {
  return (
    <SystemProvider>
      <ThemedShell />
    </SystemProvider>
  );
};

export default App;
