import React from 'react';
import { MoonOutlined, SunOutlined } from '@ant-design/icons';
import { Switch, theme } from 'antd';
import { useSystem } from '../context/SystemContext';

interface AuthShellProps {
  children: React.ReactNode;
  maxWidth?: number;
  title?: string;
}

/**
 * Shared centered authentication layout with subtle grid/glow background,
 * custom brand logo, theme toggle, and elevated card container.
 */
export const AuthShell: React.FC<AuthShellProps> = ({
  children,
  maxWidth = 440,
  title = 'Cloud Server Manager',
}) => {
  const { darkMode, setDarkMode } = useSystem();
  const { token } = theme.useToken();

  return (
    <div
      className="auth-shell"
      data-theme={darkMode ? 'dark' : 'light'}
      style={{ '--auth-primary': token.colorPrimary } as React.CSSProperties}
    >
      <div className="auth-shell-grid" aria-hidden="true" />
      <div className="auth-shell-glow" aria-hidden="true" />

      <div className="auth-theme-toggle">
        <Switch
          size="small"
          checked={darkMode}
          onChange={setDarkMode}
          checkedChildren={<MoonOutlined />}
          unCheckedChildren={<SunOutlined />}
          aria-label="切换暗黑模式"
        />
      </div>

      <main className="auth-shell-content" style={{ maxWidth }}>
        <section className="auth-card">
          <header className="auth-brand-header">
            <div className="auth-brand-logo" aria-hidden="true">
              <svg width="28" height="28" viewBox="0 0 28 28" fill="none" xmlns="http://www.w3.org/2000/svg">
                <path
                  d="M8.5 18.5H19.8C22.12 18.5 24 16.62 24 14.3C24 12.14 22.36 10.36 20.26 10.13C19.52 7.18 16.85 5 13.68 5C9.93 5 6.89 8.04 6.89 11.79C6.89 11.96 6.9 12.14 6.91 12.31C5.23 12.88 4 14.47 4 16.35C4 18.7 5.9 18.5 8.5 18.5Z"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
                <rect x="7" y="20.5" width="14" height="3.2" rx="1.6" fill="currentColor" fillOpacity="0.92" />
                <circle cx="9.6" cy="22.1" r="0.85" fill="#1677ff" />
                <circle cx="12.4" cy="22.1" r="0.85" fill="#1677ff" />
                <rect x="15.2" y="21.5" width="3.8" height="1.2" rx="0.6" fill="#1677ff" />
              </svg>
            </div>
            <h1 className="auth-brand-title">{title}</h1>
          </header>

          {children}
        </section>
      </main>
    </div>
  );
};
