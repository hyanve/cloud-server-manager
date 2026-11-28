import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { api } from '../api/endpoints';
import { setAccessToken, setAuthFailureHandler } from '../api/http';
import type { SystemStatus } from '../types/api';

const THEME_STORAGE_KEY = 'csm_dark_mode';

interface SystemContextValue {
  status: SystemStatus | null;
  loading: boolean;
  darkMode: boolean;
  setDarkMode: (dark: boolean) => void;
  refreshStatus: () => Promise<SystemStatus | null>;
  logout: () => Promise<void>;
  lockVault: () => Promise<void>;
}

const SystemContext = createContext<SystemContextValue | null>(null);

export const SystemProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [darkMode, setDarkModeState] = useState<boolean>(() => localStorage.getItem(THEME_STORAGE_KEY) === 'true');

  const setDarkMode = useCallback((dark: boolean) => {
    localStorage.setItem(THEME_STORAGE_KEY, String(dark));
    setDarkModeState(dark);
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const next = await api.getSystemStatus();
      setStatus(next);
      return next;
    } catch {
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  useEffect(() => {
    setAuthFailureHandler((err) => {
      if (err.code === 'UNAUTHORIZED') {
        setAccessToken(null);
      }
      void refreshStatus();
    });
    return () => setAuthFailureHandler(null);
  }, [refreshStatus]);

  const logout = useCallback(async () => {
    try {
      await api.auth.logout();
    } finally {
      setAccessToken(null);
      await refreshStatus();
    }
  }, [refreshStatus]);

  const lockVault = useCallback(async () => {
    await api.auth.lockVault();
    await refreshStatus();
  }, [refreshStatus]);

  return (
    <SystemContext.Provider value={{ status, loading, darkMode, setDarkMode, refreshStatus, logout, lockVault }}>
      {children}
    </SystemContext.Provider>
  );
};

export function useSystem(): SystemContextValue {
  const ctx = useContext(SystemContext);
  if (!ctx) {
    throw new Error('useSystem must be used inside SystemProvider');
  }
  return ctx;
}
