import { useCallback, useEffect, useState } from 'react';

export type ColorThemeId = 'blue' | 'indigo' | 'emerald' | 'violet' | 'amber' | 'rose' | 'zinc';
export type ThemeMode = 'light' | 'dark';

export interface ColorThemeOption {
  id: ColorThemeId;
  name: string;
  description: string;
  lightSwatch: string;
  darkSwatch: string;
}

export const COLOR_THEME_STORAGE_KEY = 'lite-plus-color-theme';
export const THEME_MODE_STORAGE_KEY = 'lite-plus-theme';
export const DEFAULT_COLOR_THEME: ColorThemeId = 'blue';
export const DEFAULT_THEME_MODE: ThemeMode = 'light';

const DEFAULT_THEME_OPTION: ColorThemeOption = {
  id: 'blue',
  name: '经典蓝',
  description: '清爽现代',
  lightSwatch: '#2563eb',
  darkSwatch: '#3b82f6',
};

export const COLOR_THEMES: readonly ColorThemeOption[] = [
  DEFAULT_THEME_OPTION,
  {
    id: 'indigo',
    name: '星河靛',
    description: '沉稳科技',
    lightSwatch: '#4f46e5',
    darkSwatch: '#6366f1',
  },
  {
    id: 'emerald',
    name: '翡翠绿',
    description: '生机自然',
    lightSwatch: '#059669',
    darkSwatch: '#10b981',
  },
  {
    id: 'violet',
    name: '优雅紫',
    description: '高雅灵动',
    lightSwatch: '#7c3aed',
    darkSwatch: '#8b5cf6',
  },
  {
    id: 'amber',
    name: '琥珀橙',
    description: '温暖活力',
    lightSwatch: '#d97706',
    darkSwatch: '#f59e0b',
  },
  {
    id: 'rose',
    name: '玫瑰红',
    description: '明快醒目',
    lightSwatch: '#e11d48',
    darkSwatch: '#f43f5e',
  },
  {
    id: 'zinc',
    name: '极简黑',
    description: '经典黑白',
    lightSwatch: '#18181b',
    darkSwatch: '#fafafa',
  },
] as const;

const THEME_CHANGE_EVENT = 'lite-plus:theme-change';

const VALID_THEME_IDS = new Set<string>(COLOR_THEMES.map((t) => t.id));

export function isValidColorTheme(value: string | null | undefined): value is ColorThemeId {
  return typeof value === 'string' && VALID_THEME_IDS.has(value);
}

export function getThemeOption(id: ColorThemeId): ColorThemeOption {
  return COLOR_THEMES.find((t) => t.id === id) ?? DEFAULT_THEME_OPTION;
}

export function getStoredColorTheme(): ColorThemeId {
  try {
    const raw = window.localStorage.getItem(COLOR_THEME_STORAGE_KEY);
    return isValidColorTheme(raw) ? raw : DEFAULT_COLOR_THEME;
  } catch {
    return DEFAULT_COLOR_THEME;
  }
}

export function getStoredThemeMode(): ThemeMode {
  try {
    const raw = window.localStorage.getItem(THEME_MODE_STORAGE_KEY);
    return raw === 'dark' ? 'dark' : DEFAULT_THEME_MODE;
  } catch {
    return DEFAULT_THEME_MODE;
  }
}

function notifyThemeChange(): void {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent(THEME_CHANGE_EVENT));
  }
}

export function applyColorTheme(theme: ColorThemeId): void {
  if (typeof document !== 'undefined') {
    document.documentElement.dataset.theme = theme;
  }
  try {
    window.localStorage.setItem(COLOR_THEME_STORAGE_KEY, theme);
  } catch {
    // Ignore storage quota or private-mode restrictions.
  }
  notifyThemeChange();
}

export function applyThemeMode(mode: ThemeMode): void {
  if (typeof document !== 'undefined') {
    document.documentElement.classList.toggle('dark', mode === 'dark');
  }
  try {
    window.localStorage.setItem(THEME_MODE_STORAGE_KEY, mode);
  } catch {
    // Ignore storage quota or private-mode restrictions.
  }
  notifyThemeChange();
}

/**
 * Initialize both color theme (data-theme) and light/dark mode (.dark) immediately
 * before React mounts so LoginPage, InstallPage, and AppShell paint with zero flash.
 */
export function initTheme(): { colorTheme: ColorThemeId; mode: ThemeMode } {
  const colorTheme = getStoredColorTheme();
  const mode = getStoredThemeMode();
  if (typeof document !== 'undefined') {
    document.documentElement.dataset.theme = colorTheme;
    document.documentElement.classList.toggle('dark', mode === 'dark');
  }
  return { colorTheme, mode };
}

export function useTheme() {
  const [colorTheme, setColorThemeState] = useState<ColorThemeId>(() => getStoredColorTheme());
  const [mode, setModeState] = useState<ThemeMode>(() => getStoredThemeMode());

  useEffect(() => {
    const sync = () => {
      setColorThemeState(getStoredColorTheme());
      setModeState(getStoredThemeMode());
    };
    window.addEventListener(THEME_CHANGE_EVENT, sync);
    window.addEventListener('storage', sync);
    return () => {
      window.removeEventListener(THEME_CHANGE_EVENT, sync);
      window.removeEventListener('storage', sync);
    };
  }, []);

  const setColorTheme = useCallback((next: ColorThemeId) => {
    applyColorTheme(next);
    setColorThemeState(next);
  }, []);

  const setDarkMode = useCallback((next: boolean) => {
    const nextMode: ThemeMode = next ? 'dark' : 'light';
    applyThemeMode(nextMode);
    setModeState(nextMode);
  }, []);

  const toggleDarkMode = useCallback(() => {
    const nextMode: ThemeMode = getStoredThemeMode() === 'dark' ? 'light' : 'dark';
    applyThemeMode(nextMode);
    setModeState(nextMode);
  }, []);

  const darkMode = mode === 'dark';
  const themeOption = getThemeOption(colorTheme);
  const activeSwatch = darkMode ? themeOption.darkSwatch : themeOption.lightSwatch;

  return {
    colorTheme,
    mode,
    darkMode,
    themeOption,
    activeSwatch,
    themes: COLOR_THEMES,
    setColorTheme,
    setDarkMode,
    toggleDarkMode,
  };
}
