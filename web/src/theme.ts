import { css } from 'lit';
import type { ResolvedTheme, ThemePreference } from './types.ts';

export const THEME_META_COLORS: Record<ResolvedTheme, string> = {
  obsidian: '#111413',
  daylight: '#f5f6f5',
  amber: '#141210',
};

export function parseThemePreference(saved: string | null | undefined): ThemePreference {
  if (saved === 'obsidian' || saved === 'daylight' || saved === 'amber' || saved === 'system') {
    return saved;
  }
  return 'system';
}

export function resolveTheme(pref: ThemePreference, prefersLight: boolean): ResolvedTheme {
  if (pref === 'obsidian' || pref === 'daylight' || pref === 'amber') return pref;
  return prefersLight ? 'daylight' : 'obsidian';
}

export function themeColorScheme(resolved: ResolvedTheme): 'light' | 'dark' {
  return resolved === 'daylight' ? 'light' : 'dark';
}

export const themeVarsCss = css`
  :host {
    --nx-bg: var(--page);
    --nx-sidebar: var(--page);
    --nx-surface: var(--card);
    --nx-well: var(--tone);
    --nx-inset: var(--inset);
    --nx-row-hover: var(--row-hover);
    --nx-overlay: var(--overlay);
    --nx-scrim: var(--scrim);
    --nx-border: var(--hairline);
    --nx-border-strong: var(--hairline-strong);
    --nx-text: var(--text);
    --nx-text-secondary: var(--text-secondary);
    --nx-muted: var(--text-muted);
    --nx-accent: var(--primary-solid);
    --nx-accent-text: var(--primary-text);
    --nx-accent-hover: var(--primary-hover);
    --nx-accent-soft: var(--primary-soft);
    --nx-accent-border: var(--primary-border);
    --nx-accent-fg: var(--primary-fg);
    --nx-signal: var(--success);
    --nx-down: var(--down);
    --nx-up: var(--upload);
    --nx-ok-fg: var(--success);
    --nx-ok-bg: var(--success-soft);
    --nx-ok-border: var(--success-border);
    --nx-warn-fg: var(--warn);
    --nx-warn-bg: var(--warn-soft);
    --nx-warn-border: var(--warn-border);
    --nx-err-fg: var(--error);
    --nx-err-bg: var(--error-soft);
    --nx-err-border: var(--error-border);
    --nx-lat-fast-fg: var(--success);
    --nx-lat-fast-bg: var(--success-soft);
    --nx-lat-good-fg: var(--lat-good-fg);
    --nx-lat-good-bg: var(--lat-good-bg);
    --nx-lat-mid-fg: var(--warn);
    --nx-lat-mid-bg: var(--warn-soft);
    --nx-lat-slow-fg: var(--lat-slow-fg);
    --nx-lat-slow-bg: var(--lat-slow-bg);
    --nx-lat-down-fg: var(--error);
    --nx-lat-down-bg: var(--error-soft);
    --nx-lat-unprobed-fg: var(--text-muted);
    --nx-lat-unprobed-bg: var(--tone);
  }

  :host,
  :host([data-theme='obsidian']),
  :host([data-theme='amber']) {
    color-scheme: dark;
    --success: #34d399;
    --success-soft: rgba(16, 185, 129, 0.14);
    --success-border: rgba(52, 211, 153, 0.32);
    --warn: #fbbf24;
    --warn-soft: rgba(245, 158, 11, 0.14);
    --warn-border: rgba(245, 158, 11, 0.34);
    --error: #f87171;
    --error-soft: rgba(239, 68, 68, 0.14);
    --error-border: rgba(248, 113, 113, 0.34);
    --lat-good-fg: #60a5fa;
    --lat-good-bg: rgba(59, 130, 246, 0.16);
    --lat-slow-fg: #fb923c;
    --lat-slow-bg: rgba(251, 146, 60, 0.16);
    --wave-fill-opacity: 0.18;
    --motif-opacity: 0.65;
  }

  :host,
  :host([data-theme='obsidian']) {
    --page: #111413;
    --card: #181c1b;
    --tone: #202524;
    --inset: #272d2b;
    --hairline: #2a302e;
    --hairline-strong: #3b4441;
    --row-hover: #232927;
    --overlay: #1e2322;
    --scrim: rgba(9, 12, 11, 0.68);
    --primary: #6e9c93;
    --primary-solid: #3f6a62;
    --primary-hover: #355b54;
    --primary-text: #86b8ae;
    --primary-soft: rgba(110, 156, 147, 0.16);
    --primary-border: rgba(110, 156, 147, 0.48);
    --primary-fg: #ffffff;
    --down: #60a5fa;
    --down-soft: rgba(96, 165, 250, 0.16);
    --upload: #34d399;
    --upload-soft: rgba(52, 211, 153, 0.16);
    --text: #f2f4f3;
    --text-secondary: #a2aea9;
    --text-muted: #8a9792;
  }

  :host([data-theme='daylight']) {
    color-scheme: light;
    --page: #f5f6f5;
    --card: #ffffff;
    --tone: #f0f2f1;
    --inset: #e6e9e8;
    --hairline: #e4e7e6;
    --hairline-strong: #cdd3d1;
    --row-hover: #eef1f0;
    --overlay: #ffffff;
    --scrim: rgba(15, 23, 20, 0.36);
    --primary: #4f6f69;
    --primary-solid: #4f6f69;
    --primary-hover: #425e59;
    --primary-text: #3d5954;
    --primary-soft: rgba(79, 111, 105, 0.11);
    --primary-border: rgba(79, 111, 105, 0.42);
    --primary-fg: #ffffff;
    --down: #2563eb;
    --down-soft: rgba(37, 99, 235, 0.11);
    --upload: #15803d;
    --upload-soft: rgba(21, 128, 61, 0.11);
    --success: #15803d;
    --success-soft: #dcfce7;
    --success-border: rgba(21, 128, 61, 0.26);
    --warn: #b45309;
    --warn-soft: #fef3c7;
    --warn-border: rgba(180, 83, 9, 0.26);
    --error: #dc2626;
    --error-soft: #fee2e2;
    --error-border: rgba(220, 38, 38, 0.26);
    --lat-good-fg: #1d4ed8;
    --lat-good-bg: #dbeafe;
    --lat-slow-fg: #c2410c;
    --lat-slow-bg: #ffedd5;
    --text: #181c1b;
    --text-secondary: #4e5855;
    --text-muted: #5d6764;
    --wave-fill-opacity: 0.12;
    --motif-opacity: 0.72;
  }

  :host([data-theme='amber']) {
    --page: #141210;
    --card: #1c1916;
    --tone: #25201b;
    --inset: #302a23;
    --hairline: #2f2922;
    --hairline-strong: #443b31;
    --row-hover: #2b2620;
    --overlay: #24201c;
    --scrim: rgba(10, 9, 8, 0.72);
    --primary: #f59e0b;
    --primary-solid: #f59e0b;
    --primary-hover: #d97706;
    --primary-text: #f59e0b;
    --primary-soft: rgba(245, 158, 11, 0.16);
    --primary-border: rgba(245, 158, 11, 0.5);
    --primary-fg: #14120f;
    --down: #60a5fa;
    --down-soft: rgba(96, 165, 250, 0.16);
    --upload: #34d399;
    --upload-soft: rgba(52, 211, 153, 0.16);
    --text: #f5efe6;
    --text-secondary: #c0b6a8;
    --text-muted: #9e9487;
  }
`;
