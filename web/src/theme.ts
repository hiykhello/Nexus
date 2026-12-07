import { css } from 'lit';
import type { ResolvedTheme, ThemePreference } from './types.ts';

export const THEME_META_COLORS: Record<ResolvedTheme, string> = {
  obsidian: '#111318',
  daylight: '#f2f3f7',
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
    --nx-down: var(--primary);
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
    --page: #111318;
    --card: #1a1d24;
    --tone: #22262f;
    --inset: #2a2f3a;
    --hairline: #242833;
    --hairline-strong: #363c4c;
    --row-hover: #252a35;
    --overlay: #20242d;
    --scrim: rgba(9, 11, 16, 0.68);
    --primary: #7aa2ff;
    --primary-solid: #4f7df3;
    --primary-hover: #3f6ee8;
    --primary-text: #7aa2ff;
    --primary-soft: rgba(122, 162, 255, 0.16);
    --primary-border: rgba(122, 162, 255, 0.56);
    --primary-fg: #ffffff;
    --upload: #a5b4fc;
    --text: #f3f5f8;
    --text-secondary: #9aa3b5;
    --text-muted: #7d8699;
  }

  :host([data-theme='daylight']) {
    color-scheme: light;
    --page: #f2f3f7;
    --card: #ffffff;
    --tone: #f1f3f8;
    --inset: #e7eaf2;
    --hairline: #e8eaf2;
    --hairline-strong: #d2d7e5;
    --row-hover: #edf0f7;
    --overlay: #ffffff;
    --scrim: rgba(15, 23, 42, 0.38);
    --primary: #3b6ef6;
    --primary-solid: #2f60e8;
    --primary-hover: #2553d6;
    --primary-text: #2f60e8;
    --primary-soft: rgba(59, 110, 246, 0.11);
    --primary-border: rgba(59, 110, 246, 0.45);
    --primary-fg: #ffffff;
    --upload: #6366f1;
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
    --text: #14171f;
    --text-secondary: #525a6b;
    --text-muted: #6c7486;
    --wave-fill-opacity: 0.12;
    --motif-opacity: 0.72;
  }

  :host([data-theme='amber']) {
    --page: #141210;
    --card: #1d1a17;
    --tone: #26221d;
    --inset: #302b24;
    --hairline: #292520;
    --hairline-strong: #423a31;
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
    --upload: #fcd34d;
    --text: #f5f1e8;
    --text-secondary: #c0b6a8;
    --text-muted: #9e9487;
  }
`;
