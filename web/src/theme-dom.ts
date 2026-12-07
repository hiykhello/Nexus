import {
  THEME_META_COLORS,
  parseThemePreference,
  resolveTheme,
  themeColorScheme,
} from './theme.ts';
import type { ResolvedTheme, ThemePreference } from './types.ts';

const THEME_KEY = 'nexus_web_theme';

export function loadThemePreference(): ThemePreference {
  if (typeof window === 'undefined') return 'obsidian';
  try {
    return parseThemePreference(window.localStorage.getItem(THEME_KEY));
  } catch {
    return 'system';
  }
}

export function saveThemePreference(pref: ThemePreference): void {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(THEME_KEY, pref);
  } catch {
    // ignore storage errors in restricted contexts
  }
}

export function resolveSystemTheme(pref: ThemePreference): ResolvedTheme {
  const prefersLight =
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-color-scheme: light)').matches;
  return resolveTheme(pref, prefersLight);
}

export function applyThemeToDocument(
  resolved: ResolvedTheme,
  doc: Document | undefined = typeof document !== 'undefined' ? document : undefined,
): void {
  if (!doc) return;
  doc.documentElement.dataset.theme = resolved;
  doc.documentElement.style.colorScheme = themeColorScheme(resolved);
  const color = THEME_META_COLORS[resolved];

  const metas =
    typeof doc.querySelectorAll === 'function'
      ? Array.from(doc.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]'))
      : [];
  if (metas.length > 0) {
    for (const meta of metas) {
      meta.content = color;
    }
    return;
  }

  let meta = doc.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
  if (!meta && doc.head) {
    meta = doc.createElement('meta');
    meta.name = 'theme-color';
    doc.head.appendChild(meta);
  }
  if (meta) meta.content = color;
}
