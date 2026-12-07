import assert from 'node:assert/strict';
import test from 'node:test';
import { ApiError, getBearerToken, nexusApi, onAuthEvent, setBearerToken } from '../src/api.ts';
import {
  filterPaletteItems,
  hasFakeIpAnswer,
  isFakeIpAddress,
  previewRuleMatch,
  resolveDiagOutbound,
  type PaletteCommand,
} from '../src/components/palette-logic.ts';
import { runtimeHealthStyles } from '../src/components/runtime-health.ts';
import { formatChartAriaSummary } from '../src/components/telemetry-math.ts';
import { throughputChartStyles } from '../src/components/throughput-chart.ts';
import { setLocale, t } from '../src/i18n.ts';
import { EN } from '../src/i18n-en.ts';
import { ZH } from '../src/i18n-zh.ts';
import { mergeLogEntries } from '../src/pages/log-helpers.ts';
import { nodeCardStyles } from '../src/pages/outbound-node-card.ts';
import { shellStyles } from '../src/shell-styles.ts';
import { sharedStyles } from '../src/styles.ts';
import { applyThemeToDocument } from '../src/theme-dom.ts';
import { themeVarsCss } from '../src/theme.ts';
import type { LogEntry, OutboundGroup, ResolvedTheme, RuleItem } from '../src/types.ts';

type Rgb = [number, number, number];
type Rgba = [number, number, number, number];

function parseColor(raw: string): Rgba {
  const s = raw.trim().toLowerCase();
  const hex = /^#([0-9a-f]{6})$/.exec(s);
  if (hex) {
    const n = hex[1];
    return [
      Number.parseInt(n.slice(0, 2), 16),
      Number.parseInt(n.slice(2, 4), 16),
      Number.parseInt(n.slice(4, 6), 16),
      1,
    ];
  }
  const rgba = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)$/.exec(s);
  if (rgba) {
    return [
      Number(rgba[1]),
      Number(rgba[2]),
      Number(rgba[3]),
      rgba[4] !== undefined ? Number(rgba[4]) : 1,
    ];
  }
  throw new Error(`Unsupported color token: ${raw}`);
}

function blendOver(fg: Rgba, bg: Rgb): Rgb {
  const a = fg[3];
  return [
    fg[0] * a + bg[0] * (1 - a),
    fg[1] * a + bg[1] * (1 - a),
    fg[2] * a + bg[2] * (1 - a),
  ];
}

function relLum(rgb: Rgb): number {
  const lin = (c: number) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(rgb[0]) + 0.7152 * lin(rgb[1]) + 0.0722 * lin(rgb[2]);
}

function contrastRatio(c1: Rgb, c2: Rgb): number {
  const l1 = relLum(c1);
  const l2 = relLum(c2);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

function extractThemeVars(theme: ResolvedTheme): Record<string, string> {
  const css = themeVarsCss.cssText;
  const vars: Record<string, string> = {};
  const ruleRe = /([^{}]+)\{([^{}]+)\}/g;
  for (const match of css.matchAll(ruleRe)) {
    const selector = match[1].trim();
    const body = match[2];
    const applies =
      selector.includes(`[data-theme='${theme}']`) ||
      (theme === 'obsidian' && /(?:^|,)\s*:host\s*(?:,|$)/.test(selector));
    if (!applies) continue;
    for (const decl of body.matchAll(/(--nx-[a-z0-9-]+)\s*:\s*([^;]+);/g)) {
      vars[decl[1]] = decl[2].trim();
    }
  }
  return vars;
}

test('all 3 themes meet WCAG 2.1 AA (>= 4.5:1) on badges/muted and > 12:1 on titles & relative meters', () => {
  const themes: ResolvedTheme[] = ['obsidian', 'daylight', 'amber'];
  const badges: Array<[string, string, string]> = [
    ['ok', '--nx-ok-fg', '--nx-ok-bg'],
    ['warn', '--nx-warn-fg', '--nx-warn-bg'],
    ['err', '--nx-err-fg', '--nx-err-bg'],
    ['accent', '--nx-accent-text', '--nx-accent-soft'],
    ['lat-fast', '--nx-lat-fast-fg', '--nx-lat-fast-bg'],
    ['lat-good', '--nx-lat-good-fg', '--nx-lat-good-bg'],
    ['lat-mid', '--nx-lat-mid-fg', '--nx-lat-mid-bg'],
    ['lat-slow', '--nx-lat-slow-fg', '--nx-lat-slow-bg'],
    ['lat-down', '--nx-lat-down-fg', '--nx-lat-down-bg'],
    ['lat-unprobed', '--nx-lat-unprobed-fg', '--nx-lat-unprobed-bg'],
  ];

  for (const theme of themes) {
    const v = extractThemeVars(theme);
    const rgb = (key: string): Rgb => {
      const c = parseColor(v[key]);
      assert.equal(c[3], 1, `${theme}.${key} expected opaque`);
      return [c[0], c[1], c[2]];
    };

    const surface = rgb('--nx-surface');
    const well = rgb('--nx-well');
    const overlay = rgb('--nx-overlay');
    const sidebar = rgb('--nx-sidebar');
    const rowHover = rgb('--nx-row-hover');
    const text = rgb('--nx-text');
    const muted = rgb('--nx-muted');
    const accent = rgb('--nx-accent');
    const accentFg = rgb('--nx-accent-fg');
    const accentSoft = parseColor(v['--nx-accent-soft']);

    const bases: Record<string, Rgb> = {
      surface,
      well,
      overlay,
      rowHover,
      selectedCard: blendOver(accentSoft, surface),
      activePaletteRow: blendOver(accentSoft, overlay),
      activeNav: blendOver(accentSoft, sidebar),
    };

    assert.ok(
      contrastRatio(accentFg, accent) >= 4.5,
      `${theme} primary button contrast failed`,
    );

    for (const [baseName, baseRgb] of Object.entries(bases)) {
      const textCr = contrastRatio(text, baseRgb);
      assert.ok(
        textCr > 12,
        `${theme} title on ${baseName} must be > 12:1, got ${textCr.toFixed(2)}`,
      );
      const mutedCr = contrastRatio(muted, baseRgb);
      assert.ok(
        mutedCr >= 4.5,
        `${theme} muted on ${baseName} must be >= 4.5:1, got ${mutedCr.toFixed(2)}`,
      );
    }

    const meterOpacity = Number(v['--nx-meter-opacity']);
    for (const tier of ['fast', 'good', 'mid', 'slow']) {
      const fg = rgb(`--nx-lat-${tier}-fg`);
      const meterBg = blendOver([fg[0], fg[1], fg[2], meterOpacity], well);
      const cr = contrastRatio(text, meterBg);
      assert.ok(
        cr > 12,
        `${theme} title over ${tier} relative meter must be > 12:1, got ${cr.toFixed(2)}`,
      );
    }

    for (const [bName, fgKey, bgKey] of badges) {
      const fg = rgb(fgKey);
      const bg = parseColor(v[bgKey]);
      for (const [baseName, baseRgb] of Object.entries(bases)) {
        const effBg = blendOver(bg, baseRgb);
        const cr = contrastRatio(fg, effBg);
        assert.ok(
          cr >= 4.5,
          `${theme} badge.${bName} on ${baseName} must be >= 4.5:1, got ${cr.toFixed(2)}`,
        );
      }
    }
  }
});

test('nexusApi.health(candidate) verifies key without clobbering stored token or firing unauthorized', async () => {
  const origWindow = globalThis.window;
  const origFetch = globalThis.fetch;
  const storage = new Map<string, string>();
  globalThis.window = {
    sessionStorage: {
      getItem: (k: string) => storage.get(k) ?? null,
      setItem: (k: string, val: string) => {
        storage.set(k, val);
      },
      removeItem: (k: string) => {
        storage.delete(k);
      },
    },
  } as unknown as Window & typeof globalThis;

  let unauthEvents = 0;
  const unsub = onAuthEvent('unauthorized', () => unauthEvents++);
  const seenAuthHeaders: string[] = [];

  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const auth = new Headers(init?.headers).get('Authorization') ?? '';
    seenAuthHeaders.push(auth);
    if (auth === 'Bearer valid-secret') {
      return new Response(JSON.stringify({ status: 'ok', instance: 'nx-main' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response('{"error":{"code":"unauthorized","message":"denied"}}', { status: 401 });
  }) as typeof fetch;

  try {
    setBearerToken('valid-secret');
    assert.equal(getBearerToken(), 'valid-secret');

    await assert.rejects(
      () => nexusApi.health('typo-secret'),
      (err: unknown) => err instanceof ApiError && err.status === 401,
    );
    assert.equal(getBearerToken(), 'valid-secret');
    assert.equal(unauthEvents, 0);
    assert.equal(seenAuthHeaders[0], 'Bearer typo-secret');

    const ok = await nexusApi.health('valid-secret');
    assert.equal(ok.instance, 'nx-main');
    assert.equal(seenAuthHeaders[1], 'Bearer valid-secret');
  } finally {
    unsub();
    globalThis.fetch = origFetch;
    globalThis.window = origWindow;
  }
});

test('palette-logic skips non-switchable groups, resolves diag outbound RTT, and detects FakeIP CIDRs', () => {
  const groups: OutboundGroup[] = [
    {
      name: 'grp_fallback01',
      display_name: 'Health Fallback',
      mode: 'fallback',
      selected: 'ob_111111111111',
      override: false,
      members: [{ name: 'ob_111111111111', display_name: 'Backup', state: 'up', latency_ms: 90 }],
    },
    {
      name: 'grp_select01',
      display_name: 'Main Proxy',
      mode: 'selector',
      selected: 'ob_222222222222',
      selected_display_name: 'HK Edge 01',
      override: false,
      members: [
        { name: 'ob_222222222222', display_name: 'HK Edge 01', state: 'up', latency_ms: 34 },
        { name: 'ob_333333333333', display_name: 'JP Edge 02', state: 'up', latency_ms: 62 },
      ],
    },
  ];
  const cmds: PaletteCommand[] = [
    { id: 'mode:rule', label: 'Mode: Rule', keywords: 'rule', pinned: true },
  ];

  // Empty query must pin nodes from the first switchable group, not fallback groups[0].
  const pinned = filterPaletteItems('', groups, cmds);
  const pinnedNodes = pinned.filter((i) => i.kind === 'node');
  assert.equal(pinnedNodes.length, 2);
  assert.equal(pinnedNodes[0].group, 'grp_select01');
  assert.equal(filterPaletteItems('', [groups[0]], cmds).filter((i) => i.kind === 'node').length, 0);

  // Inline domain diagnosis resolves group + active member + RTT from groups cache.
  const rules: RuleItem[] = [
    {
      index: 1,
      type: 'domain_suffix',
      action: 'route',
      target: 'grp_select01',
      target_display_name: 'Main Proxy',
      summary: 'github.com',
    },
    {
      index: 2,
      type: 'domain',
      action: 'reject',
      target: 'block',
      summary: 'ads.example.com',
    },
  ];
  const p1 = previewRuleMatch('api.github.com', rules, 'rule');
  const exit1 = resolveDiagOutbound(p1, groups);
  assert.deepEqual(exit1, {
    groupLabel: 'Main Proxy',
    nodeLabel: 'HK Edge 01',
    rttMs: 34,
    tier: 'fast',
  });

  const p2 = previewRuleMatch('ads.example.com', rules, 'rule');
  assert.equal(resolveDiagOutbound(p2, groups), null);

  // FakeIP CIDR checks: 198.18.0.0/15 & fc00::/7
  assert.equal(isFakeIpAddress('198.18.0.1'), true);
  assert.equal(isFakeIpAddress('198.19.255.254'), true);
  assert.equal(isFakeIpAddress('198.17.255.255'), false);
  assert.equal(isFakeIpAddress('198.20.0.1'), false);
  assert.equal(isFakeIpAddress('1.1.1.1'), false);
  assert.equal(isFakeIpAddress('fc00::1'), true);
  assert.equal(isFakeIpAddress('fd12:3456::1'), true);
  assert.equal(isFakeIpAddress('[fdff::1]'), true);
  assert.equal(isFakeIpAddress('::ffff:198.18.0.12'), true);
  assert.equal(isFakeIpAddress('fe80::1'), false);
  assert.equal(isFakeIpAddress('fbff::1'), false);
  assert.equal(isFakeIpAddress('fc::1'), false);
  assert.equal(isFakeIpAddress('2001:db8::1'), false);

  assert.equal(
    hasFakeIpAnswer({
      answers: [{ name: 'example.com', type: 'A', ttl: 1, data: '198.18.0.42' }],
    }),
    true,
  );
  assert.equal(
    hasFakeIpAnswer({
      answers: [{ name: 'example.com', type: 'A', ttl: 60, data: '93.184.216.34' }],
    }),
    false,
  );
});

test('chart ARIA includes onset labels, paired theme-color metas sync, and log merge deduplicates cleanly', () => {
  setLocale('en');
  assert.equal(
    formatChartAriaSummary('1.0 KiB/s', [], t),
    'Throughput · 1.0 KiB/s · 0',
  );
  assert.equal(
    formatChartAriaSummary('2.5 MiB/s', [{ label: 'HK-01' }, { label: 'Global' }], t),
    'Throughput · 2.5 MiB/s · 2 (HK-01, Global)',
  );

  // Paired light/dark theme-color metas are both synced when overriding OS theme.
  const darkMeta = { name: 'theme-color', media: '(prefers-color-scheme: dark)', content: '#111318' };
  const lightMeta = { name: 'theme-color', media: '(prefers-color-scheme: light)', content: '#f6f5f2' };
  const fakeDoc = {
    documentElement: { dataset: {} as Record<string, string>, style: { colorScheme: '' } },
    querySelectorAll: (sel: string) =>
      sel === 'meta[name="theme-color"]' ? [darkMeta, lightMeta] : [],
    querySelector: () => darkMeta,
  } as unknown as Document;

  applyThemeToDocument('amber', fakeDoc);
  assert.equal(darkMeta.content, '#131210');
  assert.equal(lightMeta.content, '#131210');
  assert.equal(fakeDoc.documentElement.style.colorScheme, 'dark');

  applyThemeToDocument('daylight', fakeDoc);
  assert.equal(darkMeta.content, '#f6f5f2');
  assert.equal(lightMeta.content, '#f6f5f2');
  assert.equal(fakeDoc.documentElement.style.colorScheme, 'light');

  // Log buffer merge deduplicates by seq and bounds to maxEntries.
  const mk = (seq: number): LogEntry => ({
    seq,
    timestamp_ns: seq * 1000,
    level: 'info',
    domain: 'route',
    event: 1,
    session: 1,
    message: `m${seq}`,
  });
  const merged = mergeLogEntries([mk(1), mk(2)], [mk(2), mk(3), mk(4)], 3);
  assert.deepEqual(
    merged.map((e) => e.seq),
    [2, 3, 4],
  );
});

test('CSS & copy invariants stay locked against Round 2 regressions', () => {
  assert.equal(runtimeHealthStyles.cssText.includes('opacity: 0.72'), false);
  assert.equal(throughputChartStyles.cssText.includes('opacity: 0.72'), false);
  assert.equal(nodeCardStyles.cssText.includes('.node-card.selected .lat-meter'), true);
  assert.equal(sharedStyles.cssText.includes('min-width: 12ch'), true);
  assert.equal(sharedStyles.cssText.includes('.byte-slot'), true);
  assert.equal(sharedStyles.cssText.includes('.nowrap'), true);
  assert.equal(shellStyles.cssText.includes('.skip-link'), true);
  assert.equal(shellStyles.cssText.includes('overflow-y: auto'), true);
  assert.equal(shellStyles.cssText.includes('env(safe-area-inset-right)'), true);
  assert.equal(EN['connections.inspectDomain'], 'Diagnose');
  assert.equal(ZH['connections.inspectDomain'], '诊断');
  assert.equal(EN['palette.placeholder'], 'Search…');
  assert.equal(ZH['palette.placeholder'], '搜索…');
  assert.equal(ZH['overview.throughput'], '速率');
  assert.equal(ZH['diag.activeConns'], '连接');
  assert.equal(ZH['outbounds.p50'], 'P50 {ms}ms');
  assert.equal(EN['outbounds.p50'], 'P50 {ms}ms');
  assert.equal(ZH['health.state.disabled'], '—');
  assert.equal(EN['health.state.disabled'], '—');
});
