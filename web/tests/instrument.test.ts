import assert from 'node:assert/strict';
import test from 'node:test';
import { ApiError, nexusApi } from '../src/api.ts';
import {
  formatComponentDetail,
  formatRestartReason,
  hasDegradedComponent,
  normalizeRestartReasons,
  normalizeRuntimeComponents,
} from '../src/components/runtime-health.ts';
import {
  computeGroupSpectrum,
  computeRelativeMeterScale,
  mapOnsetMarkersToX,
  resolveTransitExit,
} from '../src/components/telemetry-math.ts';
import {
  extractDomainFromRule,
  filterPaletteItems,
  findProbeableGroup,
  normalizeHostQuery,
  previewRuleMatch,
  type PaletteCommand,
} from '../src/components/palette-logic.ts';
import { setLocale, t } from '../src/i18n.ts';
import { EN, type I18nKey } from '../src/i18n-en.ts';
import { ZH } from '../src/i18n-zh.ts';
import { countLogSeverities, matchesLogFilters } from '../src/pages/log-helpers.ts';
import { AppStore } from '../src/store.ts';
import {
  THEME_META_COLORS,
  parseThemePreference,
  resolveTheme,
  themeColorScheme,
} from '../src/theme.ts';
import type { OutboundGroup, RuleItem, RuntimeComponents } from '../src/types.ts';

test('theme parsing, resolution, color-scheme polarity, and theme-color mapping', () => {
  assert.equal(parseThemePreference('amber'), 'amber');
  assert.equal(parseThemePreference('obsidian'), 'obsidian');
  assert.equal(parseThemePreference('daylight'), 'daylight');
  assert.equal(parseThemePreference('system'), 'system');
  assert.equal(parseThemePreference('unknown'), 'system');
  assert.equal(parseThemePreference(null), 'system');

  assert.equal(resolveTheme('system', false), 'obsidian');
  assert.equal(resolveTheme('system', true), 'daylight');
  assert.equal(resolveTheme('amber', true), 'amber');
  assert.equal(resolveTheme('daylight', false), 'daylight');

  // CSS color-scheme MUST ONLY be 'light' or 'dark' — never 'obsidian' or 'amber'.
  assert.equal(themeColorScheme('obsidian'), 'dark');
  assert.equal(themeColorScheme('amber'), 'dark');
  assert.equal(themeColorScheme('daylight'), 'light');

  assert.equal(THEME_META_COLORS.obsidian, '#111318');
  assert.equal(THEME_META_COLORS.daylight, '#f6f5f2');
  assert.equal(THEME_META_COLORS.amber, '#131210');
});

test('AppStore applies resolved theme, CSS color-scheme, and meta theme-color to DOM', () => {
  const origDoc = globalThis.document;
  const metaEl = { name: 'theme-color', content: '' };
  const fakeDoc = {
    documentElement: { dataset: {} as Record<string, string>, style: { colorScheme: '' } },
    head: { appendChild: () => {} },
    querySelector: (sel: string) => (sel === 'meta[name="theme-color"]' ? metaEl : null),
    createElement: () => metaEl,
  };
  globalThis.document = fakeDoc as unknown as Document;

  try {
    const store = new AppStore();
    store.setTheme('amber');
    assert.equal(store.resolvedTheme, 'amber');
    assert.equal(fakeDoc.documentElement.dataset.theme, 'amber');
    assert.equal(fakeDoc.documentElement.style.colorScheme, 'dark');
    assert.equal(metaEl.content, '#131210');

    store.setTheme('daylight');
    assert.equal(fakeDoc.documentElement.dataset.theme, 'daylight');
    assert.equal(fakeDoc.documentElement.style.colorScheme, 'light');
    assert.equal(metaEl.content, '#f6f5f2');

    store.setTheme('obsidian');
    assert.equal(fakeDoc.documentElement.dataset.theme, 'obsidian');
    assert.equal(fakeDoc.documentElement.style.colorScheme, 'dark');
    assert.equal(metaEl.content, '#111318');
  } finally {
    globalThis.document = origDoc;
  }
});

test('computeGroupSpectrum computes 5-tier counts, P50 median, and relative meter scaling', () => {
  const stats = computeGroupSpectrum([
    { name: 'hk-1', state: 'up', latency_ms: 40 },
    { name: 'jp-1', state: 'up', latency_ms: 120 },
    { name: 'sg-1', state: 'up', latency_ms: 210 },
    { name: 'us-1', state: 'up', latency_ms: 420 },
    { name: 'down-1', state: 'down' },
    { name: 'brk-1', state: 'up', latency_ms: 50, breaker_open: true },
    { name: 'new-1', state: 'unknown' },
  ]);

  assert.equal(stats.total, 7);
  assert.equal(stats.probed, 4);
  assert.equal(stats.p50, 165); // avg(120, 210)
  assert.equal(stats.maxHealthy, 420);
  assert.deepEqual(stats.counts, { fast: 1, good: 1, mid: 1, slow: 1, down: 2, unprobed: 1 });

  assert.equal(computeRelativeMeterScale(420, 420, true), 1);
  assert.equal(computeRelativeMeterScale(210, 420, true), 0.5);
  assert.equal(computeRelativeMeterScale(10, 420, true), 0.06); // clamped floor
  assert.equal(computeRelativeMeterScale(null, 420, true), 0);
  assert.equal(computeRelativeMeterScale(50, 420, false), 0);
});

test('AppStore onset markers record, cap at 12, prune against history, and map to SVG X', () => {
  const store = new AppStore();
  store.history = [
    { up: 100, down: 200, ts: 1000 },
    { up: 200, down: 400, ts: 2000 },
    { up: 300, down: 600, ts: 3000 },
  ];

  store.recordOnset('HK-01', 'node', 1500);
  store.recordOnset('Rule', 'mode', 2500);
  store.recordOnset('Stale', 'reload', 500); // older than history[0].ts -> pruned immediately
  assert.equal(store.onsetMarkers.length, 2);

  const mapped = mapOnsetMarkersToX(store.onsetMarkers, store.history, 400);
  assert.equal(mapped.length, 2);
  assert.equal(mapped[0].x, 100);
  assert.equal(mapped[1].x, 300);

  for (let i = 0; i < 20; i++) {
    store.recordOnset(`node-${i}`, 'node', 2000 + i * 10);
  }
  assert.equal(store.onsetMarkers.length, 12);

  // Advance history past all earlier markers and prune
  store.history = [
    { up: 100, down: 200, ts: 5000 },
    { up: 200, down: 400, ts: 6000 },
  ];
  store.pruneOnsets();
  assert.equal(store.onsetMarkers.length, 0);
});

test('palette-logic normalizes hostnames, previews ordered rules, and filters commands/nodes', () => {
  assert.equal(normalizeHostQuery('https://Api.Example.COM:443/v1'), 'api.example.com');
  assert.equal(normalizeHostQuery('github.com:443'), 'github.com');
  assert.equal(normalizeHostQuery('> reload'), '');
  assert.equal(normalizeHostQuery('hk-01'), '');

  const rules: RuleItem[] = [
    { index: 1, type: 'domain', action: 'reject', target: 'block', summary: 'ads.example.com' },
    { index: 2, type: 'rule_set', action: 'route', target: 'direct', summary: 'geosite-cn' },
    { index: 3, type: 'domain_suffix', action: 'route', target: 'proxy', summary: '.github.com' },
    { index: 4, type: 'domain_keyword', action: 'route', target: 'media', summary: 'stream' },
    { index: 5, type: 'final', action: 'route', target: 'fallback', summary: '' },
  ];

  const m1 = previewRuleMatch('ads.example.com', rules, 'rule');
  assert.equal(m1.action, 'reject');
  assert.equal(m1.opaqueHint, false);

  const m2 = previewRuleMatch('api.github.com', rules, 'rule');
  assert.equal(m2.target, 'proxy');
  assert.equal(m2.opaqueHint, true); // preceded by rule_set

  const hyphenRules: RuleItem[] = [
    { index: 1, type: 'rule-set', action: 'route', target: 'direct', summary: 'rule-set=cn' },
    { index: 2, type: 'final', action: 'route', target: 'proxy', summary: 'default-outbound' },
  ];
  assert.equal(previewRuleMatch('example.org', hyphenRules, 'rule').opaqueHint, true);

  const m3 = previewRuleMatch('any.example.org', rules, 'direct');
  assert.equal(m3.target, 'direct');

  assert.equal(extractDomainFromRule(rules[0]), 'ads.example.com');
  assert.equal(extractDomainFromRule(rules[2]), 'github.com');

  const groups: OutboundGroup[] = [
    {
      name: 'Auto',
      mode: 'url-test',
      selected: 'HK-01',
      override: false,
      members: [
        { name: 'HK-01', state: 'up', latency_ms: 35 },
        { name: 'JP-Tokyo', state: 'up', latency_ms: 72 },
      ],
    },
  ];
  const cmds: PaletteCommand[] = [
    { id: 'mode:rule', label: 'Mode: Rule', keywords: 'rule', pinned: true },
    { id: 'action:reload', label: 'Reload Configuration', keywords: 'reload', pinned: true },
  ];

  const cmdOnly = filterPaletteItems('> rel', groups, cmds);
  assert.equal(cmdOnly.length, 1);
  assert.equal(cmdOnly[0].kind, 'command');

  const nodeMatch = filterPaletteItems('tokyo', groups, cmds);
  assert.equal(nodeMatch.length, 1);
  assert.equal(nodeMatch[0].kind, 'node');
});

test('log helpers filter entries and compute severity counts cleanly', () => {
  const entries = [
    { seq: 1, timestamp_ns: 1, level: 'info', domain: 'route', event: 1, session: 1, message: 'matched' },
    { seq: 2, timestamp_ns: 2, level: 'warn', domain: 'dns', event: 2, session: 1, message: 'retry' },
    { seq: 3, timestamp_ns: 3, level: 'error', domain: 'net', event: 3, session: 1, message: 'reset' },
  ];
  assert.deepEqual(countLogSeverities(entries), { info: 1, warn: 1, error: 1 });
  assert.equal(matchesLogFilters(entries[0], 'warn', 'all', ''), false);
  assert.equal(matchesLogFilters(entries[1], 'warn', 'dns', 'ret'), true);
});

test('resolveTransitExit handles rule, direct, and global modes accurately and findProbeableGroup skips selectors', () => {
  const groups: OutboundGroup[] = [
    {
      name: 'Manual',
      mode: 'selector',
      selected: 'HK-01',
      override: false,
      members: [
        { name: 'HK-01', state: 'up', latency_ms: 42 },
        { name: 'US-02', state: 'up', latency_ms: 190 },
      ],
    },
    {
      name: 'AutoBest',
      mode: 'url-test',
      selected: 'JP-01',
      override: false,
      members: [{ name: 'JP-01', state: 'up', latency_ms: 68 }],
    },
  ];
  const labels = { direct: 'Direct', global: 'Global', noGroup: 'None', fallbackSub: 'Outbounds' };

  const directExit = resolveTransitExit({ mode: 'direct', outbound: '' }, groups, labels);
  assert.equal(directExit.label, 'Direct');
  assert.equal(directExit.subtitle, 'Direct');
  assert.equal(directExit.rttMs, undefined);

  const globalMember = resolveTransitExit({ mode: 'global', outbound: 'US-02' }, groups, labels);
  assert.equal(globalMember.label, 'US-02');
  assert.equal(globalMember.subtitle, 'Manual');
  assert.equal(globalMember.rttMs, 190);
  assert.equal(globalMember.tier, 'mid');

  const globalGroup = resolveTransitExit({ mode: 'global', outbound: 'AutoBest' }, groups, labels);
  assert.equal(globalGroup.label, 'JP-01');
  assert.equal(globalGroup.subtitle, 'AutoBest');
  assert.equal(globalGroup.rttMs, 68);

  const ruleExit = resolveTransitExit({ mode: 'rule', outbound: '' }, groups, labels);
  assert.equal(ruleExit.label, 'HK-01');
  assert.equal(ruleExit.rttMs, 42);

  assert.equal(findProbeableGroup(groups)?.name, 'AutoBest');
  assert.equal(findProbeableGroup([groups[0]]), null);
});

test('EN and ZH i18n dictionaries maintain 100% key parity and clean user-facing copy', () => {
  const enKeys = Object.keys(EN) as I18nKey[];
  const zhKeys = Object.keys(ZH) as I18nKey[];
  assert.deepEqual([...enKeys].sort(), [...zhKeys].sort());
  const forbidden = /\.\.\.|\/v1\/|\b(?:kdl|sqlite|wal)\b/i;
  for (const k of enKeys) {
    assert.ok(EN[k].length > 0, `empty EN key ${k}`);
    assert.ok(ZH[k].length > 0, `empty ZH key ${k}`);
    assert.equal(forbidden.test(EN[k]), false, `forbidden text in EN.${k}: ${EN[k]}`);
    assert.equal(forbidden.test(ZH[k]), false, `forbidden text in ZH.${k}: ${ZH[k]}`);
  }
});

test('runtime-health normalizes components, detects degraded state, and formats reasons/details cleanly', () => {
  const healthyComps: RuntimeComponents = {
    listeners: { state: 'running', healthy: true, count: 3 },
    dns: { state: 'running', healthy: true, count: 2, detail: 'resolver' },
    tun: { state: 'disabled', healthy: true, count: 0 },
  };
  assert.equal(hasDegradedComponent(healthyComps), false);
  const norm = normalizeRuntimeComponents(healthyComps);
  assert.equal(norm.length, 3);
  assert.equal(norm[0].degraded, false);
  assert.equal(norm[1].detail, 'resolver');
  assert.equal(norm[2].disabled, true);

  const degradedComps: RuntimeComponents = {
    listeners: { state: 'degraded', healthy: false, count: 2, detail: 'hy2-failed' },
    dns: { state: 'running', healthy: true, count: 1, detail: 'listener' },
    tun: { state: 'degraded', healthy: false, count: 1, detail: 'tun-failed' },
  };
  assert.equal(hasDegradedComponent(degradedComps), true);
  assert.deepEqual(normalizeRestartReasons([' listeners ', 'tun', 'listeners', '', 'dns-fakeip']), [
    'listeners',
    'tun',
    'dns-fakeip',
  ]);

  setLocale('en');
  assert.equal(formatRestartReason('tun-strict-route-dns-hijack', t), 'TUN Strict-Route DNS');
  assert.equal(formatRestartReason('future-reason', t), 'future-reason');
  assert.equal(formatComponentDetail('hy2-failed', t), 'Hysteria2 failed');
  assert.equal(formatComponentDetail('custom-detail', t), 'custom-detail');

  setLocale('zh');
  assert.equal(formatRestartReason('listeners', t), '入站监听');
  assert.equal(formatComponentDetail('tun-failed', t), 'TUN 异常');
  setLocale('en');
});

test('nexusApi.health parses 503 degraded payloads and throws on 401 or non-JSON 503', async () => {
  const origFetch = globalThis.fetch;
  let mode: 'degraded' | 'unauth' | 'proxy503' = 'degraded';
  globalThis.fetch = (async () => {
    if (mode === 'degraded') {
      return new Response(
        JSON.stringify({
          status: 'degraded',
          instance: 'nx-main',
          restart_required: true,
          restart_reasons: ['tun'],
          components: {
            listeners: { state: 'running', healthy: true, count: 2 },
            dns: { state: 'running', healthy: true, count: 1, detail: 'listener' },
            tun: { state: 'degraded', healthy: false, count: 1, detail: 'tun-failed' },
          },
        }),
        { status: 503, headers: { 'content-type': 'application/json' } },
      );
    }
    if (mode === 'unauth') {
      return new Response('{"error":{"code":"unauthorized","message":"denied"}}', { status: 401 });
    }
    return new Response('gateway unavailable', { status: 503 });
  }) as typeof fetch;

  try {
    const h = await nexusApi.health();
    assert.equal(h.status, 'degraded');
    assert.equal(h.instance, 'nx-main');
    assert.equal(h.restart_required, true);
    assert.deepEqual(h.restart_reasons, ['tun']);
    assert.equal(h.components?.tun.healthy, false);

    mode = 'unauth';
    await assert.rejects(() => nexusApi.health(), (err: unknown) => err instanceof ApiError && err.status === 401);

    mode = 'proxy503';
    await assert.rejects(() => nexusApi.health(), (err: unknown) => err instanceof ApiError && err.status === 503);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('nexusApi.reload and AppStore handle 202->operation polling, 409 restart_required, and reload-unavailable', async () => {
  const origFetch = globalThis.fetch;
  let scenario: 'poll-restart' | 'conflict-409' | 'unavailable-409' | 'busy-409' = 'poll-restart';
  let statusGen = '3';
  let opCalls = 0;

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === '/v1/reload') {
      if (scenario === 'poll-restart') {
        return new Response(
          JSON.stringify({ state: 'pending', operation_id: 7, restart_required: false, restart_reasons: [] }),
          { status: 202, headers: { 'content-type': 'application/json' } },
        );
      }
      if (scenario === 'conflict-409') {
        return new Response(
          JSON.stringify({
            state: 'restart_required',
            operation_id: 8,
            restart_required: true,
            restart_reasons: ['dns-listen', 'tun'],
            detail: 'restart required',
          }),
          { status: 409, headers: { 'content-type': 'application/json' } },
        );
      }
      if (scenario === 'unavailable-409') {
        return new Response(
          JSON.stringify({
            error: { code: 'reload-unavailable', message: 'reload-unavailable' },
            restart_required: true,
            restart_reasons: ['listeners'],
          }),
          { status: 409, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{"error":{"code":"reload-busy","message":"reload-busy"}}', { status: 409 });
    }
    if (url === '/v1/operations/7') {
      opCalls++;
      return new Response(
        JSON.stringify({
          id: 7,
          action: 'reload',
          state: opCalls === 1 ? 'pending' : 'failed',
          control_generation: '2',
          restart_required: opCalls > 1,
          restart_reasons: opCalls > 1 ? ['workers', 'dns-fakeip'] : [],
          reason: opCalls > 1 ? 'reload-failed' : undefined,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url === '/v1/status') {
      return new Response(
        JSON.stringify({
          instance: 'nx-1',
          state: 'running',
          workers: 2,
          listeners: 1,
          control_generation: statusGen,
          active_sessions: 0,
          upload_bytes_total: '0',
          download_bytes_total: '0',
          restart_required: false,
          restart_reasons: [],
          components: {
            listeners: { state: 'running', healthy: true, count: 1 },
            dns: { state: 'disabled', healthy: true, count: 0 },
            tun: { state: 'disabled', healthy: true, count: 0 },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response('{"mode":"rule","outbound":""}', { status: 200 });
  }) as typeof fetch;

  try {
    const store = new AppStore();
    const out1 = await store.triggerReload({ maxPolls: 3, pollDelayMs: 1 });
    assert.equal(out1.state, 'failed');
    assert.equal(out1.restart_required, true);
    assert.deepEqual(store.restartReasons, ['workers', 'dns-fakeip']);
    assert.equal(store.restartRequired, true);

    // Status with restart_required: false clears non-sticky restart state and updates components.
    await store.refreshNow();
    assert.equal(store.restartRequired, false);
    assert.deepEqual(store.restartReasons, []);
    assert.equal(store.components?.listeners.count, 1);

    scenario = 'conflict-409';
    const out2 = await store.triggerReload({ maxPolls: 1, pollDelayMs: 1 });
    assert.equal(out2.state, 'restart_required');
    assert.deepEqual(store.restartReasons, ['dns-listen', 'tun']);

    // reload-unavailable stays sticky for same instance + generation until generation advances.
    scenario = 'unavailable-409';
    const out3 = await store.triggerReload({ maxPolls: 1, pollDelayMs: 1 });
    assert.equal(out3.restart_required, true);
    assert.deepEqual(store.restartReasons, ['listeners']);
    await store.refreshNow(); // same instance nx-1, gen 3 -> sticky preserved
    assert.equal(store.restartRequired, true);
    statusGen = '4';
    await store.refreshNow(); // generation advanced -> sticky cleared
    assert.equal(store.restartRequired, false);

    store.ingestHealth({
      status: 'degraded',
      instance: 'nx-1',
      restart_required: true,
      restart_reasons: ['dns-listen'],
      components: {
        listeners: { state: 'running', healthy: true, count: 1 },
        dns: { state: 'degraded', healthy: false, count: 1, detail: 'dns-listener-failed' },
        tun: { state: 'disabled', healthy: true, count: 0 },
      },
    });
    assert.equal(store.restartRequired, true);
    assert.equal(hasDegradedComponent(store.components), true);

    scenario = 'busy-409';
    await assert.rejects(() => nexusApi.reload(), (err: unknown) => err instanceof ApiError && err.code === 'reload-busy');
  } finally {
    globalThis.fetch = origFetch;
  }
});
