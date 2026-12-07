import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  filterPaletteItems,
  previewRuleMatch,
  resolveDiagOutbound,
  type PaletteCommand,
} from '../src/components/palette-logic.ts';
import { setLocale } from '../src/i18n.ts';
import {
  connectionDrawerStyles,
  connectionOutboundTone,
  resolveConnectionRuleAction,
} from '../src/pages/connection-drawer.ts';
import { formatLevelPill } from '../src/pages/log-helpers.ts';
import { sharedStyles } from '../src/styles.ts';
import type { OutboundGroup, RuleItem } from '../src/types.ts';

function readWebSrc(rel: string): string {
  return readFileSync(new URL(`../src/${rel}`, import.meta.url), 'utf8');
}

test('connection helpers resolve direct/route/reject posture and Bento drawer/KPI styles stay locked', () => {
  assert.equal(resolveConnectionRuleAction({ outbound: 'direct', path: 'direct' }), 'direct');
  assert.equal(resolveConnectionRuleAction({ outbound: 'bypass', path: '' }), 'direct');
  assert.equal(resolveConnectionRuleAction({ outbound: '', path: 'proxy', route_mode: 'direct' }), 'direct');
  assert.equal(resolveConnectionRuleAction({ outbound: 'reject', path: 'reject' }), 'reject');
  assert.equal(resolveConnectionRuleAction({ outbound: 'block', path: 'block' }), 'reject');
  assert.equal(resolveConnectionRuleAction({ outbound: 'ob_123456', path: 'proxy', route_mode: 'rule' }), 'route');

  assert.equal(connectionOutboundTone('direct'), 'ok');
  assert.equal(connectionOutboundTone('reject'), 'err');
  assert.equal(connectionOutboundTone('ob_123456'), 'accent');

  // Shared Bento KPI / bar / panel primitives
  assert.equal(sharedStyles.cssText.includes('.bento-4'), true);
  assert.equal(sharedStyles.cssText.includes('.kpi-card'), true);
  assert.equal(sharedStyles.cssText.includes('border-radius: 22px'), true);
  assert.equal(sharedStyles.cssText.includes('border-radius: 26px'), true);
  assert.equal(sharedStyles.cssText.includes('border-radius: 18px'), true);

  // Drawer uses 18px tonal inset metadata group, 16px connection rows, and soft tonal concentric pill selector.
  assert.equal(connectionDrawerStyles.cssText.includes('.drawer-meta'), true);
  assert.equal(connectionDrawerStyles.cssText.includes('border-radius: 18px'), true);
  assert.equal(connectionDrawerStyles.cssText.includes('.conn-row'), true);
  assert.equal(connectionDrawerStyles.cssText.includes('border-radius: 16px'), true);
  assert.equal(connectionDrawerStyles.cssText.includes('.rule-pill-track'), true);
  assert.equal(connectionDrawerStyles.cssText.includes('var(--success-soft)'), true);

  const connsSrc = readWebSrc('pages/connections-page.ts');
  const drawerSrc = readWebSrc('pages/connection-drawer.ts');
  assert.equal(connsSrc.includes('renderConnectionKpis'), true);
  assert.equal(connsSrc.includes('bento-bar'), true);
  assert.equal(connsSrc.includes('bento-panel'), true);
  assert.equal(connsSrc.includes('<table'), false);
  assert.equal(drawerSrc.includes('rules.action.direct'), true);
  assert.equal(drawerSrc.includes('rules.action.route'), true);
  assert.equal(drawerSrc.includes('rules.action.reject'), true);
});

test('logs page uses capsule severity pills (ERR/WRN/INF/DBG/TRC) and 14px tonal rows without left-edge bars', () => {
  assert.equal(formatLevelPill('error'), 'ERR');
  assert.equal(formatLevelPill('fatal'), 'ERR');
  assert.equal(formatLevelPill('warn'), 'WRN');
  assert.equal(formatLevelPill('info'), 'INF');
  assert.equal(formatLevelPill('debug'), 'DBG');
  assert.equal(formatLevelPill('trace'), 'TRC');

  const logsSrc = readWebSrc('pages/logs-page.ts');
  assert.equal(logsSrc.includes('bento-bar'), true);
  assert.equal(logsSrc.includes('bento-panel'), true);
  assert.equal(logsSrc.includes('border-radius: 14px'), true);
  assert.equal(logsSrc.includes('formatLevelPill'), true);
  assert.equal(logsSrc.includes('border-left'), false);
});

test('rules, diagnostics, DNS query card, and auth modal follow FlClash Bento visual invariants', () => {
  const rulesSrc = readWebSrc('pages/rules-services-page.ts');
  assert.equal(rulesSrc.includes('bento-panel'), true);
  assert.equal(rulesSrc.includes('.rule-card'), true);
  assert.equal(rulesSrc.includes('border-radius: 16px'), true);
  assert.equal(rulesSrc.includes('var(--primary-soft)'), true);
  assert.equal(rulesSrc.includes('var(--primary-border)'), true);
  assert.equal(rulesSrc.includes('border-left'), false);
  assert.equal(rulesSrc.includes('<table'), false);

  const diagSrc = readWebSrc('pages/diagnostics-page.ts');
  assert.equal(diagSrc.includes('bento-panel'), true);
  assert.equal(diagSrc.includes('.diag-tile'), true);
  assert.equal(diagSrc.includes('border-radius: 16px'), true);
  assert.equal(diagSrc.includes('border-radius: 14px'), true);
  assert.equal(diagSrc.includes('<table'), false);

  const dnsSrc = readWebSrc('pages/dns-query-card.ts');
  assert.equal(dnsSrc.includes('bento-panel'), true);
  assert.equal(dnsSrc.includes('border-radius: 16px'), true);
  assert.equal(dnsSrc.includes('getFlDelayTone'), true);
  assert.equal(dnsSrc.includes('<table'), false);

  const authSrc = readWebSrc('auth-modal.ts');
  assert.equal(authSrc.includes('border-radius: 26px'), true);
  assert.equal(authSrc.includes('border-radius: 16px'), true);
  assert.equal(authSrc.includes('token-input'), true);
});

test('command palette renders Bento radii and normalizes canonical proxy/Proxy groups to Default/默认', () => {
  const paletteSrc = readWebSrc('components/command-palette.ts');
  assert.equal(paletteSrc.includes('border-radius: 26px'), true);
  assert.equal(paletteSrc.includes('border-radius: 18px'), true);
  assert.equal(paletteSrc.includes('border-radius: 14px'), true);
  assert.equal(paletteSrc.includes('group-pill'), true);
  assert.equal(paletteSrc.includes('border-left'), false);

  const groups: OutboundGroup[] = [
    {
      name: 'proxy',
      display_name: 'Proxy',
      mode: 'selector',
      selected: 'hk-01',
      override: false,
      members: [{ name: 'hk-01', display_name: 'HK 01', state: 'up', latency_ms: 48 }],
    },
  ];
  const rules: RuleItem[] = [
    { index: 1, type: 'domain_suffix', action: 'route', target: 'Proxy', summary: 'example.com' },
  ];
  const cmds: PaletteCommand[] = [];

  setLocale('en');
  const enItems = filterPaletteItems('hk', groups, cmds);
  assert.equal(enItems.length, 1);
  assert.equal(enItems[0].kind, 'node');
  if (enItems[0].kind === 'node') {
    assert.equal(enItems[0].groupLabel, 'Default');
  }
  const enDiag = resolveDiagOutbound(previewRuleMatch('api.example.com', rules, 'rule'), groups);
  assert.equal(enDiag?.groupLabel, 'Default');

  setLocale('zh');
  const zhItems = filterPaletteItems('hk', groups, cmds);
  assert.equal(zhItems.length, 1);
  if (zhItems[0].kind === 'node') {
    assert.equal(zhItems[0].groupLabel, '默认');
  }
  const zhDiag = resolveDiagOutbound(previewRuleMatch('api.example.com', rules, 'rule'), groups);
  assert.equal(zhDiag?.groupLabel, '默认');
  setLocale('en');
});
