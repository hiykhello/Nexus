import { css, html } from 'lit';
import { t, type I18nKey } from '../i18n.ts';
import type { ComponentHealth, RuntimeComponents } from '../types.ts';

export const COMPONENT_KEYS = ['listeners', 'dns', 'tun', 'endpoints'] as const;
export type ComponentKey = (typeof COMPONENT_KEYS)[number];

export interface ComponentBadgeInfo {
  key: ComponentKey;
  state: string;
  healthy: boolean;
  count: number;
  detail: string;
  degraded: boolean;
  disabled: boolean;
}

const COMP_LABEL_KEYS: Record<ComponentKey, I18nKey> = {
  listeners: 'health.comp.listeners',
  dns: 'health.comp.dns',
  tun: 'health.comp.tun',
  endpoints: 'health.comp.endpoints',
};

const COMP_DETAIL_KEYS: Record<string, I18nKey> = {
  listener: 'health.detail.listener',
  resolver: 'health.detail.resolver',
  'hy2-failed': 'health.detail.hy2Failed',
  'masque-failed': 'health.detail.masqueFailed',
  'tuic-failed': 'health.detail.tuicFailed',
  'udp-failed': 'health.detail.udpFailed',
  'listener-failed': 'health.detail.listenerFailed',
  'dns-listener-failed': 'health.detail.dnsListenerFailed',
  'tun-failed': 'health.detail.tunFailed',
  'endpoint-failed': 'health.detail.endpointFailed',
  'wireguard-failed': 'health.detail.wireguardFailed',
  'tailscale-failed': 'health.detail.tailscaleFailed',
  'openvpn-failed': 'health.detail.openvpnFailed',
  'openconnect-failed': 'health.detail.openconnectFailed',
};

const RESTART_REASON_KEYS: Record<string, I18nKey> = {
  listeners: 'restart.reason.listeners',
  'dns-listen': 'restart.reason.dnsListen',
  'dns-root': 'restart.reason.dnsRoot',
  'dns-fakeip': 'restart.reason.dnsFakeip',
  'dns-reverse-mapping': 'restart.reason.dnsReverseMapping',
  'dns-response-rules': 'restart.reason.dnsResponseRules',
  tun: 'restart.reason.tun',
  'tun-route-sets': 'restart.reason.tunRouteSets',
  'tun-strict-route-dns-hijack': 'restart.reason.tunStrictRouteDns',
  workers: 'restart.reason.workers',
  control: 'restart.reason.control',
  state: 'restart.reason.state',
  ntp: 'restart.reason.ntp',
  services: 'restart.reason.services',
  'direct-network': 'restart.reason.directNetwork',
  'process-options': 'restart.reason.processOptions',
  'outbound-bootstrap': 'restart.reason.outboundBootstrap',
  'outbound-credentials': 'restart.reason.outboundCredentials',
  outbounds: 'restart.reason.outbounds',
  endpoints: 'restart.reason.endpoints',
  'certificate-provider': 'restart.reason.certProvider',
  routing: 'restart.reason.routing',
  log: 'restart.reason.log',
  config: 'restart.reason.config',
};

export function normalizeRestartReasons(reasons?: readonly string[] | null): string[] {
  if (!Array.isArray(reasons) || reasons.length === 0) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of reasons) {
    if (typeof raw !== 'string') continue;
    const clean = raw.trim();
    if (!clean || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
  }
  return out;
}

export function normalizeRuntimeComponents(
  components?: RuntimeComponents | null,
): ComponentBadgeInfo[] {
  if (!components) return [];
  const out: ComponentBadgeInfo[] = [];
  for (const key of COMPONENT_KEYS) {
    const raw: ComponentHealth | undefined = components[key];
    if (!raw || typeof raw !== 'object') continue;
    const state = typeof raw.state === 'string' && raw.state ? raw.state : 'disabled';
    const healthy = raw.healthy !== false && state !== 'degraded';
    const degraded = !healthy || state === 'degraded';
    const disabled = !degraded && state === 'disabled';
    out.push({
      key,
      state,
      healthy,
      count: typeof raw.count === 'number' && Number.isFinite(raw.count) ? Math.max(0, raw.count) : 0,
      detail: typeof raw.detail === 'string' ? raw.detail.trim() : '',
      degraded,
      disabled,
    });
  }
  return out;
}

export function hasDegradedComponent(components?: RuntimeComponents | null): boolean {
  return normalizeRuntimeComponents(components).some((c) => c.degraded);
}

export function formatComponentDetail(
  detail: string,
  tr: (key: I18nKey) => string = t,
): string {
  const clean = detail.trim();
  if (!clean) return '';
  const key = COMP_DETAIL_KEYS[clean];
  return key ? tr(key) : clean;
}

export function formatRestartReason(
  reason: string,
  tr: (key: I18nKey) => string = t,
): string {
  const clean = reason.trim();
  if (!clean) return '';
  const key = RESTART_REASON_KEYS[clean];
  return key ? tr(key) : clean;
}

export const runtimeHealthStyles = css`
  .health-strip {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    margin-top: 2px;
  }
  .comp-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 8px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    border: 1px solid var(--nx-border);
    background: var(--nx-well);
    color: var(--nx-text-secondary);
    white-space: nowrap;
  }
  .comp-pill.ok .dot {
    background: var(--nx-signal);
  }
  .comp-pill.off {
    opacity: 0.72;
    color: var(--nx-muted);
  }
  .comp-pill.off .dot {
    background: var(--nx-muted);
    opacity: 0.55;
  }
  .comp-pill.err {
    color: var(--nx-err-fg);
    background: var(--nx-err-bg);
    border-color: var(--nx-err-border);
  }
  .comp-meta {
    color: var(--nx-muted);
    font-weight: 500;
  }
  .comp-pill.err .comp-meta {
    color: inherit;
    opacity: 0.92;
  }
  .restart-banner {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px 14px;
    padding: 11px 14px;
    border-radius: 10px;
    background: var(--nx-warn-bg);
    border: 1px solid var(--nx-warn-border);
    color: var(--nx-warn-fg);
    font-size: 13px;
  }
  .restart-head {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }
  .restart-title {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-weight: 700;
  }
  .restart-desc {
    color: var(--nx-text-secondary);
    font-size: 12px;
  }
  .reason-list {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }
`;

export function renderComponentHealthStrip(components?: RuntimeComponents | null) {
  const items = normalizeRuntimeComponents(components);
  if (items.length === 0) return html``;

  return html`
    <div class="health-strip" role="list" aria-label=${t('health.componentsLabel')}>
      ${items.map((item) => {
        const cls = item.degraded ? 'err' : item.disabled ? 'off' : 'ok';
        const label = t(COMP_LABEL_KEYS[item.key]);
        const detailText = formatComponentDetail(item.detail);
        const stateText = item.degraded
          ? t('health.state.degraded')
          : item.disabled
            ? t('health.state.disabled')
            : t('health.state.running');
        const meta = item.degraded
          ? detailText || stateText
          : item.disabled
            ? stateText
            : detailText
              ? `${detailText} · ${item.count}`
              : String(item.count);
        const title = detailText
          ? `${label}: ${stateText} (${item.count}, ${item.detail})`
          : `${label}: ${stateText} (${item.count})`;

        return html`
          <span class="comp-pill ${cls}" role="listitem" title=${title}>
            <span class="dot" aria-hidden="true"></span>
            <span>${label}</span>
            <span class="comp-meta mono">${meta}</span>
          </span>
        `;
      })}
    </div>
  `;
}

export function renderRestartBanner(
  restartRequired: boolean,
  reasons: readonly string[],
) {
  if (!restartRequired) return html``;
  const cleanReasons = normalizeRestartReasons(reasons);

  return html`
    <div class="restart-banner" role="status" aria-live="polite">
      <div class="restart-head">
        <span class="restart-title">
          <span class="dot" aria-hidden="true"></span>
          ${t('restart.title')}
        </span>
        <span class="restart-desc">${t('restart.desc')}</span>
      </div>
      ${cleanReasons.length > 0
        ? html`
            <div class="reason-list">
              ${cleanReasons.map(
                (code) => html`
                  <span class="badge warn" title=${code}>${formatRestartReason(code)}</span>
                `,
              )}
            </div>
          `
        : ''}
    </div>
  `;
}
