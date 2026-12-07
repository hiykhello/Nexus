import { css, html } from 'lit';
import {
  connectionOutboundLabel,
  formatBytes,
  formatDuration,
  formatRate,
  formatRouteMode,
  formatTargetLabel,
  type ConnectionItem,
} from '../api.ts';
import { normalizeHostQuery } from '../components/palette-logic.ts';
import { icons } from '../icons.ts';
import { t } from '../i18n.ts';
import { appStore } from '../store.ts';

export type ConnectionRuleAction = 'direct' | 'route' | 'reject';

export function resolveConnectionRuleAction(
  d: Pick<ConnectionItem, 'outbound' | 'path' | 'route_mode'>,
): ConnectionRuleAction {
  const out = (d.outbound || d.path || '').trim().toLowerCase();
  const mode = (d.route_mode ?? '').trim().toLowerCase();
  if (out === 'reject' || out === 'block') return 'reject';
  if (out === 'direct' || out === 'bypass' || mode === 'direct') return 'direct';
  return 'route';
}

export function connectionOutboundTone(outbound: string): 'ok' | 'err' | 'accent' {
  const o = outbound.trim().toLowerCase();
  if (o === 'reject' || o === 'block') return 'err';
  if (o === 'direct' || o === 'bypass') return 'ok';
  return 'accent';
}

export const connectionDrawerStyles = css`
  .drawer-card { display: flex; flex-direction: column; gap: 14px; }
  .drawer-rule-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px 14px; }
  .drawer-rule-group { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 10px; min-width: 0; }
  .rule-pill-track {
    display: inline-grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 4px;
    padding: 4px; border-radius: 999px; background: var(--tone); border: 1px solid var(--hairline);
  }
  button.rule-pill-opt {
    border: 1px solid transparent; background: transparent; color: var(--text-muted);
    padding: 5px 14px; border-radius: 999px; font-size: 12px; font-weight: 600;
    min-height: 30px; white-space: nowrap;
  }
  button.rule-pill-opt.active.direct {
    background: var(--success-soft); color: var(--success); border-color: var(--success-border); font-weight: 700;
  }
  button.rule-pill-opt.active.route {
    background: var(--primary-soft); color: var(--primary-text); border-color: var(--primary-border); font-weight: 700;
  }
  button.rule-pill-opt.active.reject {
    background: var(--error-soft); color: var(--error); border-color: var(--error-border); font-weight: 700;
  }
  .drawer-meta {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px 18px;
    border-radius: 18px; background: var(--tone); border: 1px solid var(--hairline);
    padding: 14px 16px; font-size: 13px;
  }
  .kv { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
  .kv-label { font-size: 11.5px; color: var(--text-muted); font-weight: 600; }
  .kv-val { color: var(--text); font-weight: 600; }
  .conn-list { display: flex; flex-direction: column; gap: 8px; }
  .conn-row {
    display: flex; align-items: center; justify-content: space-between; gap: 14px;
    padding: 12px 14px; border-radius: 16px; background: var(--tone);
    border: 1.5px solid transparent; cursor: pointer;
    transition: background 140ms ease-out, border-color 140ms ease-out;
  }
  .conn-row.selected { background: var(--primary-soft); border-color: var(--primary); }
  .conn-main { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 5px; }
  .conn-top { display: flex; align-items: center; gap: 7px; min-width: 0; }
  .conn-target { font-size: 13.5px; font-weight: 700; color: var(--text); min-width: 0; }
  .conn-row.selected .conn-target { color: var(--primary-text); }
  .conn-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; font-size: 11.5px; color: var(--text-muted); }
  .proto-pill { background: var(--card); color: var(--text-secondary); }
  .conn-side { display: flex; align-items: center; gap: 12px; flex-shrink: 0; }
  .conn-traffic { display: flex; flex-direction: column; align-items: flex-end; gap: 4px; min-width: 152px; }
  .conn-rates { display: inline-flex; align-items: center; gap: 8px; font-size: 12px; font-weight: 600; white-space: nowrap; }
  .traffic-bar { display: flex; height: 3px; width: 100%; border-radius: 999px; background: var(--inset); overflow: hidden; }
  .traffic-bar span { height: 100%; flex-shrink: 0; }
  @media (hover: hover) and (pointer: fine) {
    .conn-row:hover:not(.selected) { background: var(--inset); }
    button.rule-pill-opt:hover:not(:disabled):not(.active) { background: var(--inset); color: var(--text); }
    button.rule-pill-opt.active.direct:hover:not(:disabled) { background: var(--success-soft); }
    button.rule-pill-opt.active.route:hover:not(:disabled) { background: var(--primary-soft); }
    button.rule-pill-opt.active.reject:hover:not(:disabled) { background: var(--error-soft); }
  }
  @media (max-width: 780px) {
    .conn-row { flex-direction: column; align-items: stretch; gap: 10px; }
    .conn-side { justify-content: space-between; }
    .conn-traffic { align-items: flex-start; flex: 1; min-width: 0; }
  }
  @media (pointer: coarse) { button.rule-pill-opt { min-height: 40px; } }
`;

export function renderConnectionKpis(p: {
  count: number;
  tcpCount: number;
  udpCount: number;
  totalDown: number;
  totalUp: number;
  downRate: number;
  upRate: number;
  routeCount: number;
  directCount: number;
}) {
  return html`
    <section class="bento-4" aria-label=${t('connections.title')}>
      <div class="kpi-card">
        <span class="kpi-label">${t('diag.activeConns')}</span>
        <span class="kpi-value mono">${p.count}</span>
        <span class="kpi-sub mono">TCP ${p.tcpCount} · UDP ${p.udpCount}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">
          <span style="color:var(--primary)" aria-hidden="true">↓</span>
          ${t('connections.sort.down')}
        </span>
        <span class="kpi-value mono">${formatBytes(p.totalDown)}</span>
        <span class="kpi-sub mono">${formatRate(p.downRate)}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">
          <span style="color:var(--upload)" aria-hidden="true">↑</span>
          ${t('connections.sort.up')}
        </span>
        <span class="kpi-value mono">${formatBytes(p.totalUp)}</span>
        <span class="kpi-sub mono">${formatRate(p.upRate)}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">${t('connections.sort.bytes')}</span>
        <span class="kpi-value mono">${formatBytes(p.totalDown + p.totalUp)}</span>
        <span class="kpi-sub truncate">
          ${t('rules.action.route')} ${p.routeCount} · ${t('rules.action.direct')} ${p.directCount}
        </span>
      </div>
    </section>
  `;
}

export function renderConnectionRow(p: {
  conn: ConnectionItem;
  maxBytes: number;
  selected: boolean;
  onInspect: (id: string) => void;
  onClose: (id: string, ev: Event) => void;
}) {
  const c = p.conn;
  const target = c.target || `:${c.destination_port}`;
  const outLabel = formatTargetLabel(connectionOutboundLabel(c));
  const outTone = connectionOutboundTone(c.outbound || c.path);
  const upPct = ((Number(c.upload_bytes || 0) / p.maxBytes) * 100).toFixed(1);
  const downPct = ((Number(c.download_bytes || 0) / p.maxBytes) * 100).toFixed(1);

  return html`
    <div
      role="listitem"
      data-conn-id=${c.id}
      class="conn-row ${p.selected ? 'selected' : ''}"
      aria-selected=${p.selected ? 'true' : 'false'}
      tabindex="0"
      @click=${() => p.onInspect(c.id)}
      @keydown=${(e: KeyboardEvent) => {
        if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault();
          p.onInspect(c.id);
        }
      }}
    >
      <div class="conn-main">
        <div class="conn-top">
          <span class="conn-target mono truncate" title=${target}>${target}</span>
          <span class="badge proto-pill mono">${c.protocol.toUpperCase()}</span>
          <span class="badge ${outTone}">${outLabel}</span>
        </div>
        <div class="conn-meta mono">
          <span>#${c.id}</span>
          <span>·</span>
          <span>${c.inbound || '-'}</span>
          ${c.route_rule ? html`<span>·</span><span class="truncate">${c.route_rule}</span>` : ''}
          <span>·</span>
          <span>${formatDuration(c.duration_ms)}</span>
        </div>
      </div>
      <div class="conn-side">
        <div class="conn-traffic">
          <div class="conn-rates mono">
            <span style="color:var(--primary)">↓ ${formatBytes(c.download_bytes)}</span>
            <span style="color:var(--upload)">↑ ${formatBytes(c.upload_bytes)}</span>
          </div>
          <div class="traffic-bar" aria-hidden="true">
            <span style="width:${downPct}%;background:var(--primary)"></span>
            <span style="width:${upPct}%;background:var(--upload)"></span>
          </div>
        </div>
        <button
          type="button"
          class="danger sm"
          ?disabled=${!c.can_close}
          @click=${(e: Event) => p.onClose(c.id, e)}
        >
          ${t('connections.closeOne')}
        </button>
      </div>
    </div>
  `;
}

export function renderConnectionDrawer(
  d: ConnectionItem | null,
  handlers: { onCloseConn: (id: string, ev: Event) => void; onDismiss: () => void },
) {
  if (!d) return html``;
  const host = normalizeHostQuery(d.target ?? '');
  const outboundRaw = d.outbound || d.path || '';
  const outboundLabel = formatTargetLabel(connectionOutboundLabel(d));
  const activeAction = resolveConnectionRuleAction(d);
  const outTone = connectionOutboundTone(outboundRaw);

  const ruleOptions: ReadonlyArray<{ key: ConnectionRuleAction; label: string }> = [
    { key: 'direct', label: t('rules.action.direct') },
    { key: 'route', label: t('rules.action.route') },
    { key: 'reject', label: t('rules.action.reject') },
  ];

  return html`
    <section class="bento-panel drawer-card" role="region" aria-label=${t('connections.detail')}>
      <div class="row between">
        <div class="row" style="min-width:0">
          <strong style="font-size:15.5px">${t('connections.detail')}</strong>
          <span class="badge accent mono">#${d.id}</span>
          <span class="badge mono">${d.protocol.toUpperCase()}</span>
          ${outboundLabel ? html`<span class="badge ${outTone}">${outboundLabel}</span>` : ''}
        </div>
        <div class="row">
          ${host
            ? html`<button type="button" class="sm" @click=${() => appStore.requestOpenPalette(host)}>
                ${icons.search()} ${t('connections.inspectDomain')}
              </button>`
            : ''}
          ${d.route_rule
            ? html`<button type="button" class="sm" @click=${() => appStore.requestRuleFilter(d.route_rule!)}>
                ${icons.rules()} ${t('connections.filterRule')}
              </button>`
            : ''}
          ${d.can_close
            ? html`<button type="button" class="danger sm" @click=${(e: Event) => handlers.onCloseConn(d.id, e)}>
                ${t('connections.closeOne')}
              </button>`
            : ''}
          <button type="button" class="ghost sm" aria-label=${t('common.close')} @click=${handlers.onDismiss}>
            ${icons.close()}
          </button>
        </div>
      </div>

      <div class="drawer-rule-bar">
        <div class="drawer-rule-group">
          <span class="kv-label">${t('rules.col.action')}</span>
          <div class="rule-pill-track" role="group" aria-label=${t('rules.col.action')}>
            ${ruleOptions.map(
              (opt) => html`
                <button
                  type="button"
                  class="rule-pill-opt ${opt.key} ${activeAction === opt.key ? 'active' : ''}"
                  aria-pressed=${activeAction === opt.key ? 'true' : 'false'}
                  title="${t('connections.filterRule')}: ${opt.label}"
                  @click=${() => appStore.requestRuleFilter(opt.key)}
                >
                  ${opt.label}
                </button>
              `,
            )}
          </div>
        </div>
        <div class="row" style="gap:6px">
          <span class="badge">${formatRouteMode(d.route_mode)}</span>
          ${d.route_rule ? html`<span class="badge mono">${d.route_rule}</span>` : ''}
        </div>
      </div>

      <div class="drawer-meta">
        <div class="kv">
          <span class="kv-label">${t('connections.col.inbound')}</span>
          <span class="kv-val">${d.inbound || '-'} · ${d.protocol.toUpperCase()}</span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.col.outbound')}</span>
          <span class="kv-val truncate" title=${outboundLabel || '-'}>${outboundLabel || '-'}</span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.detail.source')}</span>
          <span class="kv-val mono truncate" title=${d.source || '-'}>${d.source || '-'}</span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.col.target')}</span>
          <span class="kv-val mono truncate" title=${d.target || `:${d.destination_port}`}>
            ${d.target || `:${d.destination_port}`}
          </span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.col.rule')}</span>
          <span class="kv-val truncate" title=${d.route_rule || '-'}>
            ${formatRouteMode(d.route_mode)} · <span class="mono">${d.route_rule || '-'}</span>
          </span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.col.traffic')}</span>
          <span class="kv-val mono">
            <span style="color:var(--primary)">↓ ${formatBytes(d.download_bytes)}</span>
            <span class="muted"> / </span>
            <span style="color:var(--upload)">↑ ${formatBytes(d.upload_bytes)}</span>
          </span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.detail.process')}</span>
          <span class="kv-val mono truncate" title=${d.process_path || '-'}>${d.process_path || '-'}</span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.detail.uidDuration')}</span>
          <span class="kv-val mono">${d.source_uid ?? '-'} · ${formatDuration(d.duration_ms)}</span>
        </div>
      </div>
    </section>
  `;
}
