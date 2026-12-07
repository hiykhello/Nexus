import { css, html } from 'lit';
import {
  connectionOutboundLabel,
  formatBytes,
  formatDuration,
  formatRouteMode,
  formatTargetLabel,
  type ConnectionItem,
} from '../api.ts';
import { normalizeHostQuery } from '../components/palette-logic.ts';
import { icons } from '../icons.ts';
import { t } from '../i18n.ts';
import { appStore } from '../store.ts';

export const connectionDrawerStyles = css`
  .drawer {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 10px 16px;
    margin-top: 10px;
    font-size: 13px;
  }
  .kv {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .kv-label {
    font-size: 11.5px;
    color: var(--nx-muted);
    font-weight: 500;
  }
`;

export function renderConnectionDrawer(
  d: ConnectionItem | null,
  handlers: { onCloseConn: (id: string, ev: Event) => void; onDismiss: () => void },
) {
  if (!d) return html``;
  const host = normalizeHostQuery(d.target ?? '');
  const outboundLabel = formatTargetLabel(connectionOutboundLabel(d));

  return html`
    <div class="card" role="region" aria-label=${t('connections.detail')}>
      <div class="row between">
        <div class="row">
          <strong>${t('connections.detail')}</strong>
          <span class="badge accent mono">#${d.id}</span>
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
          <button type="button" class="sm" @click=${handlers.onDismiss}>
            ${icons.close()} ${t('common.close')}
          </button>
        </div>
      </div>
      <div class="drawer">
        <div class="kv">
          <span class="kv-label">${t('connections.col.inbound')}</span>
          <span>${d.inbound || '-'} (${d.protocol.toUpperCase()})</span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.col.outbound')}</span>
          <span class="truncate" title=${outboundLabel || '-'}>${outboundLabel || '-'}</span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.detail.source')}</span>
          <span class="mono">${d.source || '-'}</span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.col.target')}</span>
          <span class="mono truncate" title=${d.target || `:${d.destination_port}`}>
            ${d.target || `:${d.destination_port}`}
          </span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.col.rule')}</span>
          <span>
            ${formatRouteMode(d.route_mode)} · <span class="mono">${d.route_rule || '-'}</span>
          </span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.col.traffic')}</span>
          <span class="mono">↑ ${formatBytes(d.upload_bytes)} / ↓ ${formatBytes(d.download_bytes)}</span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.detail.process')}</span>
          <span class="mono truncate" title=${d.process_path || '-'}>${d.process_path || '-'}</span>
        </div>
        <div class="kv">
          <span class="kv-label">${t('connections.detail.uidDuration')}</span>
          <span class="mono">${d.source_uid ?? '-'} · ${formatDuration(d.duration_ms)}</span>
        </div>
      </div>
    </div>
  `;
}
