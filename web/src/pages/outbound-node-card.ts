import { css, html } from 'lit';
import {
  classifyEndpoint,
  classifyMemberProtocol,
  endpointLabel,
  getLatencyTier,
  latencyBars,
  memberLabel,
  type EndpointStatusItem,
  type OutboundCategoryFilter,
  type OutboundMember,
  type OutboundProbeResult,
} from '../api.ts';
import { computeRelativeMeterScale } from '../components/telemetry-math.ts';
import { icons } from '../icons.ts';
import { t } from '../i18n.ts';

export const nodeCardStyles = css`
  .node-card {
    position: relative;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px;
    border-radius: 8px;
    background: var(--nx-well);
    border: 1px solid transparent;
    transition:
      border-color 120ms ease-out,
      background 120ms ease-out,
      transform 120ms cubic-bezier(0.23, 1, 0.32, 1);
  }
  .node-card > .row {
    position: relative;
    z-index: 1;
  }
  .lat-meter {
    position: absolute;
    inset: 0;
    transform-origin: left;
    opacity: var(--nx-meter-opacity, 0.08);
    pointer-events: none;
  }
  .node-card.switchable {
    cursor: pointer;
  }
  .node-card.switchable:active {
    transform: scale(0.98);
  }
  .node-card.selected {
    border-color: var(--nx-accent);
    background: var(--nx-accent-soft);
  }
  .node-select-btn {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    padding: 0;
    color: var(--nx-text);
    font-size: 13.5px;
    font-weight: 700;
    text-align: left;
    justify-content: flex-start;
  }
  .node-select-btn:disabled {
    opacity: 1;
    cursor: default;
  }
  @media (hover: hover) and (pointer: fine) {
    .node-card.switchable:hover {
      border-color: var(--nx-accent-border);
      background: var(--nx-row-hover);
    }
    .node-select-btn:hover:not(:disabled) {
      background: transparent;
      color: var(--nx-accent-text, var(--nx-accent));
    }
  }
  .bars {
    display: inline-flex;
    align-items: flex-end;
    gap: 2px;
    height: 12px;
  }
  .bars span {
    width: 3px;
    border-radius: 1px;
    background: currentColor;
    opacity: 0.24;
  }
  .bars span.on {
    opacity: 1;
  }
  .proto-badge {
    font-size: 10.5px;
    padding: 1px 6px;
    letter-spacing: 0.02em;
  }
  .endpoint-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(235px, 1fr));
    gap: 10px;
    margin-top: 12px;
  }
  .endpoint-card {
    display: flex;
    flex-direction: column;
    gap: 9px;
    padding: 12px;
    border-radius: 8px;
    background: var(--nx-well);
    border: 1px solid var(--nx-border);
  }
`;

export function renderOutboundNodeCard(p: {
  member: OutboundMember;
  liveProbe?: OutboundProbeResult;
  maxHealthy: number;
  selected: boolean;
  canSwitch: boolean;
  busy: boolean;
  probing: boolean;
  onSelect: () => void;
  onProbe: (ev: Event) => void;
}) {
  const m = p.member;
  const label = memberLabel(m);
  const proto = classifyMemberProtocol(m);
  const ms =
    p.liveProbe && p.liveProbe.latency_ms !== undefined && p.liveProbe.latency_ms !== null
      ? p.liveProbe.latency_ms
      : (m.latency_ms ?? null);
  const st = p.liveProbe?.state ?? m.state;
  const tier = m.breaker_open ? 'down' : getLatencyTier(ms, st);
  const bars = latencyBars(ms);
  const statusCode = p.liveProbe?.status_code ?? m.last_status;
  const meter = computeRelativeMeterScale(
    ms,
    p.maxHealthy,
    !m.breaker_open && tier !== 'down' && tier !== 'unprobed',
  );

  return html`
    <div
      class="node-card ${p.selected ? 'selected' : ''} ${p.canSwitch ? 'switchable' : ''}"
      @click=${() => p.canSwitch && !p.busy && p.onSelect()}
    >
      ${meter > 0
        ? html`<span
            class="lat-meter"
            aria-hidden="true"
            style="transform:scaleX(${meter.toFixed(3)});background:var(--nx-lat-${tier}-fg)"
          ></span>`
        : ''}
      <div class="row between">
        <button
          type="button"
          class="node-select-btn truncate"
          title=${label}
          aria-pressed=${p.selected ? 'true' : 'false'}
          ?disabled=${!p.canSwitch || p.busy}
          @click=${(ev: Event) => {
            ev.stopPropagation();
            if (p.canSwitch && !p.busy) p.onSelect();
          }}
        >
          ${label}
        </button>
        <span class="badge lat-${tier}">
          <span class="bars" aria-hidden="true">
            ${[4, 7, 10, 12].map(
              (h, idx) => html`<span class=${idx < bars ? 'on' : ''} style="height:${h}px"></span>`,
            )}
          </span>
          ${m.breaker_open
            ? t('outbounds.breaker')
            : ms !== null
              ? `${ms} ms`
              : st === 'down'
                ? t('outbounds.down')
                : t('outbounds.unprobed')}
        </span>
      </div>
      <div class="row between">
        <div class="row" style="gap:6px; min-width:0; flex:1">
          ${proto
            ? html`<span
                class="badge proto-badge ${proto.isL3Endpoint ? 'accent' : ''}"
                title=${proto.label}
              >
                ${proto.badge}
              </span>`
            : ''}
          <span class="muted mono truncate" style="font-size:11.5px">
            ${m.ewma_ms !== undefined ? `EWMA ${m.ewma_ms}ms` : st}
            ${statusCode !== undefined ? ` · HTTP ${statusCode}` : ''}
          </span>
        </div>
        <button type="button" class="sm" ?disabled=${p.probing} @click=${p.onProbe}>
          ${icons.bolt()} ${p.probing ? t('outbounds.probing') : t('outbounds.probeNode')}
        </button>
      </div>
    </div>
  `;
}

export function renderEndpointCard(p: {
  endpoint: EndpointStatusItem;
  liveProbe?: OutboundProbeResult;
  probing: boolean;
  onProbe?: (ev: Event) => void;
}) {
  const ep = p.endpoint;
  const info = classifyEndpoint(ep);
  const label = endpointLabel(ep);
  const st = (p.liveProbe?.state ?? ep.state ?? 'unknown').toLowerCase();
  const isUp = st === 'up' || st === 'running' || st === 'active' || st === 'ok';
  const isDown = st === 'down' || st === 'error' || st === 'failed' || st === 'degraded';
  const ms =
    p.liveProbe && p.liveProbe.latency_ms !== undefined && p.liveProbe.latency_ms !== null
      ? p.liveProbe.latency_ms
      : (ep.latency_ms ?? null);
  const stateCls = isUp ? 'ok' : isDown ? 'err' : '';
  const modeLabel =
    ep.system === true
      ? t('outbounds.endpoint.system')
      : ep.system === false
        ? t('outbounds.endpoint.userspace')
        : '';

  return html`
    <div class="endpoint-card">
      <div class="row between" style="gap:8px">
        <strong class="truncate" title=${label}>${label}</strong>
        <span class="badge accent proto-badge" title=${info.label}>${info.badge}</span>
      </div>
      <div class="row" style="gap:6px">
        <span class="badge ${stateCls}">
          <span class="dot" aria-hidden="true"></span>
          ${ms !== null ? `${ms} ms` : st}
        </span>
        <span class="badge">
          ${info.isServer ? t('outbounds.endpoint.server') : t('outbounds.endpoint.client')}
        </span>
        ${modeLabel ? html`<span class="badge">${modeLabel}</span>` : ''}
      </div>
      <div class="row between">
        <span class="muted mono truncate" style="font-size:11.5px">
          ${ep.interface_name ? ep.interface_name : info.kind}
          ${typeof ep.peers === 'number' ? ` · ${t('outbounds.endpoint.peers', { count: ep.peers })}` : ''}
        </span>
        ${!info.isServer && p.onProbe
          ? html`
              <button type="button" class="sm" ?disabled=${p.probing} @click=${p.onProbe}>
                ${icons.bolt()} ${p.probing ? t('outbounds.probing') : t('outbounds.probeNode')}
              </button>
            `
          : ''}
      </div>
    </div>
  `;
}

export function renderEndpointsRailItem(p: {
  endpoints: readonly EndpointStatusItem[];
  active: boolean;
  onSelect: () => void;
}) {
  if (p.endpoints.length === 0) return html``;
  const badges = Array.from(new Set(p.endpoints.map((e) => classifyEndpoint(e).badge))).slice(0, 3);
  return html`
    <div class="row between" style="margin-top:8px; margin-bottom:2px">
      <h3>${t('outbounds.endpoints')}</h3>
      <span class="muted tabular">${p.endpoints.length}</span>
    </div>
    <button class="rail-item ${p.active ? 'active' : ''}" @click=${p.onSelect}>
      <div class="row between" style="width:100%">
        <strong>${t('outbounds.endpoints')}</strong>
        <span class="badge accent proto-badge">L3</span>
      </div>
      <div class="row between muted" style="width:100%; font-size:11.5px">
        <span class="truncate">${badges.join(' · ')}</span>
        <span class="tabular">${p.endpoints.length}</span>
      </div>
    </button>
  `;
}

export function renderEndpointsPane(p: {
  total: number;
  endpoints: readonly EndpointStatusItem[];
  search: string;
  liveProbes: ReadonlyMap<string, OutboundProbeResult>;
  probingNodes: ReadonlySet<string>;
  onSearch: (value: string) => void;
  onProbe: (ep: EndpointStatusItem) => void;
}) {
  return html`
    <div class="card">
      <div class="row between" style="gap:10px">
        <div class="row">
          <strong style="font-size:16px">${t('outbounds.endpoints')}</strong>
          <span class="badge accent">${p.total}</span>
        </div>
      </div>
      <div class="row" style="margin-top:12px">
        <input
          data-search-input
          type="search"
          aria-label=${t('outbounds.search')}
          spellcheck="false"
          autocapitalize="none"
          autocorrect="off"
          style="flex:1; min-width:180px"
          placeholder=${t('outbounds.search')}
          .value=${p.search}
          @input=${(e: Event) => p.onSearch((e.target as HTMLInputElement).value)}
        />
      </div>
      ${p.endpoints.length === 0
        ? html`<div class="empty-state"><span>${t('outbounds.endpoint.empty')}</span></div>`
        : html`
            <div class="endpoint-grid">
              ${p.endpoints.map((ep) =>
                renderEndpointCard({
                  endpoint: ep,
                  liveProbe: p.liveProbes.get(ep.name),
                  probing: p.probingNodes.has(ep.name),
                  onProbe: (ev: Event) => {
                    ev.stopPropagation();
                    p.onProbe(ep);
                  },
                }),
              )}
            </div>
          `}
    </div>
  `;
}

export function renderCategoryChips(p: {
  counts: { all: number; proxy: number; endpoint: number } | null;
  active: OutboundCategoryFilter;
  onSelect: (cat: OutboundCategoryFilter) => void;
}) {
  if (!p.counts || p.counts.endpoint <= 0) return html``;
  return html`
    <div class="row" style="margin-top:8px">
      ${(['all', 'proxy', 'endpoint'] as OutboundCategoryFilter[]).map(
        (cat) => html`
          <button
            type="button"
            class="chip ${p.active === cat ? 'active' : ''}"
            aria-pressed=${p.active === cat ? 'true' : 'false'}
            @click=${() => p.onSelect(cat)}
          >
            ${t(`outbounds.filter.${cat}`)}
            <span class="muted tabular">${p.counts![cat]}</span>
          </button>
        `,
      )}
    </div>
  `;
}
