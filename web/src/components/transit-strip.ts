import { css, html } from 'lit';
import {
  type ModeResponse,
  type OutboundGroup,
  type RouteMode,
  type StatusResponse,
  type StreamState,
} from '../api.ts';
import { t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { resolveTransitExit } from './telemetry-math.ts';

export const transitStripStyles = css`
  .transit-strip {
    padding: 6px 10px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px;
  }
  .transit-chip {
    min-width: 0;
    max-width: 100%;
    min-height: 30px;
    padding: 4px 10px;
    border: 1px solid transparent;
    border-radius: 7px;
    background: var(--nx-well);
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12.5px;
    font-weight: 600;
    color: var(--nx-text);
  }
  .transit-exit {
    flex: 0 1 auto;
    max-width: 320px;
  }
  .transit-sep {
    color: var(--nx-muted);
    font-size: 14px;
    font-weight: 600;
    padding: 0 2px;
    user-select: none;
    line-height: 1;
  }
  .transit-sep.live {
    color: var(--nx-signal);
  }
  .sig-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--nx-muted);
    flex-shrink: 0;
  }
  .sig-dot.live {
    background: var(--nx-signal);
  }
  @media (hover: hover) and (pointer: fine) {
    .transit-chip:hover {
      background: var(--nx-row-hover);
      border-color: var(--nx-border-strong);
    }
  }
  @media (pointer: coarse) {
    .transit-chip {
      min-height: 44px;
    }
  }
  @media (max-width: 860px) {
    .transit-exit {
      max-width: 100%;
    }
  }
`;

export interface TransitStripProps {
  status: StatusResponse | null;
  mode: ModeResponse | null;
  groups: OutboundGroup[];
  ruleCount: number;
  streamState: StreamState;
}

export function renderTransitStrip(p: TransitStripProps) {
  const live = (p.streamState === 'live' || p.streamState === 'polling') && p.status !== null;
  const activeMode = (p.mode?.mode ?? 'rule') as RouteMode;
  const exit = resolveTransitExit(p.mode, p.groups, {
    direct: t('overview.mode.direct'),
    global: t('overview.mode.global'),
    noGroup: t('transit.noGroup'),
    fallbackSub: t('outbounds.title'),
  });

  return html`
    <div class="card transit-strip" role="region" aria-label=${t('transit.label')}>
      <button
        type="button"
        class="transit-chip"
        title=${p.status?.instance ?? 'nexus'}
        @click=${() => appStore.requestNavigate('/diagnostics')}
      >
        <span class="tabular">${p.status?.listeners ?? 0} ${t('overview.listeners')}</span>
      </button>
      <span class="transit-sep ${live ? 'live' : ''}" aria-hidden="true">›</span>
      <button
        type="button"
        class="transit-chip"
        title=${t('transit.rules', { count: p.ruleCount })}
        @click=${() => appStore.requestNavigate('/services')}
      >
        <span>${t(`overview.mode.${activeMode}`)}</span>
      </button>
      <span class="transit-sep ${live ? 'live' : ''}" aria-hidden="true">›</span>
      <button
        type="button"
        class="transit-chip transit-exit"
        title=${exit.subtitle ? `${exit.subtitle} · ${exit.label}` : exit.label}
        @click=${() =>
          p.groups.length > 0 ? appStore.requestOpenPalette('') : appStore.requestNavigate('/outbounds')}
      >
        <span class="sig-dot ${live ? 'live' : ''}" aria-hidden="true"></span>
        <span class="truncate">${exit.label}</span>
        ${exit.rttMs !== undefined && exit.tier
          ? html`<span class="badge lat-${exit.tier}">${exit.rttMs}ms</span>`
          : ''}
      </button>
      <span class="transit-sep ${live ? 'live' : ''}" aria-hidden="true">›</span>
      <button
        type="button"
        class="transit-chip"
        @click=${() => appStore.requestNavigate('/connections')}
      >
        <span class="tabular">${t('transit.sessions', { count: p.status?.active_sessions ?? 0 })}</span>
      </button>
    </div>
  `;
}
