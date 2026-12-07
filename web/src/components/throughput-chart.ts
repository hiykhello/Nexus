import { css, html } from 'lit';
import { formatBytes, formatRate, type OnsetMarker, type RateSample } from '../api.ts';
import { t } from '../i18n.ts';
import { formatChartAriaSummary, mapOnsetMarkersToX } from './telemetry-math.ts';

export const throughputChartStyles = css`
  .tp-band {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .tp-head {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 10px 20px;
  }
  .tp-metrics {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 10px 26px;
  }
  .tp-metric {
    display: inline-flex;
    align-items: baseline;
    gap: 7px;
    white-space: nowrap;
  }
  .tp-arrow {
    font-size: 13px;
    font-weight: 700;
    line-height: 1;
  }
  .tp-rate {
    display: inline-block;
    min-width: 11ch;
    font-size: 15px;
    font-weight: 600;
    color: var(--nx-text);
    font-variant-numeric: tabular-nums;
  }
  .tp-total {
    font-size: 12px;
    color: var(--nx-muted);
    font-variant-numeric: tabular-nums;
  }
  button.conn-btn {
    border: 1px solid transparent;
    background: transparent;
    color: var(--nx-text-secondary);
    padding: 4px 8px;
    margin-right: -8px;
    font-size: 12.5px;
    font-weight: 500;
    border-radius: 6px;
  }
  .spark-wrap {
    position: relative;
    padding-top: 18px;
    border-bottom: 1px solid var(--nx-border);
  }
  .spark {
    width: 100%;
    height: 96px;
    display: block;
  }
  .peak-tag {
    position: absolute;
    top: 0;
    right: 0;
    font-size: 11px;
    color: var(--nx-muted);
    pointer-events: none;
  }
  .mid-tag {
    position: absolute;
    top: 56px;
    right: 0;
    font-size: 10px;
    color: var(--nx-muted);
    pointer-events: none;
  }
  @media (hover: hover) and (pointer: fine) {
    button.conn-btn:hover:not(:disabled) {
      background: var(--nx-well);
      border-color: transparent;
      color: var(--nx-text);
    }
  }
  @media (pointer: coarse) {
    button.conn-btn {
      min-height: 44px;
      padding: 8px 10px;
    }
  }
`;

export function renderThroughputChart(p: {
  history: RateSample[];
  onsetMarkers: OnsetMarker[];
  downRate: number;
  upRate: number;
  totalDown?: string | number;
  totalUp?: string | number;
  activeSessions?: number;
  onOpenConnections?: () => void;
}) {
  const maxVal = Math.max(1024, ...p.history.map((h) => Math.max(h.up, h.down)));
  const ptsOf = (key: 'up' | 'down') =>
    p.history.length < 2
      ? ''
      : p.history
          .map((pt, idx) => {
            const x = (idx / Math.max(1, p.history.length - 1)) * 400;
            const y = 94 - (pt[key] / maxVal) * 80;
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(' ');

  const downPts = ptsOf('down');
  const upPts = ptsOf('up');
  const markers = mapOnsetMarkersToX(p.onsetMarkers, p.history, 400);
  const aria = formatChartAriaSummary(formatRate(maxVal), markers, t);

  return html`
    <section class="tp-band" aria-label=${t('overview.throughput')}>
      <div class="tp-head">
        <div class="tp-metrics tabular">
          <span class="tp-metric" aria-label=${t('overview.download')} title=${t('overview.download')}>
            <span class="tp-arrow mono" style="color:var(--nx-down)" aria-hidden="true">↓</span>
            <span class="tp-rate mono">${formatRate(p.downRate)}</span>
            ${p.totalDown !== undefined
              ? html`<span class="tp-total mono">${formatBytes(p.totalDown)}</span>`
              : ''}
          </span>
          <span class="tp-metric" aria-label=${t('overview.upload')} title=${t('overview.upload')}>
            <span class="tp-arrow mono" style="color:var(--nx-up)" aria-hidden="true">↑</span>
            <span class="tp-rate mono">${formatRate(p.upRate)}</span>
            ${p.totalUp !== undefined
              ? html`<span class="tp-total mono">${formatBytes(p.totalUp)}</span>`
              : ''}
          </span>
        </div>
        <button
          type="button"
          class="conn-btn tabular"
          @click=${() => p.onOpenConnections?.()}
        >
          ${t('transit.sessions', { count: p.activeSessions ?? 0 })}
        </button>
      </div>
      <div class="spark-wrap">
        <span class="peak-tag mono tabular" title=${t('overview.peak')}>${formatRate(maxVal)}</span>
        <span class="mid-tag mono tabular">${t('chart.mid')}</span>
        <svg class="spark" role="img" aria-label=${aria} viewBox="0 0 400 96" preserveAspectRatio="none">
          <line
            x1="0"
            y1="54"
            x2="400"
            y2="54"
            stroke="var(--nx-border)"
            stroke-dasharray="3 5"
            vector-effect="non-scaling-stroke"
          />
          ${downPts
            ? html`
                <polygon fill="var(--nx-down)" fill-opacity="0.10" points="0,94 ${downPts} 400,94"></polygon>
                <polyline
                  fill="none"
                  stroke="var(--nx-down)"
                  stroke-width="1.75"
                  vector-effect="non-scaling-stroke"
                  points=${downPts}
                ></polyline>
              `
            : ''}
          ${upPts
            ? html`
                <polyline
                  fill="none"
                  stroke="var(--nx-up)"
                  stroke-width="1.5"
                  stroke-dasharray="4 3"
                  vector-effect="non-scaling-stroke"
                  points=${upPts}
                ></polyline>
              `
            : ''}
          ${markers.map(
            (m) => html`
              <line
                x1=${m.x.toFixed(1)}
                y1="6"
                x2=${m.x.toFixed(1)}
                y2="94"
                stroke="var(--nx-signal)"
                stroke-opacity="0.55"
                stroke-width="1"
                vector-effect="non-scaling-stroke"
              />
            `,
          )}
        </svg>
      </div>
    </section>
  `;
}
