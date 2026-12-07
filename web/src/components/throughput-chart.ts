import { css, html } from 'lit';
import { formatBytes, formatRate, type OnsetMarker, type RateSample } from '../api.ts';
import { t } from '../i18n.ts';
import { formatChartAriaSummary, mapOnsetMarkersToX } from './telemetry-math.ts';

export const throughputChartStyles = css`
  .spark-wrap {
    position: relative;
    margin-top: 10px;
    background: var(--nx-well);
    border-radius: 8px;
    padding: 24px 8px 4px;
  }
  .spark {
    width: 100%;
    height: 118px;
    display: block;
  }
  .peak-tag {
    position: absolute;
    top: 5px;
    right: 10px;
    font-size: 11px;
    color: var(--nx-muted);
    pointer-events: none;
  }
  .mid-tag {
    position: absolute;
    top: 76px;
    right: 10px;
    font-size: 10px;
    color: var(--nx-muted);
    pointer-events: none;
  }
  .onset-layer {
    position: absolute;
    inset: 22px 8px 4px;
    pointer-events: none;
    overflow: hidden;
  }
  .onset-tag {
    position: absolute;
    top: 0;
    transform: translateX(-50%);
    font-size: 10px;
    line-height: 1.25;
    font-weight: 600;
    color: var(--nx-accent-text);
    background: var(--nx-well);
    padding: 0 3px;
    border-radius: 3px;
    max-width: 96px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 14px;
    font-size: 12px;
    color: var(--nx-text-secondary);
  }
  .legend-item {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .swatch-solid {
    width: 9px;
    height: 9px;
    border-radius: 50%;
    background: var(--nx-down);
  }
  .swatch-dash {
    width: 14px;
    height: 0;
    border-top: 2px dashed var(--nx-up);
  }
`;

export function renderThroughputChart(p: {
  history: RateSample[];
  onsetMarkers: OnsetMarker[];
  downRate: number;
  upRate: number;
  totalDown?: string | number;
  totalUp?: string | number;
}) {
  const maxVal = Math.max(1024, ...p.history.map((h) => Math.max(h.up, h.down)));
  const ptsOf = (key: 'up' | 'down') =>
    p.history.length < 2
      ? ''
      : p.history
          .map((pt, idx) => {
            const x = (idx / Math.max(1, p.history.length - 1)) * 400;
            const y = 104 - (pt[key] / maxVal) * 80;
            return `${x.toFixed(1)},${y.toFixed(1)}`;
          })
          .join(' ');

  const downPts = ptsOf('down');
  const upPts = ptsOf('up');
  const markers = mapOnsetMarkersToX(p.onsetMarkers, p.history, 400);
  const aria = formatChartAriaSummary(formatRate(maxVal), markers, t);

  return html`
    <div class="card">
      <div class="row between">
        <h2>${t('overview.throughput')}</h2>
        <div class="legend tabular">
          <span class="legend-item" aria-label=${t('overview.download')} title=${t('overview.download')}>
            <span class="swatch-solid" aria-hidden="true"></span>
            <span class="mono" style="color:var(--nx-down)" aria-hidden="true">↓</span>
            <span class="rate-slot mono">${formatRate(p.downRate)}</span>
            ${p.totalDown !== undefined
              ? html`<span class="muted mono">${formatBytes(p.totalDown)}</span>`
              : ''}
          </span>
          <span class="legend-item" aria-label=${t('overview.upload')} title=${t('overview.upload')}>
            <span class="swatch-dash" aria-hidden="true"></span>
            <span class="mono" style="color:var(--nx-up)" aria-hidden="true">↑</span>
            <span class="rate-slot mono">${formatRate(p.upRate)}</span>
            ${p.totalUp !== undefined
              ? html`<span class="muted mono">${formatBytes(p.totalUp)}</span>`
              : ''}
          </span>
        </div>
      </div>
      <div class="spark-wrap">
        <span class="peak-tag mono tabular" title=${t('overview.peak')}>${formatRate(maxVal)}</span>
        <span class="mid-tag mono tabular">${t('chart.mid')}</span>
        ${markers.length > 0
          ? html`
              <div class="onset-layer" aria-hidden="true">
                ${markers.map(
                  (m) => html`
                    <span
                      class="onset-tag mono"
                      style="left:${((m.labelX / 400) * 100).toFixed(2)}%"
                    >
                      ${m.label}
                    </span>
                  `,
                )}
              </div>
            `
          : ''}
        <svg class="spark" role="img" aria-label=${aria} viewBox="0 0 400 112" preserveAspectRatio="none">
          <line
            x1="0"
            y1="64"
            x2="400"
            y2="64"
            stroke="var(--nx-border)"
            stroke-dasharray="3 4"
            vector-effect="non-scaling-stroke"
          />
          ${downPts
            ? html`
                <polygon fill="var(--nx-down)" fill-opacity="0.14" points="0,104 ${downPts} 400,104"></polygon>
                <polyline
                  fill="none"
                  stroke="var(--nx-down)"
                  stroke-width="2"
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
                  stroke-width="1.75"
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
                y1="14"
                x2=${m.x.toFixed(1)}
                y2="104"
                stroke="var(--nx-accent-text)"
                stroke-width="1"
                stroke-dasharray="2 2"
                vector-effect="non-scaling-stroke"
              />
            `,
          )}
        </svg>
      </div>
    </div>
  `;
}
