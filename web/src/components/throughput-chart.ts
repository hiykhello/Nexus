import { css, html } from 'lit';
import { formatBytes, formatRate, type OnsetMarker, type RateSample } from '../api.ts';
import { t } from '../i18n.ts';
import {
  buildSmoothWavePaths,
  formatChartAriaSummary,
  mapOnsetMarkersToX,
  splitRateParts,
} from './telemetry-math.ts';

export const throughputChartStyles = css`
  .speed-card {
    position: relative;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    min-height: 184px;
    padding: 18px 20px;
    border-radius: 26px;
    border: 1px solid var(--hairline);
    background: var(--card);
  }
  .speed-head {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    min-height: 26px;
  }
  .speed-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 13px;
    font-weight: 700;
    color: var(--text-secondary);
    white-space: nowrap;
  }
  .speed-arrow {
    font-size: 14px;
    font-weight: 800;
    line-height: 1;
  }
  .speed-peak {
    font-size: 11px;
    color: var(--text-muted);
    white-space: nowrap;
  }
  button.conn-btn {
    border: 1px solid transparent;
    background: var(--tone);
    color: var(--text-secondary);
    padding: 4px 10px;
    font-size: 11.5px;
    font-weight: 700;
    border-radius: 999px;
    white-space: nowrap;
  }
  .speed-body {
    position: relative;
    z-index: 1;
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin-top: 10px;
  }
  .speed-figure {
    display: flex;
    align-items: baseline;
    gap: 5px;
    min-width: 0;
  }
  .speed-value {
    font-size: 27px;
    font-weight: 800;
    letter-spacing: -0.025em;
    line-height: 1.1;
    color: var(--text);
    font-variant-numeric: tabular-nums;
  }
  .speed-unit {
    font-size: 12.5px;
    font-weight: 700;
    color: var(--text-secondary);
    white-space: nowrap;
  }
  .speed-total {
    font-size: 12px;
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
  }
  .speed-wave {
    position: absolute;
    left: -2px;
    right: -2px;
    bottom: 0;
    width: calc(100% + 4px);
    height: 76px;
    display: block;
    pointer-events: none;
  }
  @media (max-width: 600px) {
    .speed-card {
      min-height: 154px;
      padding: 16px 18px;
    }
    .speed-value {
      font-size: 23px;
    }
    .speed-wave {
      height: 62px;
    }
  }
  @media (hover: hover) and (pointer: fine) {
    button.conn-btn:hover:not(:disabled) {
      background: var(--primary-soft);
      color: var(--primary-text);
    }
  }
  @media (pointer: coarse) {
    button.conn-btn {
      min-height: 36px;
      padding: 6px 12px;
    }
  }
`;

function renderWaveSvg(p: {
  wave: ReturnType<typeof buildSmoothWavePaths>;
  colorVar: string;
  aria: string;
  markers?: readonly { x: number }[];
}) {
  return html`
    <svg
      class="speed-wave"
      role="img"
      aria-label=${p.aria}
      viewBox="0 0 240 68"
      preserveAspectRatio="none"
    >
      ${p.wave.hasSignal
        ? html`
            <path
              d=${p.wave.area}
              fill="var(${p.colorVar})"
              style="fill-opacity:var(--wave-fill-opacity,0.14)"
            ></path>
            <path
              d=${p.wave.line}
              fill="none"
              stroke="var(${p.colorVar})"
              stroke-width="2.1"
              stroke-linecap="round"
              stroke-linejoin="round"
              vector-effect="non-scaling-stroke"
            ></path>
          `
        : html`
            <line
              x1="0"
              y1="62"
              x2="240"
              y2="62"
              stroke="var(${p.colorVar})"
              stroke-opacity="0.24"
              stroke-width="1.8"
              vector-effect="non-scaling-stroke"
            />
          `}
      ${(p.markers ?? []).map(
        (m) => html`
          <line
            x1=${m.x.toFixed(1)}
            y1="8"
            x2=${m.x.toFixed(1)}
            y2="66"
            stroke="var(--success)"
            stroke-opacity="0.45"
            stroke-width="1"
            vector-effect="non-scaling-stroke"
          />
        `,
      )}
    </svg>
  `;
}

export function renderSpeedCards(p: {
  history: RateSample[];
  onsetMarkers: OnsetMarker[];
  downRate: number;
  upRate: number;
  totalDown?: string | number;
  totalUp?: string | number;
  activeSessions?: number;
  onOpenConnections?: () => void;
}) {
  const rxSamples = p.history.map((h) => h.down);
  const txSamples = p.history.map((h) => h.up);
  const rxWave = buildSmoothWavePaths(rxSamples, 240, 68, 1024);
  const txWave = buildSmoothWavePaths(txSamples, 240, 68, 1024);
  const markers = mapOnsetMarkersToX(p.onsetMarkers, p.history.slice(-28), 240);
  const downParts = splitRateParts(p.downRate);
  const upParts = splitRateParts(p.upRate);
  const rxAria = formatChartAriaSummary(formatRate(rxWave.peak), markers, t);
  const txAria = formatChartAriaSummary(formatRate(txWave.peak), [], t);

  return html`
    <section class="speed-card" aria-label=${t('overview.download')}>
      <div class="speed-head">
        <span class="speed-title">
          <span class="speed-arrow" style="color:var(--primary)" aria-hidden="true">↓</span>
          ${t('overview.download')}
        </span>
        ${rxWave.peak > 0
          ? html`<span class="speed-peak mono tabular" title=${t('overview.peak')}>${formatRate(rxWave.peak)}</span>`
          : ''}
      </div>
      <div class="speed-body">
        <div class="speed-figure">
          <span class="speed-value mono">${downParts.value}</span>
          <span class="speed-unit mono">${downParts.unit}</span>
        </div>
        <span class="speed-total mono">${formatBytes(p.totalDown ?? 0)}</span>
      </div>
      ${renderWaveSvg({ wave: rxWave, colorVar: '--primary', aria: rxAria, markers })}
    </section>

    <section class="speed-card" aria-label=${t('overview.upload')}>
      <div class="speed-head">
        <span class="speed-title">
          <span class="speed-arrow" style="color:var(--upload)" aria-hidden="true">↑</span>
          ${t('overview.upload')}
        </span>
        <button
          type="button"
          class="conn-btn mono tabular"
          @click=${() => p.onOpenConnections?.()}
        >
          ${t('transit.sessions', { count: p.activeSessions ?? 0 })}
        </button>
      </div>
      <div class="speed-body">
        <div class="speed-figure">
          <span class="speed-value mono">${upParts.value}</span>
          <span class="speed-unit mono">${upParts.unit}</span>
        </div>
        <span class="speed-total mono">${formatBytes(p.totalUp ?? 0)}</span>
      </div>
      ${renderWaveSvg({ wave: txWave, colorVar: '--upload', aria: txAria })}
    </section>
  `;
}
