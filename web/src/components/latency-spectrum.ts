import { css, html } from 'lit';
import { getLatencyTier } from '../api.ts';
import { t } from '../i18n.ts';
import { SPECTRUM_TIERS, type SpectrumStats } from './telemetry-math.ts';

export const latencySpectrumStyles = css`
  .spec-wrap {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 8px 14px;
    border-radius: 10px;
    background: var(--tone);
    border: 1px solid var(--hairline);
  }
  .spec-wrap.compact {
    padding: 0;
    background: transparent;
    border: none;
  }
  .spec-bar {
    flex: 1;
    min-width: 48px;
    height: 4px;
    border-radius: 999px;
    background: var(--inset);
    overflow: hidden;
    display: flex;
  }
  .spec-bar.compact {
    height: 2px;
  }
  .spec-seg {
    height: 100%;
    flex-shrink: 0;
  }
  .spec-seg.fast { background: var(--nx-lat-fast-fg); }
  .spec-seg.good { background: var(--nx-lat-good-fg); }
  .spec-seg.mid { background: var(--nx-lat-mid-fg); }
  .spec-seg.slow { background: var(--nx-lat-slow-fg); }
  .spec-seg.down { background: var(--nx-lat-down-fg); }
  .spec-seg.unprobed { background: var(--hairline-strong); }
  .spec-p50 {
    font-size: 11.5px;
    font-weight: 700;
    color: var(--text-muted);
    white-space: nowrap;
  }
`;

export function renderLatencySpectrum(
  stats: SpectrumStats | null,
  opts: { compact?: boolean; showP50?: boolean } = {},
) {
  if (!stats || stats.total <= 0) return html``;
  const ariaLabel = t('outbounds.spectrum', {
    fast: stats.counts.fast,
    good: stats.counts.good,
    mid: stats.counts.mid,
    slow: stats.counts.slow,
    down: stats.counts.down,
    unprobed: stats.counts.unprobed,
  });
  const p50Tier = stats.p50 !== null ? getLatencyTier(stats.p50, 'up') : null;

  return html`
    <div class="spec-wrap ${opts.compact ? 'compact' : ''}">
      <div class="spec-bar ${opts.compact ? 'compact' : ''}" role="img" aria-label=${ariaLabel}>
        ${SPECTRUM_TIERS.map((tier) => {
          const count = stats.counts[tier];
          if (count <= 0) return '';
          return html`<span class="spec-seg ${tier}" style="width:${((count / stats.total) * 100).toFixed(2)}%"></span>`;
        })}
      </div>
      ${opts.showP50
        ? html`
            ${stats.p50 !== null && p50Tier
              ? html`<span class="badge lat-${p50Tier} mono tabular">${t('outbounds.p50', { ms: stats.p50 })}</span>`
              : ''}
            <span class="spec-p50 mono tabular">${stats.probed}/${stats.total}</span>
          `
        : ''}
    </div>
  `;
}
