import { css, html } from 'lit';
import { formatBytes, type LatencyTier, type RouteMode } from '../api.ts';
import { icons } from '../icons.ts';
import { t } from '../i18n.ts';

export const overviewPageStyles = css`
  .overview { display: flex; flex-direction: column; gap: 16px; }
  .overview-head {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
  }
  .overview-title {
    margin: 0; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; color: var(--text);
  }
  .overview-head-actions { display: flex; align-items: center; gap: 8px; }
  .hero-card {
    display: flex; flex-direction: column; gap: 18px;
    padding: 22px; border-radius: 16px;
    border: 1px solid var(--hairline); background: var(--card);
  }
  .hero-top {
    display: flex; align-items: center; justify-content: space-between; gap: 20px;
  }
  .hero-left {
    display: flex; align-items: center; gap: 18px; flex: 1; min-width: 0;
  }
  button.hero-cta {
    width: 64px; height: 64px; padding: 0; border-radius: 50%; border: none; flex-shrink: 0;
    background: var(--primary-solid); color: var(--primary-fg);
    transition: background 140ms ease-out, transform 120ms cubic-bezier(0.23, 1, 0.32, 1);
  }
  button.hero-cta.err { background: var(--error-solid); color: #ffffff; }
  button.hero-cta.warn {
    background: var(--tone); color: var(--text-secondary); border: 1.5px solid var(--hairline-strong);
  }
  button.hero-cta svg { width: 25px; height: 25px; }
  @keyframes nx-spin { to { transform: rotate(360deg); } }
  .spinning svg { animation: nx-spin 800ms linear infinite; }
  .hero-info {
    display: flex; flex-direction: column; gap: 4px; flex: 1; min-width: 0;
  }
  .hero-status {
    display: inline-flex; align-items: center; gap: 7px;
    font-size: 12.5px; font-weight: 600; color: var(--text-secondary);
  }
  .hero-status.err { color: var(--error); }
  .hero-status.warn { color: var(--warn); }
  .status-dot {
    width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; background: var(--success);
  }
  .hero-status.warn .status-dot { background: var(--warn); }
  .hero-status.err .status-dot { background: var(--error); }
  button.hero-exit-btn {
    align-self: flex-start; max-width: 100%; min-width: 0; justify-content: flex-start;
    border: none; background: transparent; text-align: left;
    padding: 2px 4px; margin: -2px -4px; border-radius: 6px;
    font-size: 22px; font-weight: 700; letter-spacing: -0.02em; line-height: 1.25; color: var(--text);
  }
  .hero-sub {
    font-size: 12px; color: var(--text-muted);
  }
  .hero-meta-col {
    display: flex; flex-direction: column; gap: 8px; min-width: 184px; flex-shrink: 0;
  }
  .meta-row {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    font-size: 12.5px; line-height: 1.4;
  }
  .meta-label { color: var(--text-muted); }
  .meta-val { font-weight: 700; color: var(--text); font-variant-numeric: tabular-nums; }
  button.meta-val-btn {
    border: none; background: transparent; padding: 1px 4px; margin: -1px -4px;
    border-radius: 6px; font-size: 12.5px; font-weight: 700; color: var(--text);
  }
  .mode-section {
    display: flex; flex-direction: column; gap: 7px;
  }
  .mode-label {
    font-size: 12px; font-weight: 600; color: var(--text-secondary);
  }
  .mode-track {
    width: 100%; max-width: 340px;
    display: grid; grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 3px; padding: 3px; border-radius: 12px;
    border: 1px solid var(--hairline); background: var(--tone);
  }
  button.mode-pill {
    min-height: 34px; padding: 6px 10px; border-radius: 9px; border: none;
    background: transparent; color: var(--text-secondary); font-size: 13px; font-weight: 500;
  }
  button.mode-pill.active {
    background: var(--primary-solid); color: var(--primary-fg); font-weight: 700;
  }
  .overview-lower {
    display: grid; grid-template-columns: minmax(0, 62fr) minmax(0, 38fr); gap: 16px;
    align-items: stretch;
  }
  .session-card {
    display: flex; flex-direction: column; gap: 10px;
    padding: 20px; border-radius: 16px;
    border: 1px solid var(--hairline); background: var(--card); min-width: 0;
  }
  .session-title {
    margin: 0 0 2px; font-size: 14.5px; font-weight: 700; color: var(--text);
  }
  .kv-list { display: flex; flex-direction: column; gap: 4px; }
  .kv-row,
  button.kv-row-btn {
    width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 10px;
    min-height: 30px; padding: 3px 6px; border-radius: 9px; border: none; background: transparent;
    font-size: 12.5px; color: var(--text); text-align: left;
  }
  .kv-label { color: var(--text-secondary); font-weight: 400; }
  .kv-value {
    display: inline-flex; align-items: center; gap: 5px;
    font-weight: 700; color: var(--text); font-variant-numeric: tabular-nums;
  }
  .kv-chevron { color: var(--text-muted); font-weight: 600; }
  .session-divider { height: 1px; background: var(--hairline); margin: auto 0 2px; }
  .session-actions { display: flex; flex-direction: column; gap: 8px; }
  button.action-nav-row {
    width: 100%; min-height: 40px; padding: 8px 12px; border-radius: 10px;
    border: 1px solid var(--hairline); background: var(--tone); color: var(--text);
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    font-size: 12.5px; font-weight: 600;
  }
  .action-nav-left { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
  .action-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; background: var(--primary); }
  .action-dot.ok { background: var(--success); }
  .action-dot.warn { background: var(--warn); }
  .action-nav-right {
    display: inline-flex; align-items: center; gap: 6px;
    font-size: 11.5px; font-weight: 600; color: var(--text-secondary);
  }
  @media (max-width: 1020px) {
    .overview-lower { grid-template-columns: 1fr; }
  }
  @media (max-width: 840px) {
    .hero-top { flex-direction: column; align-items: stretch; gap: 14px; }
    .hero-meta-col { min-width: 0; border-top: 1px solid var(--hairline); padding-top: 12px; }
  }
  @media (max-width: 600px) {
    .overview { gap: 12px; }
    .hero-card, .session-card { padding: 16px; }
    button.hero-cta { width: 56px; height: 56px; }
    button.hero-exit-btn { font-size: 19px; }
    .mode-track { max-width: none; }
  }
  @media (hover: hover) and (pointer: fine) {
    button.hero-cta:hover:not(:disabled) { background: var(--primary-hover); transform: scale(1.025); }
    button.hero-cta.err:hover:not(:disabled) { background: var(--error-solid); opacity: 0.92; }
    button.hero-cta.warn:hover:not(:disabled) { background: var(--inset); }
    button.hero-exit-btn:hover, button.meta-val-btn:hover, button.kv-row-btn:hover { background: var(--tone); }
    button.kv-row-btn:hover .kv-chevron { color: var(--text-secondary); }
    button.mode-pill:hover:not(:disabled):not(.active) { background: var(--inset); color: var(--text); }
    button.mode-pill.active:hover:not(:disabled) { background: var(--primary-hover); }
    button.action-nav-row:hover { background: var(--inset); border-color: var(--hairline-strong); }
  }
  @media (pointer: coarse) {
    button.mode-pill, button.action-nav-row { min-height: 44px; }
  }
`;

export function renderHeroCard(p: {
  statusCls: 'ok' | 'warn' | 'err';
  statusLabel: string;
  heroLabel: string;
  subtitle: string;
  mode: RouteMode;
  uptimeText: string;
  rttMs?: number;
  exitTier: LatencyTier;
  canProbeHero: boolean;
  authRequired: boolean;
  busy: boolean;
  reloading: boolean;
  onProbe: () => void;
  onReload: () => void;
  onSelectMode: (mode: RouteMode) => void;
  onOpenOutbounds: () => void;
}) {
  return html`
    <section class="hero-card" aria-label=${t('overview.title')}>
      <div class="hero-top">
        <div class="hero-left">
          <button
            type="button"
            class="hero-cta ${p.statusCls} ${p.reloading ? 'spinning' : ''}"
            aria-label=${p.authRequired ? t('auth.openConfig') : t('overview.reload')}
            title=${p.authRequired ? t('auth.openConfig') : t('overview.reload')}
            ?disabled=${p.busy}
            @click=${p.onReload}
          >
            ${p.authRequired ? icons.lock() : icons.refresh()}
          </button>

          <div class="hero-info">
            <span class="hero-status ${p.statusCls}" role="status" aria-live="polite">
              <span class="status-dot" aria-hidden="true"></span>
              ${p.statusLabel}
            </span>
            <button
              type="button"
              class="hero-exit-btn"
              title=${p.heroLabel}
              @click=${p.onOpenOutbounds}
            >
              <span class="truncate">${p.heroLabel}</span>
            </button>
            ${p.subtitle ? html`<span class="hero-sub truncate">${p.subtitle}</span>` : ''}
          </div>
        </div>

        <div class="hero-meta-col">
          <div class="meta-row">
            <span class="meta-label">${t('outbounds.sort.latency')}</span>
            ${p.canProbeHero
              ? html`
                  <button
                    type="button"
                    class="meta-val-btn mono tabular ${p.rttMs && p.rttMs > 0 ? `lat-${p.exitTier}` : 'muted'}"
                    aria-label=${t('overview.probeLatency')}
                    title=${t('overview.probeLatency')}
                    ?disabled=${p.busy}
                    @click=${p.onProbe}
                  >
                    ${p.rttMs !== undefined && p.rttMs > 0 ? `${p.rttMs} ms` : '--'}
                  </button>
                `
              : html`<span class="meta-val mono tabular muted">--</span>`}
          </div>
          <div class="meta-row">
            <span class="meta-label">${t('overview.uptime')}</span>
            <span class="meta-val mono tabular">${p.uptimeText || '--'}</span>
          </div>
        </div>
      </div>

      <div class="mode-section">
        <span class="mode-label">${t('overview.mode')}</span>
        <div class="mode-track" role="group" aria-label=${t('overview.mode')}>
          ${(['rule', 'global', 'direct'] as const).map(
            (m) => html`
              <button
                type="button"
                class="mode-pill ${p.mode === m ? 'active' : ''}"
                aria-pressed=${p.mode === m ? 'true' : 'false'}
                ?disabled=${p.busy}
                @click=${() => p.onSelectMode(m)}
              >
                ${t(`overview.mode.${m}`)}
              </button>
            `,
          )}
        </div>
      </div>
    </section>
  `;
}

export function renderSessionOverviewCard(p: {
  activeSessions: number;
  totalUp?: string | number;
  totalDown?: string | number;
  rulesCount: number;
  groupsCount: number;
  diagDegraded?: boolean;
  onOpenConnections: () => void;
  onOpenRules: () => void;
  onOpenOutbounds: () => void;
  onOpenDiagnostics: () => void;
}) {
  return html`
    <section class="session-card" aria-label=${t('overview.session')}>
      <h2 class="session-title">${t('overview.session')}</h2>

      <div class="kv-list">
        <button type="button" class="kv-row-btn" @click=${p.onOpenConnections}>
          <span class="kv-label">${t('nav.connections')}</span>
          <span class="kv-value mono tabular">
            ${p.activeSessions}<span class="kv-chevron" aria-hidden="true">›</span>
          </span>
        </button>

        <div class="kv-row">
          <span class="kv-label">${t('overview.sessionTotal')}</span>
          <span class="kv-value mono tabular" style="gap:10px">
            <span>↑ ${formatBytes(p.totalUp ?? 0)}</span>
            <span>↓ ${formatBytes(p.totalDown ?? 0)}</span>
          </span>
        </div>

        <button type="button" class="kv-row-btn" @click=${p.onOpenRules}>
          <span class="kv-label">${t('rules.tableTitle')}</span>
          <span class="kv-value mono tabular">
            ${p.rulesCount > 0 ? p.rulesCount : '--'}<span class="kv-chevron" aria-hidden="true">›</span>
          </span>
        </button>
      </div>

      <div class="session-divider" aria-hidden="true"></div>

      <div class="session-actions">
        <button type="button" class="action-nav-row" @click=${p.onOpenOutbounds}>
          <span class="action-nav-left">
            <span class="action-dot ok" aria-hidden="true"></span>
            <span>${t('nav.outbounds')}</span>
          </span>
          <span class="action-nav-right mono tabular">${p.groupsCount > 0 ? p.groupsCount : '--'} ›</span>
        </button>

        <button type="button" class="action-nav-row" @click=${p.onOpenDiagnostics}>
          <span class="action-nav-left">
            <span class="action-dot ${p.diagDegraded ? 'warn' : ''}" aria-hidden="true"></span>
            <span>${t('nav.diagnostics')}</span>
          </span>
          <span class="action-nav-right">›</span>
        </button>
      </div>
    </section>
  `;
}
