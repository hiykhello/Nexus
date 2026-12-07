import { css, html } from 'lit';
import {
  classifyMemberProtocol,
  groupLabel,
  memberLabel,
  type OutboundGroup,
  type OutboundMember,
  type RouteMode,
} from '../api.ts';
import { getFlDelayTone, type FlDelayTone } from '../components/telemetry-math.ts';
import { icons } from '../icons.ts';
import { t } from '../i18n.ts';

export const overviewPageStyles = css`
  .overview { display: flex; flex-direction: column; gap: 16px; }
  .bento-row-1 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; }
  .hero-card {
    grid-column: span 2; position: relative; overflow: hidden;
    display: flex; align-items: center; justify-content: space-between; gap: 18px;
    min-height: 184px; padding: 20px 22px;
    border-radius: 26px; border: 1px solid var(--hairline); background: var(--card);
  }
  .hero-motif {
    position: absolute; top: -44px; right: -38px; width: 208px; height: 208px;
    border-radius: 50%; pointer-events: none;
    background: var(--primary-soft); opacity: var(--motif-opacity, 0.65);
  }
  .hero-motif.err { background: var(--error-soft); }
  .hero-motif.warn { background: var(--tone); }
  .hero-main {
    position: relative; z-index: 1; flex: 1; min-width: 0;
    display: flex; flex-direction: column; justify-content: space-between; gap: 12px; align-self: stretch;
  }
  .status-pill {
    align-self: flex-start; display: inline-flex; align-items: center; gap: 7px;
    padding: 5px 11px; border-radius: 999px; border: none;
    font-size: 11.5px; font-weight: 700; line-height: 1.2; white-space: nowrap;
  }
  .status-pill.ok { background: var(--success-soft); color: var(--success); }
  .status-pill.warn { background: var(--warn-soft); color: var(--warn); }
  .status-pill.err { background: var(--error-soft); color: var(--error); }
  .hero-exit-row { display: flex; align-items: center; gap: 10px; min-width: 0; }
  .hero-exit {
    margin: 0; font-size: 24px; font-weight: 800;
    letter-spacing: -0.025em; line-height: 1.2; color: var(--text);
  }
  .hero-pills { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .hero-pills button { padding: 6px 12px; font-size: 12px; }
  .hero-focal-wrap {
    position: relative; z-index: 1; flex-shrink: 0;
    width: 88px; height: 88px; border-radius: 50%;
    display: flex; align-items: center; justify-content: center;
    background: var(--primary-soft);
  }
  .hero-focal-wrap.err { background: var(--error-soft); }
  .hero-focal-wrap.warn { background: var(--tone); }
  button.hero-cta {
    width: 72px; height: 72px; padding: 0; border-radius: 50%; border: none;
    background: var(--primary-solid); color: var(--primary-fg);
  }
  button.hero-cta.err { background: var(--error); color: #ffffff; }
  button.hero-cta.warn { background: var(--card); color: var(--primary); border: 1px solid var(--hairline-strong); }
  button.hero-cta svg { width: 26px; height: 26px; }
  @keyframes nx-spin { to { transform: rotate(360deg); } }
  .spinning svg { animation: nx-spin 800ms linear infinite; }
  .mode-bar {
    display: flex; align-items: center; gap: 14px; padding: 8px 10px 8px 18px;
    border-radius: 22px; border: 1px solid var(--hairline); background: var(--card);
  }
  .mode-label {
    display: inline-flex; align-items: center; gap: 7px; flex-shrink: 0;
    font-size: 13px; font-weight: 700; color: var(--text-secondary); white-space: nowrap;
  }
  .mode-track {
    flex: 1; min-width: 0; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 4px; padding: 4px; border-radius: 999px; background: var(--tone);
  }
  button.mode-pill {
    min-height: 38px; padding: 7px 12px; border-radius: 999px; border: none;
    background: transparent; color: var(--text-secondary); font-size: 13px; font-weight: 600;
  }
  button.mode-pill.active { background: var(--primary-solid); color: var(--primary-fg); font-weight: 700; }
  .nodes-card {
    display: flex; flex-direction: column; gap: 16px; padding: 20px 22px;
    border-radius: 26px; border: 1px solid var(--hairline); background: var(--card);
  }
  .nodes-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
  .group-tabs { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; min-width: 0; }
  button.group-tab {
    border: none; background: transparent; color: var(--text-secondary);
    padding: 6px 14px; border-radius: 999px; font-size: 13px; font-weight: 600;
  }
  button.group-tab.active { background: var(--primary-soft); color: var(--primary-text); font-weight: 700; }
  .proxy-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
  button.proxy-card {
    width: 100%; min-width: 0; min-height: 76px; padding: 13px 14px;
    border-radius: 16px; border: 1.5px solid transparent; background: var(--tone); color: var(--text);
    display: flex; flex-direction: column; justify-content: space-between; align-items: stretch;
    gap: 8px; text-align: left; font-weight: 600;
  }
  button.proxy-card.active { background: var(--primary-soft); border-color: var(--primary); }
  button.proxy-card:disabled { opacity: 1; cursor: default; }
  .proxy-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; width: 100%; }
  .proxy-name { flex: 1; min-width: 0; font-size: 13.5px; font-weight: 600; color: var(--text); }
  button.proxy-card.active .proxy-name { color: var(--primary-text); font-weight: 700; }
  .check-badge {
    width: 18px; height: 18px; border-radius: 50%; flex-shrink: 0;
    display: inline-flex; align-items: center; justify-content: center;
    background: var(--primary-solid); color: var(--primary-fg);
  }
  .proxy-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; width: 100%; }
  .proxy-meta { font-size: 11px; font-weight: 600; color: var(--text-muted); }
  .proxy-rtt { font-size: 12px; font-weight: 700; white-space: nowrap; }
  @media (max-width: 1024px) {
    .bento-row-1 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .proxy-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  @media (max-width: 600px) {
    .overview { gap: 12px; }
    .bento-row-1 { grid-template-columns: 1fr; gap: 12px; }
    .hero-card { grid-column: auto; min-height: 164px; padding: 18px; }
    .hero-exit { font-size: 20px; }
    .hero-focal-wrap { width: 76px; height: 76px; }
    button.hero-cta { width: 62px; height: 62px; }
    .mode-bar { padding: 7px; }
    .mode-label { display: none; }
    .nodes-card { padding: 16px 18px; }
    .proxy-grid { grid-template-columns: 1fr; }
  }
  @media (hover: hover) and (pointer: fine) {
    button.hero-cta:hover:not(:disabled) { background: var(--primary-hover); transform: scale(1.03); }
    button.hero-cta.err:hover:not(:disabled) { background: var(--error); opacity: 0.92; }
    button.hero-cta.warn:hover:not(:disabled) { background: var(--tone); }
    button.mode-pill:hover:not(:disabled):not(.active) { background: var(--inset); color: var(--text); }
    button.mode-pill.active:hover:not(:disabled) { background: var(--primary-hover); }
    button.group-tab:hover:not(:disabled):not(.active) { background: var(--tone); color: var(--text); }
    button.group-tab.active:hover:not(:disabled) { background: var(--primary-soft); }
    button.proxy-card.switchable:hover:not(:disabled):not(.active) { background: var(--inset); }
    button.proxy-card.active:hover:not(:disabled) { background: var(--primary-soft); }
  }
  @media (pointer: coarse) {
    button.group-tab, button.mode-pill { min-height: 44px; }
  }
`;

function formatNodeDelay(m: OutboundMember): string {
  if (m.breaker_open) return t('outbounds.breaker');
  if (m.latency_ms !== undefined && m.latency_ms > 0) return `${m.latency_ms} ms`;
  const st = (m.state ?? '').toLowerCase();
  if (st === 'timeout') return t('state.timeout');
  if (st === 'down' || st === 'unreachable' || st === 'error' || st === 'failed') {
    return t('outbounds.down');
  }
  return t('outbounds.unprobed');
}

export function renderHeroCard(p: {
  statusCls: 'ok' | 'warn' | 'err';
  statusLabel: string;
  heroLabel: string;
  rttMs?: number;
  exitTone: FlDelayTone;
  canProbeHero: boolean;
  authRequired: boolean;
  busy: boolean;
  reloading: boolean;
  onProbe: () => void;
  onRefresh: () => void;
  onReload: () => void;
}) {
  return html`
    <section class="hero-card" aria-label=${t('overview.title')}>
      <span class="hero-motif ${p.statusCls}" aria-hidden="true"></span>
      <div class="hero-main">
        <span class="status-pill ${p.statusCls}" role="status" aria-live="polite">
          <span class="dot" aria-hidden="true"></span>
          ${p.statusLabel}
        </span>

        <div class="hero-exit-row">
          <h1 class="hero-exit truncate" title=${p.heroLabel}>${p.heroLabel}</h1>
          ${p.rttMs !== undefined && p.rttMs > 0
            ? html`<span class="badge delay-${p.exitTone} mono tabular">${p.rttMs} ms</span>`
            : ''}
        </div>

        <div class="hero-pills">
          ${p.canProbeHero
            ? html`
                <button type="button" class="sm" ?disabled=${p.busy} @click=${p.onProbe}>
                  ${icons.bolt()} ${t('outbounds.probeNode')}
                </button>
              `
            : ''}
          <button type="button" class="sm" ?disabled=${p.busy} @click=${p.onRefresh}>
            ${icons.refresh()} ${t('common.refresh')}
          </button>
        </div>
      </div>

      <div class="hero-focal-wrap ${p.statusCls}">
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
      </div>
    </section>
  `;
}

export function renderModeBar(p: {
  mode: RouteMode;
  busy: boolean;
  onSelectMode: (mode: RouteMode) => void;
}) {
  return html`
    <section class="mode-bar" aria-label=${t('overview.mode')}>
      <span class="mode-label">${icons.rules()} ${t('overview.mode')}</span>
      <div class="mode-track" role="group" aria-label=${t('overview.mode')}>
        ${(
          [
            ['rule', icons.rules],
            ['global', icons.globe],
            ['direct', icons.direct],
          ] as const
        ).map(
          ([m, iconFn]) => html`
            <button
              type="button"
              class="mode-pill ${p.mode === m ? 'active' : ''}"
              aria-pressed=${p.mode === m ? 'true' : 'false'}
              ?disabled=${p.busy}
              @click=${() => p.onSelectMode(m)}
            >
              ${iconFn()} ${t(`overview.mode.${m}`)}
            </button>
          `,
        )}
      </div>
    </section>
  `;
}

export function renderQuickNodesCard(p: {
  groups: readonly OutboundGroup[];
  currentGroup: OutboundGroup | null;
  canSwitch: boolean;
  canProbeGroup: boolean;
  busy: boolean;
  onChooseGroup: (name: string) => void;
  onSelectMember: (group: string, member: string) => void;
  onProbeGroup: (group: OutboundGroup) => void;
  onRefresh: () => void;
  onOpenAll: () => void;
}) {
  const g = p.currentGroup;
  return html`
    <section class="nodes-card" aria-label=${t('overview.quickGroups')}>
      ${!g
        ? html`
            <div class="empty-state">
              <span>${t('overview.noGroups')}</span>
              <button type="button" class="sm" ?disabled=${p.busy} @click=${p.onRefresh}>
                ${icons.refresh()} ${t('common.refresh')}
              </button>
            </div>
          `
        : html`
            <div class="nodes-head">
              ${p.groups.length > 1
                ? html`
                    <div class="group-tabs" role="group" aria-label=${t('overview.quickGroups')}>
                      ${p.groups.map((item) => {
                        const isAct = item.name === g.name;
                        return html`
                          <button
                            type="button"
                            class="group-tab ${isAct ? 'active' : ''}"
                            aria-pressed=${isAct ? 'true' : 'false'}
                            @click=${() => p.onChooseGroup(item.name)}
                          >
                            ${groupLabel(item)}
                          </button>
                        `;
                      })}
                    </div>
                  `
                : html`
                    <div class="row" style="gap:8px">
                      <strong style="font-size:14.5px">${groupLabel(g)}</strong>
                      <span class="muted tabular">${g.members.length}</span>
                    </div>
                  `}
              <div class="row" style="gap:6px">
                ${p.canProbeGroup
                  ? html`
                      <button
                        type="button"
                        class="sm"
                        ?disabled=${p.busy}
                        @click=${() => p.onProbeGroup(g)}
                      >
                        ${icons.bolt()} ${t('outbounds.probeGroup')}
                      </button>
                    `
                  : ''}
                <button type="button" class="sm" @click=${p.onOpenAll}>${t('common.all')}</button>
              </div>
            </div>

            <div class="proxy-grid">
              ${g.members.map((m) => {
                const label = memberLabel(m);
                const isSelected = m.name === g.selected;
                const tone = getFlDelayTone(m.latency_ms, m.state, m.breaker_open);
                const proto = classifyMemberProtocol(m);
                return html`
                  <button
                    type="button"
                    class="proxy-card ${isSelected ? 'active' : ''} ${p.canSwitch ? 'switchable' : ''}"
                    aria-pressed=${isSelected ? 'true' : 'false'}
                    title=${label}
                    ?disabled=${p.busy || !p.canSwitch}
                    @click=${() => p.canSwitch && !p.busy && p.onSelectMember(g.name, m.name)}
                  >
                    <span class="proxy-top">
                      <span class="proxy-name truncate">${label}</span>
                      ${isSelected
                        ? html`<span class="check-badge" aria-hidden="true">${icons.check(10)}</span>`
                        : ''}
                    </span>
                    <span class="proxy-foot">
                      <span class="proxy-meta mono truncate">${proto?.badge ?? ''}</span>
                      <span class="proxy-rtt delay-${tone} mono tabular">${formatNodeDelay(m)}</span>
                    </span>
                  </button>
                `;
              })}
            </div>
          `}
    </section>
  `;
}
