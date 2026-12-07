import { LitElement, html, css } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  displayNameOrTag,
  formatErrorMessage,
  getLatencyTier,
  groupLabel,
  memberLabel,
  nexusApi,
  type OutboundGroup,
  type OutboundMember,
  type RouteMode,
} from '../api.ts';
import {
  hasDegradedComponent,
  renderComponentHealthStrip,
  renderRestartBanner,
  runtimeHealthStyles,
} from '../components/runtime-health.ts';
import { resolveTransitExit } from '../components/telemetry-math.ts';
import { renderThroughputChart, throughputChartStyles } from '../components/throughput-chart.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';

function isSwitchableGroup(group: OutboundGroup): boolean {
  return group.mode === 'selector' || group.mode === 'select' || group.mode === 'url-test';
}

function formatNodeRtt(m: OutboundMember): string {
  if (m.breaker_open) return t('outbounds.breaker');
  if (m.latency_ms !== undefined && m.latency_ms > 0) return `${m.latency_ms}ms`;
  const st = (m.state ?? '').toLowerCase();
  if (st === 'timeout') return t('state.timeout');
  if (st === 'down' || st === 'unreachable' || st === 'error' || st === 'failed') {
    return t('outbounds.down');
  }
  return t('outbounds.unprobed');
}

export const overviewPageStyles = css`
  .overview { display: flex; flex-direction: column; gap: 28px; padding-top: 6px; }
  .hero-band { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px 20px; }
  .hero-focal { display: flex; align-items: baseline; gap: 12px; min-width: 0; flex: 1 1 240px; }
  .hero-dot { width: 9px; height: 9px; border-radius: 50%; flex-shrink: 0; align-self: center; background: var(--nx-muted); }
  .hero-dot.ok { background: var(--nx-signal); }
  .hero-dot.warn { background: var(--nx-warn-fg); }
  .hero-dot.err { background: var(--nx-err-fg); }
  .hero-exit { margin: 0; font-size: 23px; font-weight: 700; letter-spacing: -0.025em; line-height: 1.2; color: var(--nx-text); }
  .hero-rtt { font-size: 13.5px; font-weight: 600; flex-shrink: 0; white-space: nowrap; }
  .hero-issue { font-size: 12px; font-weight: 600; color: var(--nx-err-fg); flex-shrink: 0; white-space: nowrap; }
  .hero-actions { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
  button.reload-btn { border: 1px solid transparent; background: transparent; color: var(--nx-muted); padding: 6px; border-radius: 7px; }
  .nodes-band { display: flex; flex-direction: column; gap: 12px; }
  .group-tabs { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; }
  button.group-tab { border: 1px solid transparent; background: transparent; color: var(--nx-muted); padding: 5px 11px; border-radius: 7px; font-size: 13px; font-weight: 500; }
  button.group-tab.active { background: var(--nx-surface); border-color: var(--nx-border); color: var(--nx-text); font-weight: 600; }
  .node-list { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 6px 12px; }
  button.node-row { position: relative; overflow: hidden; width: 100%; min-width: 0; min-height: 40px; padding: 9px 12px 9px 14px; border-radius: 8px; border: 1px solid transparent; background: transparent; color: var(--nx-text); display: flex; align-items: center; justify-content: space-between; gap: 10px; text-align: left; font-size: 13.5px; font-weight: 500; }
  button.node-row.active { background: var(--nx-surface); border-color: var(--nx-border); font-weight: 600; }
  button.node-row.active::before { content: ''; position: absolute; left: 0; top: 0; bottom: 0; width: 3px; background: var(--nx-signal); }
  button.node-row:disabled { opacity: 1; cursor: default; }
  .node-name { flex: 1; min-width: 0; }
  .node-rtt { flex-shrink: 0; font-size: 12px; font-weight: 600; white-space: nowrap; }
  .sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
  @media (max-width: 1024px) { .node-list { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 600px) {
    .overview { gap: 22px; }
    .hero-exit { font-size: 20px; }
    .node-list { grid-template-columns: 1fr; }
  }
  @media (hover: hover) and (pointer: fine) {
    button.reload-btn:hover:not(:disabled) { background: var(--nx-well); border-color: transparent; color: var(--nx-text); }
    button.group-tab:hover:not(:disabled):not(.active) { background: var(--nx-well); border-color: transparent; color: var(--nx-text); }
    button.group-tab.active:hover:not(:disabled) { background: var(--nx-surface); border-color: var(--nx-border); }
    button.node-row.switchable:hover:not(:disabled):not(.active) { background: var(--nx-well); border-color: transparent; }
    button.node-row.active:hover:not(:disabled) { background: var(--nx-surface); border-color: var(--nx-border-strong); }
  }
  @media (pointer: coarse) {
    button.group-tab, button.node-row { min-height: 44px; }
  }
`;

@customElement('nexus-overview-page')
export class NexusOverviewPage extends LitElement {
  static styles = [sharedStyles, runtimeHealthStyles, throughputChartStyles, overviewPageStyles];

  @state() private groups: OutboundGroup[] = [];
  @state() private activeGroup = '';
  @state() private busy = false;
  @state() private toast = '';
  @state() private toastKind: 'ok' | 'warn' | 'err' = 'ok';

  private unsubs: (() => void)[] = [];

  connectedCallback(): void {
    super.connectedCallback();
    this.syncGroups(appStore.latestGroups);
    this.unsubs.push(
      appStore.subscribe(() => {
        if (appStore.latestGroups.length > 0) this.syncGroups(appStore.latestGroups);
        this.requestUpdate();
      }, 'change'),
      appStore.subscribe(() => void this.refreshMeta(), 'refresh'),
      onLocaleChange(() => this.requestUpdate()),
    );
    void this.refreshMeta();
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    for (const u of this.unsubs) u();
    this.unsubs = [];
  }

  private syncGroups(next: OutboundGroup[]): void {
    this.groups = next;
    if (!next.some((g) => g.name === this.activeGroup)) {
      const preferred = next.find(isSwitchableGroup) ?? next[0] ?? null;
      this.activeGroup = preferred ? preferred.name : '';
    }
  }

  private showToast(msg: string, kind: 'ok' | 'warn' | 'err' = 'ok'): void {
    this.toast = msg;
    this.toastKind = kind;
  }

  private async refreshMeta(): Promise<void> {
    try {
      const [gRes, rRes] = await Promise.all([
        nexusApi.groups(),
        nexusApi.rules().catch(() => null),
      ]);
      const nextGroups = gRes.groups ?? [];
      this.syncGroups(nextGroups);
      appStore.setGroupsCache(nextGroups);
      if (Array.isArray(gRes.endpoints)) appStore.setEndpointsCache(gRes.endpoints);
      if (rRes?.rules) appStore.setRulesCache(rRes.rules);
    } catch {
      // handled by store banner if unauthorized
    }
  }

  private async handleRefresh(): Promise<void> {
    this.busy = true;
    try {
      await Promise.all([appStore.refreshNow(), this.refreshMeta()]);
    } finally {
      this.busy = false;
    }
  }

  private async setMode(mode: RouteMode): Promise<void> {
    const prev = appStore.mode;
    appStore.setModeLocal({
      mode,
      outbound: prev?.outbound ?? '',
      outbound_display_name: prev?.outbound_display_name,
    });
    this.busy = true;
    try {
      const res = await nexusApi.setMode(mode);
      appStore.setModeLocal(res);
      appStore.recordOnset(t(`overview.mode.${mode}`), 'mode');
      this.showToast(t('overview.modeUpdated', { mode: t(`overview.mode.${mode}`) }), 'ok');
    } catch (err) {
      if (prev) appStore.setModeLocal(prev);
      this.showToast(formatErrorMessage(err), 'err');
    } finally {
      this.busy = false;
    }
  }

  private async doReload(): Promise<void> {
    this.busy = true;
    try {
      const outcome = await appStore.triggerReload();
      appStore.recordOnset(t('chart.reloadLabel'), 'reload');
      if (outcome.restart_required) {
        this.showToast(t('overview.reloadRestartRequired'), 'warn');
      } else if (outcome.state === 'succeeded') {
        this.showToast(t('overview.reloadSucceeded'), 'ok');
      } else if (outcome.state === 'failed') {
        this.showToast(t('overview.reloadFailed'), 'err');
      } else {
        this.showToast(t('overview.reloaded'), 'ok');
      }
      await appStore.refreshNow();
    } catch (err) {
      this.showToast(formatErrorMessage(err), 'err');
    } finally {
      this.busy = false;
    }
  }

  private async quickSelect(group: string, member: string): Promise<void> {
    const prev = this.groups;
    const targetMember = prev.find((g) => g.name === group)?.members.find((m) => m.name === member);
    const optimistic = prev.map((g) =>
      g.name === group
        ? {
            ...g,
            selected: member,
            selected_display_name: targetMember?.display_name,
            override: g.mode === 'url-test' ? true : g.override,
          }
        : g,
    );
    this.syncGroups(optimistic);
    appStore.setGroupsCache(optimistic);
    this.busy = true;
    try {
      await nexusApi.selectGroup(group, member);
      appStore.recordOnset(
        targetMember ? memberLabel(targetMember) : displayNameOrTag('', member),
        'node',
      );
      await this.refreshMeta();
    } catch (err) {
      this.syncGroups(prev);
      appStore.setGroupsCache(prev);
      this.showToast(formatErrorMessage(err), 'err');
    } finally {
      this.busy = false;
    }
  }

  render() {
    const st = appStore.status;
    const components = appStore.components ?? st?.components ?? null;
    const degraded = hasDegradedComponent(components);
    const mode = (appStore.mode?.mode ?? 'rule') as RouteMode;
    const stream = appStore.streamState;
    const connected = (stream === 'live' || stream === 'polling') && st !== null;
    const dotCls = degraded ? 'err' : connected ? 'ok' : stream === 'connecting' ? 'warn' : 'err';
    const statusText = st
      ? degraded
        ? t('overview.heroDegraded')
        : t('overview.heroRunning')
      : t(`stream.${stream}`);

    const exit = resolveTransitExit(appStore.mode, this.groups, {
      direct: t('overview.mode.direct'),
      global: t('overview.mode.global'),
      noGroup: t('transit.noGroup'),
      fallbackSub: t('outbounds.title'),
    });
    const heroLabel = !st && this.groups.length === 0 ? statusText : exit.label;
    const currentGroup =
      this.groups.find((g) => g.name === this.activeGroup) ?? this.groups[0] ?? null;
    const canSwitch = currentGroup !== null && isSwitchableGroup(currentGroup);

    return html`
      <div class="overview">
        <header class="hero-band">
          <div class="hero-focal">
            <span class="hero-dot ${dotCls}" aria-hidden="true" title=${statusText}></span>
            <span class="sr-only">${statusText}</span>
            <h1 class="hero-exit truncate" title=${heroLabel}>${heroLabel}</h1>
            ${exit.rttMs !== undefined && exit.tier
              ? html`<span class="hero-rtt mono tabular" style="color:var(--nx-lat-${exit.tier}-fg)">${exit.rttMs}ms</span>`
              : ''}
            ${degraded ? html`<span class="hero-issue">${t('overview.heroDegraded')}</span>` : ''}
          </div>

          <div class="hero-actions">
            <div class="segmented" role="group" aria-label=${t('overview.mode')}>
              ${(['rule', 'global', 'direct'] as RouteMode[]).map(
                (m) => html`
                  <button
                    type="button"
                    class=${mode === m ? 'active' : ''}
                    aria-pressed=${mode === m ? 'true' : 'false'}
                    ?disabled=${this.busy}
                    @click=${() => void this.setMode(m)}
                  >
                    ${t(`overview.mode.${m}`)}
                  </button>
                `,
              )}
            </div>
            <button
              type="button"
              class="reload-btn"
              aria-label=${t('overview.reload')}
              title=${t('overview.reload')}
              ?disabled=${this.busy}
              @click=${() => void this.doReload()}
            >
              ${icons.refresh()}
            </button>
          </div>
        </header>

        ${this.toast
          ? html`
              <div class="toast ${this.toastKind}" role="status" aria-live="polite">
                <span>${this.toast}</span>
                <button
                  type="button"
                  class="ghost sm"
                  aria-label=${t('common.dismiss')}
                  @click=${() => (this.toast = '')}
                >
                  ${icons.close()}
                </button>
              </div>
            `
          : ''}

        ${renderRestartBanner(appStore.restartRequired, appStore.restartReasons)}
        ${degraded ? renderComponentHealthStrip(components) : ''}

        ${renderThroughputChart({
          history: appStore.history,
          onsetMarkers: appStore.onsetMarkers,
          downRate: appStore.downRate,
          upRate: appStore.upRate,
          totalDown: st?.download_bytes_total,
          totalUp: st?.upload_bytes_total,
          activeSessions: st?.active_sessions ?? 0,
          onOpenConnections: () => appStore.requestNavigate('/connections'),
        })}

        <section class="nodes-band" aria-label=${t('overview.quickGroups')}>
          ${!currentGroup
            ? html`
                <div class="empty-state">
                  <span>${t('overview.noGroups')}</span>
                  <button type="button" class="sm" ?disabled=${this.busy} @click=${() => void this.handleRefresh()}>
                    ${icons.refresh()} ${t('common.refresh')}
                  </button>
                </div>
              `
            : html`
                ${this.groups.length > 1
                  ? html`
                      <div class="group-tabs" role="group" aria-label=${t('overview.quickGroups')}>
                        ${this.groups.map((g) => {
                          const gLabel = groupLabel(g);
                          const isAct = g.name === currentGroup.name;
                          return html`
                            <button
                              type="button"
                              class="group-tab ${isAct ? 'active' : ''}"
                              aria-pressed=${isAct ? 'true' : 'false'}
                              @click=${() => (this.activeGroup = g.name)}
                            >
                              ${gLabel}
                            </button>
                          `;
                        })}
                      </div>
                    `
                  : ''}

                <div class="node-list">
                  ${currentGroup.members.map((m) => {
                    const label = memberLabel(m);
                    const isSelected = m.name === currentGroup.selected;
                    const tier = m.breaker_open ? 'down' : getLatencyTier(m.latency_ms, m.state);
                    return html`
                      <button
                        type="button"
                        class="node-row ${isSelected ? 'active' : ''} ${canSwitch ? 'switchable' : ''}"
                        aria-pressed=${isSelected ? 'true' : 'false'}
                        title=${label}
                        ?disabled=${this.busy || !canSwitch}
                        @click=${() =>
                          canSwitch && !this.busy && void this.quickSelect(currentGroup.name, m.name)}
                      >
                        <span class="node-name truncate">${label}</span>
                        <span class="node-rtt mono tabular" style="color:var(--nx-lat-${tier}-fg)">
                          ${formatNodeRtt(m)}
                        </span>
                      </button>
                    `;
                  })}
                </div>
              `}
        </section>
      </div>
    `;
  }
}
