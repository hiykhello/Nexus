import { LitElement, html, css } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  classifyEndpoint,
  classifyMemberProtocol,
  collectDetectedEndpoints,
  endpointLabel,
  formatBytes,
  formatRate,
  getLatencyTier,
  groupLabel,
  memberLabel,
  modeOutboundLabel,
  nexusApi,
  type EndpointStatusItem,
  type OutboundGroup,
  type RouteMode,
} from '../api.ts';
import {
  hasDegradedComponent,
  renderComponentHealthStrip,
  renderRestartBanner,
  runtimeHealthStyles,
} from '../components/runtime-health.ts';
import { renderThroughputChart, throughputChartStyles } from '../components/throughput-chart.ts';
import { renderTransitStrip, transitStripStyles } from '../components/transit-strip.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';

@customElement('nexus-overview-page')
export class NexusOverviewPage extends LitElement {
  static styles = [
    sharedStyles,
    runtimeHealthStyles,
    transitStripStyles,
    throughputChartStyles,
    css`
      .hero {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 14px;
      }
      .hero-title {
        display: flex;
        align-items: center;
        gap: 10px;
        font-size: 20px;
        font-weight: 700;
      }
      .kpi-card {
        display: flex;
        flex-direction: column;
        gap: 6px;
      }
      .kpi-down {
        color: var(--nx-down);
      }
      .kpi-up {
        color: var(--nx-up);
      }
      .group-grid {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(250px, 1fr));
        gap: 10px;
        margin-top: 10px;
      }
      .group-tile {
        display: flex;
        flex-direction: column;
        gap: 8px;
        background: var(--nx-well);
        border-radius: 8px;
        padding: 12px;
      }
      .group-tile select {
        width: 100%;
        background: var(--nx-surface);
      }
    `,
  ];

  @state() private groups: OutboundGroup[] = [];
  @state() private endpoints: EndpointStatusItem[] = [];
  @state() private ruleCount = 0;
  @state() private busy = false;
  @state() private toast = '';
  @state() private toastKind: 'ok' | 'warn' | 'err' = 'ok';

  private unsubs: (() => void)[] = [];

  connectedCallback(): void {
    super.connectedCallback();
    this.groups = appStore.latestGroups;
    this.endpoints = appStore.latestEndpoints;
    this.ruleCount = appStore.latestRules.length;
    this.unsubs.push(
      appStore.subscribe(() => {
        if (appStore.latestGroups.length > 0) this.groups = appStore.latestGroups;
        if (appStore.latestEndpoints.length > 0) this.endpoints = appStore.latestEndpoints;
        if (appStore.latestRules.length > 0) this.ruleCount = appStore.latestRules.length;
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
      this.groups = gRes.groups ?? [];
      appStore.setGroupsCache(this.groups);
      if (Array.isArray(gRes.endpoints)) {
        this.endpoints = gRes.endpoints;
        appStore.setEndpointsCache(gRes.endpoints);
      }
      if (rRes?.rules) {
        this.ruleCount = rRes.rules.length;
        appStore.setRulesCache(rRes.rules);
      }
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
      this.showToast(err instanceof Error ? err.message : String(err), 'err');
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
        this.showToast(t('overview.reloadFailed', { reason: outcome.reason || 'reload-failed' }), 'err');
      } else {
        this.showToast(t('overview.reloaded'), 'ok');
      }
      await appStore.refreshNow();
    } catch (err) {
      this.showToast(err instanceof Error ? err.message : String(err), 'err');
    } finally {
      this.busy = false;
    }
  }

  private async doFlushFakeip(): Promise<void> {
    this.busy = true;
    try {
      const res = await nexusApi.flushFakeIp();
      this.showToast(t('overview.flushedFakeip', { count: res.flushed }), 'ok');
    } catch (err) {
      this.showToast(err instanceof Error ? err.message : String(err), 'err');
    } finally {
      this.busy = false;
    }
  }

  private async doClearDns(): Promise<void> {
    this.busy = true;
    try {
      await nexusApi.clearCache('dns');
      this.showToast(t('overview.clearedDns'), 'ok');
    } catch (err) {
      this.showToast(err instanceof Error ? err.message : String(err), 'err');
    } finally {
      this.busy = false;
    }
  }

  private async quickSelect(group: string, member: string): Promise<void> {
    const prev = this.groups;
    const targetMember = prev.find((g) => g.name === group)?.members.find((m) => m.name === member);
    this.groups = prev.map((g) =>
      g.name === group
        ? {
            ...g,
            selected: member,
            selected_display_name: targetMember?.display_name,
            override: g.mode === 'url-test' ? true : g.override,
          }
        : g,
    );
    this.busy = true;
    try {
      await nexusApi.selectGroup(group, member);
      appStore.recordOnset(targetMember ? memberLabel(targetMember) : member, 'node');
      await this.refreshMeta();
    } catch (err) {
      this.groups = prev;
      this.showToast(err instanceof Error ? err.message : String(err), 'err');
    } finally {
      this.busy = false;
    }
  }

  render() {
    const st = appStore.status;
    const components = appStore.components ?? st?.components ?? null;
    const degraded = hasDegradedComponent(components);
    const mode = (appStore.mode?.mode ?? 'rule') as RouteMode;
    const globalTarget = modeOutboundLabel(appStore.mode, this.groups);
    const detectedEndpoints = collectDetectedEndpoints(this.groups, this.endpoints);
    const maxVal = Math.max(1024, ...appStore.history.map((h) => Math.max(h.up, h.down)));

    return html`
      <div class="page">
        <div class="page-head">
          <h2>${t('overview.title')}</h2>
          <div class="row">
            <button type="button" class="sm" @click=${() => void this.handleRefresh()} ?disabled=${this.busy}>
              ${icons.refresh()} ${t('common.refresh')}
            </button>
          </div>
        </div>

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

        <div class="card hero">
          <div class="col" style="gap:6px">
            <div class="hero-title">
              <span class="badge ${st ? (degraded ? 'err' : 'ok') : 'err'}">
                <span class="dot" style=${st && !degraded ? 'background:var(--nx-signal)' : ''}></span>
                ${st
                  ? degraded
                    ? t('overview.heroDegraded')
                    : t('overview.heroRunning')
                  : t(`stream.${appStore.streamState}`)}
              </span>
              <span class="mono" style="font-size:15px">${st?.instance ?? 'nexus'}</span>
            </div>
            <div class="row muted mono">
              <span>${t('overview.gen')} #${st?.control_generation ?? '0'}</span>
              <span>·</span>
              <span>${t('overview.listeners')}: ${st?.listeners ?? 0}</span>
              <span>·</span>
              <span>${t('overview.workers')}: ${st?.workers ?? 0}</span>
              ${globalTarget
                ? html`<span>·</span><span>${t('overview.mode.global')} → ${globalTarget}</span>`
                : ''}
            </div>
            ${renderComponentHealthStrip(components)}
          </div>

          <div class="row">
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
            <button type="button" class="sm" ?disabled=${this.busy} @click=${() => void this.doFlushFakeip()}>
              ${t('overview.flushFakeip')}
            </button>
            <button type="button" class="sm" ?disabled=${this.busy} @click=${() => void this.doClearDns()}>
              ${t('overview.clearDns')}
            </button>
            <button type="button" class="primary sm" ?disabled=${this.busy} @click=${() => void this.doReload()}>
              ${icons.refresh()} ${t('overview.reload')}
            </button>
          </div>
        </div>

        ${renderTransitStrip({
          status: st,
          mode: appStore.mode,
          groups: this.groups,
          ruleCount: this.ruleCount,
          downRate: appStore.downRate,
          upRate: appStore.upRate,
          streamState: appStore.streamState,
        })}

        <div class="bento-grid">
          <div class="card kpi-card">
            <h3>${t('overview.download')}</h3>
            <div class="metric kpi-down">${formatRate(appStore.downRate)}</div>
            <div class="muted tabular">${t('overview.total')} ${formatBytes(st?.download_bytes_total ?? 0)}</div>
          </div>
          <div class="card kpi-card">
            <h3>${t('overview.upload')}</h3>
            <div class="metric kpi-up">${formatRate(appStore.upRate)}</div>
            <div class="muted tabular">${t('overview.total')} ${formatBytes(st?.upload_bytes_total ?? 0)}</div>
          </div>
          <div class="card kpi-card">
            <h3>${t('overview.sessions')}</h3>
            <div class="metric">${st?.active_sessions ?? 0}</div>
            <div class="muted tabular">${t('overview.mode')}: ${t(`overview.mode.${mode}`)}</div>
          </div>
          <div class="card kpi-card">
            <h3>${t('overview.peakCard')}</h3>
            <div class="metric">${formatRate(maxVal)}</div>
            <div class="muted truncate">
              ${globalTarget ? `→ ${globalTarget}` : st?.instance ?? 'nexus'}
            </div>
          </div>
        </div>

        ${renderThroughputChart({
          history: appStore.history,
          onsetMarkers: appStore.onsetMarkers,
          downRate: appStore.downRate,
          upRate: appStore.upRate,
        })}

        <div class="card">
          <div class="row between">
            <h3>${t('overview.quickGroups')}</h3>
            <span class="muted tabular">${this.groups.length}</span>
          </div>
          ${this.groups.length === 0
            ? html`
                <div class="empty-state">
                  <span>${t('overview.noGroups')}</span>
                  <button class="sm" ?disabled=${this.busy} @click=${() => void this.handleRefresh()}>
                    ${icons.refresh()} ${t('common.refresh')}
                  </button>
                </div>
              `
            : html`
                <div class="group-grid">
                  ${this.groups.map((g) => {
                    const gLabel = groupLabel(g);
                    const active = g.members.find((m) => m.name === g.selected);
                    const activeProto = active ? classifyMemberProtocol(active) : null;
                    const tier = active?.breaker_open ? 'down' : getLatencyTier(active?.latency_ms, active?.state);
                    const canSwitch = g.mode === 'selector' || g.mode === 'select' || g.mode === 'url-test';
                    return html`
                      <div class="group-tile">
                        <div class="row between">
                          <strong class="truncate" title=${gLabel}>${gLabel}</strong>
                          <span class="badge lat-${tier}">
                            ${active?.latency_ms !== undefined ? `${active.latency_ms} ms` : t('outbounds.unprobed')}
                          </span>
                        </div>
                        <div class="row between muted" style="font-size:11.5px">
                          <span>${g.mode}</span>
                          <div class="row" style="gap:4px">
                            ${activeProto
                              ? html`<span class="badge ${activeProto.isL3Endpoint ? 'accent' : ''}">${activeProto.badge}</span>`
                              : ''}
                            ${g.override ? html`<span class="badge warn">${t('outbounds.override')}</span>` : ''}
                          </div>
                        </div>
                        <select
                          aria-label=${gLabel}
                          .value=${g.selected}
                          ?disabled=${this.busy || !canSwitch}
                          @change=${(e: Event) =>
                            void this.quickSelect(g.name, (e.target as HTMLSelectElement).value)}
                        >
                          ${g.members.map(
                            (m) => html`
                              <option value=${m.name} ?selected=${m.name === g.selected}>
                                ${memberLabel(m)}${m.latency_ms !== undefined ? ` (${m.latency_ms}ms)` : ''}
                              </option>
                            `,
                          )}
                        </select>
                      </div>
                    `;
                  })}
                </div>
              `}
        </div>

        ${detectedEndpoints.length > 0
          ? html`
              <div class="card">
                <div class="row between">
                  <h3>${t('overview.endpoints')}</h3>
                  <span class="muted tabular">${detectedEndpoints.length}</span>
                </div>
                <div class="group-grid">
                  ${detectedEndpoints.map((ep) => {
                    const info = classifyEndpoint(ep);
                    const st = (ep.state ?? 'unknown').toLowerCase();
                    const ok = st === 'up' || st === 'running' || st === 'active';
                    return html`
                      <div class="group-tile">
                        <div class="row between">
                          <strong class="truncate" title=${endpointLabel(ep)}>${endpointLabel(ep)}</strong>
                          <span class="badge accent">${info.badge}</span>
                        </div>
                        <div class="row between muted" style="font-size:11.5px">
                          <span class="mono">${ep.interface_name || info.label}</span>
                          <span class="badge ${ok ? 'ok' : ''}">${ep.latency_ms !== undefined ? `${ep.latency_ms} ms` : st}</span>
                        </div>
                      </div>
                    `;
                  })}
                </div>
              </div>
            `
          : ''}
      </div>
    `;
  }
}
