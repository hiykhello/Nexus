import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  formatErrorMessage,
  formatNodeState,
  getLatencyTier,
  groupLabel,
  nexusApi,
  type OutboundGroup,
  type RouteMode,
} from '../api.ts';
import { hasDegradedComponent, runtimeHealthStyles } from '../components/runtime-health.ts';
import { formatUptimeClock, resolveTransitExit } from '../components/telemetry-math.ts';
import { renderSpeedCards, throughputChartStyles } from '../components/throughput-chart.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';
import {
  overviewPageStyles,
  renderHeroCard,
  renderSessionOverviewCard,
} from './overview-cards.ts';

function isProbeableGroup(group: OutboundGroup | null): boolean {
  return group !== null && group.mode !== 'select' && group.mode !== 'selector';
}

@customElement('nexus-overview-page')
export class NexusOverviewPage extends LitElement {
  static styles = [sharedStyles, runtimeHealthStyles, throughputChartStyles, overviewPageStyles];

  @state() private groups: OutboundGroup[] = [];
  @state() private busy = false;
  @state() private reloading = false;
  @state() private toast = '';
  @state() private toastKind: 'ok' | 'warn' | 'err' = 'ok';

  private unsubs: (() => void)[] = [];
  private probeTimer: ReturnType<typeof setTimeout> | null = null;

  connectedCallback(): void {
    super.connectedCallback();
    this.groups = appStore.latestGroups;
    this.unsubs.push(
      appStore.subscribe(() => {
        this.groups = appStore.latestGroups;
        this.requestUpdate();
      }, 'change'),
      appStore.subscribe(() => void this.refreshMeta(), 'refresh'),
      onLocaleChange(() => this.requestUpdate()),
    );
    void this.refreshMeta();
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    if (this.probeTimer !== null) {
      clearTimeout(this.probeTimer);
      this.probeTimer = null;
    }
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
      const nextGroups = gRes.groups ?? [];
      this.groups = nextGroups;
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
    if (appStore.authRequired) {
      appStore.requestOpenAuth();
      return;
    }
    this.busy = true;
    this.reloading = true;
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
      this.reloading = false;
    }
  }

  private async probeGroup(group: OutboundGroup): Promise<void> {
    this.busy = true;
    try {
      await nexusApi.probeGroup(group.name);
      this.showToast(t('outbounds.groupProbed', { group: groupLabel(group) }), 'ok');
      if (this.probeTimer !== null) clearTimeout(this.probeTimer);
      this.probeTimer = setTimeout(() => {
        this.probeTimer = null;
        if (this.isConnected) void this.refreshMeta();
      }, 900);
    } catch (err) {
      this.showToast(formatErrorMessage(err), 'err');
    } finally {
      this.busy = false;
    }
  }

  private async probeActiveExit(memberTag: string, label: string): Promise<void> {
    this.busy = true;
    try {
      const res = await nexusApi.probeOutbound(memberTag);
      const rtt = res.latency_ms !== undefined && res.latency_ms !== null ? ` (${res.latency_ms} ms)` : '';
      this.showToast(
        t('outbounds.nodeProbed', { node: label, state: formatNodeState(res.state), rtt }),
        res.state === 'up' ? 'ok' : 'err',
      );
      await this.refreshMeta();
    } catch (err) {
      this.showToast(formatErrorMessage(err), 'err');
    } finally {
      this.busy = false;
    }
  }

  render() {
    const st = appStore.status;
    const mode = (appStore.mode?.mode ?? 'rule') as RouteMode;
    const stream = appStore.streamState;
    const connected = (stream === 'live' || stream === 'polling') && st !== null;
    const degraded = connected && hasDegradedComponent(appStore.components);
    const statusCls = degraded ? 'warn' : connected ? 'ok' : stream === 'connecting' ? 'warn' : 'err';
    const uptimeMs =
      st?.uptime_ms && st.uptime_ms > 0
        ? st.uptime_ms
        : connected && appStore.connectedSince > 0
          ? Date.now() - appStore.connectedSince
          : 0;
    const uptimeText = connected ? formatUptimeClock(uptimeMs) : '';
    const statusLabel = degraded
      ? t('overview.heroDegraded')
      : connected
        ? t('stream.live')
        : t(`stream.${stream}`);

    const exit = resolveTransitExit(appStore.mode, this.groups, {
      direct: t('overview.mode.direct'),
      global: t('overview.mode.global'),
      noGroup: t('transit.noGroup'),
      fallbackSub: t('outbounds.title'),
    });
    const heroLabel = !st && this.groups.length === 0 ? statusLabel : exit.label;
    const heroSubtitle =
      mode === 'direct'
        ? t('overview.heroDirect')
        : exit.protocolLabel
          ? exit.protocolLabel
          : this.groups.length > 1 && !exit.isDefaultGroup
            ? exit.subtitle
            : '';
    const primaryGroup = this.groups[0] ?? null;

    return html`
      <div class="overview">
        <div class="overview-head">
          <h1 class="overview-title">${t('overview.title')}</h1>
          <div class="overview-head-actions">
            <button type="button" class="sm" ?disabled=${this.busy} @click=${() => void this.handleRefresh()}>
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

        ${renderHeroCard({
          statusCls,
          statusLabel,
          heroLabel,
          subtitle: heroSubtitle,
          mode,
          uptimeText,
          rttMs: mode !== 'direct' ? exit.rttMs : undefined,
          exitTier: exit.breakerOpen ? 'down' : getLatencyTier(exit.rttMs, exit.state),
          canProbeHero:
            mode !== 'direct' && (Boolean(exit.memberTag) || isProbeableGroup(primaryGroup)),
          authRequired: appStore.authRequired,
          busy: this.busy,
          reloading: this.reloading,
          onProbe: () => {
            if (exit.memberTag) void this.probeActiveExit(exit.memberTag, exit.label);
            else if (isProbeableGroup(primaryGroup)) void this.probeGroup(primaryGroup!);
          },
          onReload: () => void this.doReload(),
          onSelectMode: (m) => void this.setMode(m),
          onOpenOutbounds: () => appStore.requestNavigate('/outbounds'),
        })}

        <div class="overview-lower">
          ${renderSpeedCards({
            history: appStore.history,
            onsetMarkers: appStore.onsetMarkers,
            downRate: appStore.downRate,
            upRate: appStore.upRate,
          })}

          ${renderSessionOverviewCard({
            activeSessions: st?.active_sessions ?? 0,
            totalUp: st?.upload_bytes_total,
            totalDown: st?.download_bytes_total,
            rulesCount: appStore.latestRules.length,
            groupsCount: this.groups.length,
            diagDegraded: degraded || appStore.restartRequired,
            onOpenConnections: () => appStore.requestNavigate('/connections'),
            onOpenRules: () => appStore.requestNavigate('/routing'),
            onOpenOutbounds: () => appStore.requestNavigate('/outbounds'),
            onOpenDiagnostics: () => appStore.requestNavigate('/diagnostics'),
          })}
        </div>
      </div>
    `;
  }
}
