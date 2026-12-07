import { LitElement, html } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  displayNameOrTag,
  formatErrorMessage,
  formatNodeState,
  getLatencyTier,
  groupLabel,
  memberLabel,
  nexusApi,
  type OutboundGroup,
  type RouteMode,
} from '../api.ts';
import { renderRestartBanner, runtimeHealthStyles } from '../components/runtime-health.ts';
import {
  formatUptimeClock,
  resolveTransitExit,
} from '../components/telemetry-math.ts';
import { renderSpeedCards, throughputChartStyles } from '../components/throughput-chart.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';
import {
  overviewPageStyles,
  renderHeroCard,
  renderModeBar,
  renderQuickNodesCard,
} from './overview-cards.ts';

function isSwitchableGroup(group: OutboundGroup): boolean {
  return group.mode === 'selector' || group.mode === 'select' || group.mode === 'url-test';
}

function isProbeableGroup(group: OutboundGroup | null): boolean {
  return group !== null && group.mode !== 'select' && group.mode !== 'selector';
}

@customElement('nexus-overview-page')
export class NexusOverviewPage extends LitElement {
  static styles = [sharedStyles, runtimeHealthStyles, throughputChartStyles, overviewPageStyles];

  @state() private groups: OutboundGroup[] = [];
  @state() private activeGroup = '';
  @state() private busy = false;
  @state() private reloading = false;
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
      setTimeout(() => {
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
      const rtt = res.latency_ms !== undefined && res.latency_ms !== null ? ` (${res.latency_ms}ms)` : '';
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
    const mode = (appStore.mode?.mode ?? 'rule') as RouteMode;
    const stream = appStore.streamState;
    const connected = (stream === 'live' || stream === 'polling') && st !== null;
    const statusCls = connected ? 'ok' : stream === 'connecting' ? 'warn' : 'err';
    const uptimeMs =
      st?.uptime_ms && st.uptime_ms > 0
        ? st.uptime_ms
        : connected && appStore.connectedSince > 0
          ? Date.now() - appStore.connectedSince
          : 0;
    const uptimeText = connected ? formatUptimeClock(uptimeMs) : '';
    const statusLabel = connected
      ? uptimeText
        ? `${t('stream.live')} · ${uptimeText}`
        : t('stream.live')
      : t(`stream.${stream}`);

    const exit = resolveTransitExit(appStore.mode, this.groups, {
      direct: t('overview.mode.direct'),
      global: t('overview.mode.global'),
      noGroup: t('transit.noGroup'),
      fallbackSub: t('outbounds.title'),
    });
    const heroLabel = !st && this.groups.length === 0 ? statusLabel : exit.label;
    const currentGroup =
      this.groups.find((g) => g.name === this.activeGroup) ?? this.groups[0] ?? null;

    return html`
      <div class="overview">
        <div class="bento-row-1">
          ${renderHeroCard({
            statusCls,
            statusLabel,
            heroLabel,
            rttMs: mode !== 'direct' ? exit.rttMs : undefined,
            exitTier: exit.breakerOpen ? 'down' : getLatencyTier(exit.rttMs, exit.state),
            canProbeHero:
              mode !== 'direct' && (isProbeableGroup(currentGroup) || Boolean(exit.memberTag)),
            authRequired: appStore.authRequired,
            busy: this.busy,
            reloading: this.reloading,
            onProbe: () => {
              if (isProbeableGroup(currentGroup)) void this.probeGroup(currentGroup!);
              else if (exit.memberTag) void this.probeActiveExit(exit.memberTag, exit.label);
            },
            onRefresh: () => void this.handleRefresh(),
            onReload: () => void this.doReload(),
          })}

          ${renderSpeedCards({
            history: appStore.history,
            onsetMarkers: appStore.onsetMarkers,
            downRate: appStore.downRate,
            upRate: appStore.upRate,
            totalDown: st?.download_bytes_total,
            totalUp: st?.upload_bytes_total,
            activeSessions: st?.active_sessions ?? 0,
            onOpenConnections: () => appStore.requestNavigate('/connections'),
          })}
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

        ${renderModeBar({
          mode,
          busy: this.busy,
          onSelectMode: (m) => void this.setMode(m),
        })}

        ${renderQuickNodesCard({
          groups: this.groups,
          currentGroup,
          canSwitch: currentGroup !== null && isSwitchableGroup(currentGroup),
          canProbeGroup: isProbeableGroup(currentGroup),
          busy: this.busy,
          onChooseGroup: (name) => {
            this.activeGroup = name;
          },
          onSelectMember: (g, m) => void this.quickSelect(g, m),
          onProbeGroup: (g) => void this.probeGroup(g),
          onRefresh: () => void this.handleRefresh(),
          onOpenAll: () => appStore.requestNavigate('/outbounds'),
        })}
      </div>
    `;
  }
}
