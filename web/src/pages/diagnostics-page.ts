import { LitElement, html, css } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  formatControlEvent,
  formatErrorMessage,
  nexusApi,
  type ControlEventItem,
  type DiagnosticsResponse,
  type HealthResponse,
} from '../api.ts';
import {
  renderComponentHealthStrip,
  renderRestartBanner,
  runtimeHealthStyles,
} from '../components/runtime-health.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';

@customElement('nexus-diagnostics-page')
export class NexusDiagnosticsPage extends LitElement {
  static styles = [
    sharedStyles,
    runtimeHealthStyles,
    css`
      .metrics-pre {
        margin: 8px 0 0;
        padding: 12px;
        border-radius: 8px;
        background: var(--nx-well);
        max-height: 260px;
        overflow: auto;
        overscroll-behavior: contain;
        white-space: pre-wrap;
        word-break: break-all;
        font-size: 11.5px;
        line-height: 1.45;
      }
      .kv-table td {
        padding: 7px 10px;
      }
      .kv-table td:first-child {
        color: var(--nx-muted);
        width: 48%;
      }
      .kv-table td:last-child {
        text-align: right;
        font-weight: 600;
      }
    `,
  ];

  @state() private diag: DiagnosticsResponse | null = null;
  @state() private health: HealthResponse | null = null;
  @state() private events: ControlEventItem[] = [];
  @state() private metricsText = '';
  @state() private metricsEnabled = false;
  @state() private showRawMetrics = false;
  @state() private copied = false;
  @state() private busy = false;
  @state() private toast = '';
  @state() private toastKind: 'ok' | 'err' = 'ok';

  private unsubs: (() => void)[] = [];

  connectedCallback(): void {
    super.connectedCallback();
    this.unsubs.push(
      appStore.subscribe(() => void this.refresh(), 'refresh'),
      onLocaleChange(() => this.requestUpdate()),
    );
    void this.refresh();
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    for (const u of this.unsubs) u();
    this.unsubs = [];
  }

  private async refresh(): Promise<void> {
    this.busy = true;
    try {
      const [diag, health, evs] = await Promise.all([
        nexusApi.diagnostics(),
        nexusApi.health(),
        nexusApi.events(0).catch(() => null),
      ]);
      this.diag = diag;
      this.health = health;
      appStore.ingestHealth(health);
      this.events = (evs?.events ?? []).slice(-30).reverse();
    } catch (err) {
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    } finally {
      this.busy = false;
    }

    try {
      this.metricsText = await nexusApi.metricsText();
      this.metricsEnabled = true;
    } catch {
      this.metricsText = '';
      this.metricsEnabled = false;
    }
  }

  private async notifyNetworkChange(): Promise<void> {
    this.busy = true;
    try {
      await nexusApi.networkChange();
      this.toast = t('diag.networkNotified');
      this.toastKind = 'ok';
      await this.refresh();
    } catch (err) {
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    } finally {
      this.busy = false;
    }
  }

  private async copyJsonReport(): Promise<void> {
    // Strictly redacted diagnostic snapshot — never includes bearer token or auth headers.
    const report = {
      captured_at: new Date().toISOString(),
      theme: appStore.resolvedTheme,
      transport: appStore.streamTransport,
      stream_state: appStore.streamState,
      health: this.health,
      status: appStore.status,
      mode: appStore.mode,
      diagnostics: this.diag,
      recent_events: this.events,
      metrics_sample: this.metricsEnabled ? this.parsedMetricLines() : [],
    };
    try {
      await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
      this.copied = true;
      setTimeout(() => (this.copied = false), 1600);
    } catch {
      // clipboard unavailable
    }
  }

  private parsedMetricLines(): Array<{ name: string; value: string }> {
    return this.metricsText
      .split('\n')
      .filter((l) => l && !l.startsWith('#'))
      .slice(0, 24)
      .map((line) => {
        const sp = line.lastIndexOf(' ');
        return sp > 0
          ? { name: line.slice(0, sp), value: line.slice(sp + 1) }
          : { name: line, value: '' };
      });
  }

  render() {
    const metricLines = this.metricsEnabled ? this.parsedMetricLines() : [];
    const components = this.health?.components ?? appStore.components;
    const restartRequired = this.health?.restart_required ?? appStore.restartRequired;
    const restartReasons = this.health?.restart_reasons ?? appStore.restartReasons;
    const healthOk = this.health?.status === 'ok';

    return html`
      <div class="page">
        <div class="page-head">
          <div class="row">
            <h2>${t('diag.title')}</h2>
            ${this.health
              ? html`<span class="badge ${healthOk ? 'ok' : 'err'}">
                  <span class="dot" aria-hidden="true"></span>
                  ${healthOk ? t('overview.heroRunning') : t('overview.heroDegraded')}
                  ${this.health.instance ? ` · ${this.health.instance}` : ''}
                </span>`
              : ''}
          </div>
          <div class="row">
            <button type="button" class="sm" @click=${() => appStore.requestOpenAuth()}>
              ${icons.lock()} ${t('auth.openConfig')}
            </button>
            <button type="button" class="sm" ?disabled=${this.busy} @click=${() => void this.notifyNetworkChange()}>
              ${icons.bolt()} ${t('diag.networkChange')}
            </button>
            <button type="button" class="sm" @click=${() => void this.copyJsonReport()}>
              ${icons.copy()} ${this.copied ? t('common.copied') : t('diag.copySnapshot')}
            </button>
            <button type="button" class="primary sm" ?disabled=${this.busy} @click=${() => void this.refresh()}>
              ${icons.refresh()} ${t('common.refresh')}
            </button>
          </div>
        </div>

        ${renderRestartBanner(restartRequired, restartReasons)}
        ${renderComponentHealthStrip(components)}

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

        ${this.diag
          ? html`
              <div class="card col">
                <h3>${t('diag.summaryTitle')}</h3>
                <div class="table-wrap">
                  <table class="kv-table">
                    <tbody>
                      <tr>
                        <td>${t('diag.instance')}</td>
                        <td class="mono">${this.diag.instance}</td>
                      </tr>
                      <tr>
                        <td>${t('diag.listeners')}</td>
                        <td class="mono">${this.diag.listeners}</td>
                      </tr>
                      <tr>
                        <td>${t('diag.activeConns')}</td>
                        <td class="mono">${this.diag.active_connections}</td>
                      </tr>
                      <tr>
                        <td>${t('diag.authorized')}</td>
                        <td class="mono" style="color:var(--nx-ok-fg)">${this.diag.authorized_requests}</td>
                      </tr>
                      <tr>
                        <td>${t('diag.unauthorized')}</td>
                        <td class="mono" style="color:${this.diag.unauthorized_requests > 0 ? 'var(--nx-err-fg)' : 'inherit'}">
                          ${this.diag.unauthorized_requests}
                        </td>
                      </tr>
                      <tr>
                        <td>${t('diag.timeouts')}</td>
                        <td class="mono">${this.diag.expired_requests}</td>
                      </tr>
                      <tr>
                        <td>${t('diag.replyFailed')}</td>
                        <td class="mono">${this.diag.reply_failed}</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>
            `
          : ''}

        <div class="bento-2">
          <div class="card col">
            <div class="row between">
              <h3>${t('diag.events')}</h3>
              <span class="muted tabular">${this.events.length}</span>
            </div>
            ${this.events.length === 0
              ? html`
                  <div class="empty-state">
                    <span>${t('diag.noEvents')}</span>
                    <button type="button" class="sm" ?disabled=${this.busy} @click=${() => void this.refresh()}>
                      ${icons.refresh()} ${t('common.refresh')}
                    </button>
                  </div>
                `
              : html`
                  <div class="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>${t('diag.col.id')}</th>
                          <th>${t('diag.col.event')}</th>
                        </tr>
                      </thead>
                      <tbody>
                        ${this.events.slice(0, 15).map(
                          (ev) => html`
                            <tr>
                              <td class="mono muted">#${ev.id}</td>
                              <td><span class="badge accent">${formatControlEvent(ev.event)}</span></td>
                            </tr>
                          `,
                        )}
                      </tbody>
                    </table>
                  </div>
                `}
          </div>

          <div class="card col">
            <div class="row between">
              <h3>${t('diag.metrics')}</h3>
              ${this.metricsEnabled
                ? html`
                    <button type="button" class="sm" @click=${() => (this.showRawMetrics = !this.showRawMetrics)}>
                      ${this.showRawMetrics ? t('diag.summary') : t('diag.raw')}
                    </button>
                  `
                : html`<span class="badge">${t('common.off')}</span>`}
            </div>
            ${!this.metricsEnabled
              ? html`<div class="empty-state">${t('diag.metricsOff')}</div>`
              : this.showRawMetrics
                ? html`<pre class="metrics-pre mono">${this.metricsText}</pre>`
                : html`
                    <div class="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>${t('diag.col.metric')}</th>
                            <th class="num-col">${t('diag.col.value')}</th>
                          </tr>
                        </thead>
                        <tbody>
                          ${metricLines.map(
                            (m) => html`
                              <tr>
                                <td class="mono muted" style="word-break:break-all">${m.name}</td>
                                <td class="mono num-col" style="font-weight:600">${m.value}</td>
                              </tr>
                            `,
                          )}
                        </tbody>
                      </table>
                    </div>
                  `}
          </div>
        </div>
      </div>
    `;
  }
}
