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
      .diag-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
        gap: 10px;
      }
      .diag-tile {
        display: flex;
        flex-direction: column;
        gap: 4px;
        padding: 12px 14px;
        border-radius: 12px;
        background: var(--tone);
        border: 1px solid var(--hairline);
        min-width: 0;
      }
      .diag-label {
        font-size: 11.5px;
        font-weight: 600;
        color: var(--text-muted);
      }
      .diag-val {
        font-size: 16px;
        font-weight: 800;
        color: var(--text);
        font-variant-numeric: tabular-nums;
      }
      .diag-list {
        display: flex;
        flex-direction: column;
        gap: 6px;
        max-height: 360px;
        overflow-y: auto;
        overscroll-behavior: contain;
      }
      .diag-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        padding: 9px 12px;
        border-radius: 10px;
        background: var(--tone);
        border: 1px solid var(--hairline);
      }
      .metrics-pre {
        margin: 0;
        padding: 14px 16px;
        border-radius: 12px;
        background: var(--tone);
        border: 1px solid var(--hairline);
        max-height: 300px;
        overflow: auto;
        overscroll-behavior: contain;
        white-space: pre-wrap;
        word-break: break-all;
        font-size: 11.5px;
        line-height: 1.5;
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
            <h1>${t('diag.title')}</h1>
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
              <section class="bento-panel col" style="gap:12px" aria-label=${t('diag.summaryTitle')}>
                <h2>${t('diag.summaryTitle')}</h2>
                <div class="diag-grid">
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.instance')}</span>
                    <span class="diag-val mono truncate" title=${this.diag.instance}>${this.diag.instance}</span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.listeners')}</span>
                    <span class="diag-val mono">${this.diag.listeners}</span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.activeConns')}</span>
                    <span class="diag-val mono">${this.diag.active_connections}</span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.authorized')}</span>
                    <span class="diag-val mono" style="color:var(--success)">${this.diag.authorized_requests}</span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.unauthorized')}</span>
                    <span
                      class="diag-val mono"
                      style="color:${this.diag.unauthorized_requests > 0 ? 'var(--error)' : 'var(--text)'}"
                    >
                      ${this.diag.unauthorized_requests}
                    </span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.timeouts')}</span>
                    <span
                      class="diag-val mono"
                      style="color:${this.diag.expired_requests > 0 ? 'var(--warn)' : 'var(--text)'}"
                    >
                      ${this.diag.expired_requests}
                    </span>
                  </div>
                  <div class="diag-tile">
                    <span class="diag-label">${t('diag.replyFailed')}</span>
                    <span
                      class="diag-val mono"
                      style="color:${this.diag.reply_failed > 0 ? 'var(--error)' : 'var(--text)'}"
                    >
                      ${this.diag.reply_failed}
                    </span>
                  </div>
                </div>
              </section>
            `
          : ''}

        <div class="bento-2">
          <section class="bento-panel col" style="gap:12px" aria-label=${t('diag.events')}>
            <div class="row between">
              <h2>${t('diag.events')}</h2>
              <span class="badge tabular">${this.events.length}</span>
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
                  <div class="diag-list" role="list">
                    ${this.events.slice(0, 15).map(
                      (ev) => html`
                        <div class="diag-row" role="listitem">
                          <span class="mono muted tabular">#${ev.id}</span>
                          <span class="badge accent">${formatControlEvent(ev.event)}</span>
                        </div>
                      `,
                    )}
                  </div>
                `}
          </section>

          <section class="bento-panel col" style="gap:12px" aria-label=${t('diag.metrics')}>
            <div class="row between">
              <h2>${t('diag.metrics')}</h2>
              ${this.metricsEnabled
                ? html`
                    <button type="button" class="sm" @click=${() => (this.showRawMetrics = !this.showRawMetrics)}>
                      ${this.showRawMetrics ? t('diag.summary') : t('diag.raw')}
                    </button>
                  `
                : ''}
            </div>
            ${!this.metricsEnabled
              ? html`<div class="empty-state">${t('diag.metricsOff')}</div>`
              : this.showRawMetrics
                ? html`<pre class="metrics-pre mono">${this.metricsText}</pre>`
                : html`
                    <div class="diag-list" role="list">
                      ${metricLines.map(
                        (m) => html`
                          <div class="diag-row" role="listitem">
                            <span class="mono muted" style="word-break:break-all">${m.name}</span>
                            <span class="mono tabular" style="font-weight:700;flex-shrink:0">${m.value}</span>
                          </div>
                        `,
                      )}
                    </div>
                  `}
          </section>
        </div>
      </div>
    `;
  }
}
