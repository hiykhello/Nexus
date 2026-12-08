import { LitElement, html, css } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import {
  copyTextSafe,
  formatCacheCleared,
  formatErrorMessage,
  getLatencyTier,
  nexusApi,
  type CacheClearTarget,
  type DnsQueryResponse,
  type DnsRecordType,
} from '../api.ts';
import { hasFakeIpAnswer } from '../components/palette-logic.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';

const RECORD_TYPES: DnsRecordType[] = [
  'A',
  'AAAA',
  'HTTPS',
  'SVCB',
  'CNAME',
  'TXT',
  'MX',
  'SRV',
  'NS',
  'PTR',
  'SOA',
  'CAA',
];

@customElement('nexus-dns-query-card')
export class NexusDnsQueryCard extends LitElement {
  static styles = [
    sharedStyles,
    css`
      .query-form {
        display: grid;
        grid-template-columns: minmax(0, 1fr) 110px 160px auto;
        gap: 8px;
        margin-top: 12px;
      }
      .query-form input,
      .query-form select {
        min-width: 0;
        width: 100%;
      }
      @media (max-width: 780px) {
        .query-form {
          grid-template-columns: repeat(2, minmax(0, 1fr));
        }
      }
      .result-box {
        margin-top: 14px;
        background: var(--tone);
        border: 1px solid var(--hairline);
        border-radius: 12px;
        padding: 14px 16px;
        display: flex;
        flex-direction: column;
        gap: 10px;
      }
      .answer-list {
        display: flex;
        flex-direction: column;
        gap: 6px;
      }
      .answer-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        padding: 10px 12px;
        border-radius: 10px;
        background: var(--card);
        border: 1px solid var(--hairline);
      }
      .answer-main {
        flex: 1;
        min-width: 0;
        display: flex;
        flex-direction: column;
        gap: 4px;
      }
      .answer-data {
        font-size: 13px;
        font-weight: 700;
        color: var(--text);
        word-break: break-all;
      }
      .answer-meta {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 6px;
        font-size: 11.5px;
        color: var(--text-muted);
      }
      .cache-bar {
        margin-top: 14px;
        padding-top: 14px;
        border-top: 1px solid var(--hairline);
      }
    `,
  ];

  @state() private domain = '';
  @state() private qtype: DnsRecordType = 'A';
  @state() private server = '';
  @state() private querying = false;
  @state() private cacheBusy = false;
  @state() private confirmClearAll = false;
  @state() private result: DnsQueryResponse | null = null;
  @state() private recent: Array<{ name: string; type: DnsRecordType }> = [];
  @state() private copiedIdx = -1;
  @state() private toast = '';
  @state() private toastKind: 'ok' | 'err' = 'ok';

  private unsubs: (() => void)[] = [];
  private queryAbort: AbortController | null = null;

  connectedCallback(): void {
    super.connectedCallback();
    this.unsubs.push(
      onLocaleChange(() => this.requestUpdate()),
      appStore.subscribe(() => this.consumePending(), 'change'),
    );
    this.consumePending();
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    this.queryAbort?.abort();
    this.queryAbort = null;
    for (const u of this.unsubs) u();
    this.unsubs = [];
  }

  public queryDomain(host: string): void {
    const clean = host.trim();
    if (!clean) return;
    this.domain = clean;
    this.qtype = 'A';
    void this.runQuery();
  }

  private consumePending(): void {
    const pending = appStore.consumePendingDnsDomain();
    if (pending) this.queryDomain(pending);
  }

  private async runQuery(): Promise<void> {
    const name = this.domain.trim();
    if (!name) return;
    this.queryAbort?.abort();
    const ctrl = new AbortController();
    this.queryAbort = ctrl;
    this.querying = true;
    this.toast = '';
    try {
      const resp = await nexusApi.dnsQuery(
        { name, type: this.qtype, server: this.server.trim() || undefined },
        ctrl.signal,
      );
      if (this.queryAbort !== ctrl) return;
      this.result = resp;
      const key = `${name}|${this.qtype}`;
      this.recent = [
        { name, type: this.qtype },
        ...this.recent.filter((r) => `${r.name}|${r.type}` !== key),
      ].slice(0, 5);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    } finally {
      if (this.queryAbort === ctrl) {
        this.queryAbort = null;
        this.querying = false;
      }
    }
  }

  private async flushFakeip(): Promise<void> {
    this.cacheBusy = true;
    try {
      const res = await nexusApi.flushFakeIp();
      this.toast = t('overview.flushedFakeip', { count: res.flushed });
      this.toastKind = 'ok';
    } catch (err) {
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    } finally {
      this.cacheBusy = false;
    }
  }

  private async clearCache(target: CacheClearTarget): Promise<void> {
    this.confirmClearAll = false;
    this.cacheBusy = true;
    try {
      await nexusApi.clearCache(target);
      this.toast = formatCacheCleared(target);
      this.toastKind = 'ok';
    } catch (err) {
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    } finally {
      this.cacheBusy = false;
    }
  }

  private async copyAnswer(text: string, idx: number): Promise<void> {
    if (await copyTextSafe(text)) {
      this.copiedIdx = idx;
      setTimeout(() => {
        if (this.copiedIdx === idx) this.copiedIdx = -1;
      }, 1400);
    } else {
      this.toast = t('common.copyFailed');
      this.toastKind = 'err';
    }
  }

  render() {
    const r = this.result;
    const answers = r?.answers ?? [];
    const rcodeClass = !r ? '' : r.rcode === 0 ? 'ok' : r.rcode === 3 ? 'warn' : 'err';
    const elapsedTier = r ? getLatencyTier(r.elapsed_ms, 'up') : 'unprobed';

    return html`
      <section class="bento-panel" aria-label=${t('dns.title')}>
        <div class="row between">
          <h2>${t('dns.title')}</h2>
        </div>

        <form
          class="query-form"
          @submit=${(e: Event) => {
            e.preventDefault();
            void this.runQuery();
          }}
        >
          <input
            type="text"
            name="dns-domain"
            autocomplete="off"
            aria-label=${t('dns.domainLabel')}
            spellcheck="false"
            autocapitalize="none"
            autocorrect="off"
            placeholder=${t('dns.domainPlaceholder')}
            .value=${this.domain}
            @input=${(e: Event) => (this.domain = (e.target as HTMLInputElement).value)}
          />
          <select
            aria-label=${t('dns.typeLabel')}
            .value=${this.qtype}
            @change=${(e: Event) =>
              (this.qtype = (e.target as HTMLSelectElement).value as DnsRecordType)}
          >
            ${RECORD_TYPES.map((rt) => html`<option value=${rt}>${rt}</option>`)}
          </select>
          <input
            type="text"
            name="dns-server"
            autocomplete="off"
            aria-label=${t('dns.serverLabel')}
            spellcheck="false"
            autocapitalize="none"
            autocorrect="off"
            placeholder=${t('dns.serverPlaceholder')}
            .value=${this.server}
            @input=${(e: Event) => (this.server = (e.target as HTMLInputElement).value)}
          />
          <button class="primary" type="submit" ?disabled=${this.querying || !this.domain.trim()}>
            ${icons.search()} ${this.querying ? t('dns.querying') : t('dns.query')}
          </button>
        </form>

        ${this.recent.length > 0
          ? html`
              <div class="row" style="margin-top:10px">
                <span class="muted" style="font-size:11.5px">${t('dns.recent')}</span>
                ${this.recent.map(
                  (item) => html`
                    <button
                      type="button"
                      class="chip"
                      @click=${() => {
                        this.domain = item.name;
                        this.qtype = item.type;
                        void this.runQuery();
                      }}
                    >
                      <span class="mono">${item.name}</span>
                      <span>${item.type}</span>
                    </button>
                  `,
                )}
              </div>
            `
          : ''}

        ${this.toast
          ? html`
              <div class="toast ${this.toastKind}" role="status" aria-live="polite" style="margin-top:12px">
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

        ${r
          ? html`
              <div class="result-box" aria-live="polite">
                <div class="row between">
                  <div class="row">
                    <strong class="mono">${r.name}</strong>
                    <span class="badge accent">${r.type}</span>
                    <span class="badge ${rcodeClass}">${r.rcode_name}</span>
                    ${hasFakeIpAnswer(r) ? html`<span class="badge warn">${t('palette.fakeip')}</span>` : ''}
                  </div>
                  <div class="row mono">
                    <span class="muted tabular">${t('dns.col.ttl')} ${r.ttl}s</span>
                    <span class="badge lat-${elapsedTier}">${r.elapsed_ms} ms</span>
                  </div>
                </div>
                ${answers.length === 0
                  ? html`<div class="muted">${t('dns.noAnswers')}</div>`
                  : html`
                      <div class="answer-list" role="list">
                        ${answers.map(
                          (ans, idx) => html`
                            <div class="answer-row" role="listitem">
                              <div class="answer-main">
                                <span class="answer-data mono">${ans.data}</span>
                                <div class="answer-meta mono">
                                  <span class="badge">${ans.type}</span>
                                  <span class="truncate" title=${ans.name}>${ans.name}</span>
                                  <span>·</span>
                                  <span class="tabular">${t('dns.col.ttl')} ${ans.ttl}s</span>
                                </div>
                              </div>
                              <button
                                type="button"
                                class="sm"
                                @click=${() => void this.copyAnswer(ans.data, idx)}
                              >
                                ${icons.copy()}
                                ${this.copiedIdx === idx ? t('common.copied') : t('common.copy')}
                              </button>
                            </div>
                          `,
                        )}
                      </div>
                    `}
              </div>
            `
          : ''}

        <div class="row cache-bar">
          <button type="button" class="sm" ?disabled=${this.cacheBusy} @click=${() => void this.flushFakeip()}>
            ${t('dns.flushFakeip')}
          </button>
          <button type="button" class="sm" ?disabled=${this.cacheBusy} @click=${() => void this.clearCache('dns')}>
            ${t('dns.cacheDns')}
          </button>
          <button type="button" class="sm" ?disabled=${this.cacheBusy} @click=${() => void this.clearCache('rulesets')}>
            ${t('dns.cacheRules')}
          </button>
          ${this.confirmClearAll
            ? html`
                <button type="button" class="danger sm" ?disabled=${this.cacheBusy} @click=${() => void this.clearCache('all')}>
                  ${t('dns.confirmClearAll')}
                </button>
                <button type="button" class="sm" @click=${() => (this.confirmClearAll = false)}>
                  ${t('common.cancel')}
                </button>
              `
            : html`
                <button type="button" class="danger sm" ?disabled=${this.cacheBusy} @click=${() => (this.confirmClearAll = true)}>
                  ${icons.trash()} ${t('dns.cacheAll')}
                </button>
              `}
        </div>
      </section>
    `;
  }
}
