import { LitElement, html, css } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { repeat } from 'lit/directives/repeat.js';
import {
  createLogsStream,
  formatErrorMessage,
  formatLogDomain,
  formatTimestampNs,
  nexusApi,
  type LogEntry,
} from '../api.ts';
import { icons } from '../icons.ts';
import { onLocaleChange, t } from '../i18n.ts';
import type { ManagedStream } from '../sse.ts';
import { appStore } from '../store.ts';
import { sharedStyles } from '../styles.ts';
import {
  LOG_DOMAINS,
  LOG_LEVELS,
  countLogSeverities,
  downloadLogSnapshot,
  formatLogPlainLines,
  levelBadgeClass,
  matchesLogFilters,
  mergeLogEntries,
} from './log-helpers.ts';

const MAX_ENTRIES = 600;
const CORE_LEVELS = ['error', 'warn', 'info', 'debug', 'trace'] as const;

@customElement('nexus-logs-page')
export class NexusLogsPage extends LitElement {
  static styles = [
    sharedStyles,
    css`
      .log-wrap { position: relative; }
      .log-box { max-height: 62dvh; min-height: 280px; overflow-y: auto; overscroll-behavior: contain; display: flex; flex-direction: column; gap: 2px; background: var(--nx-well); border-radius: 8px; padding: 8px; }
      .log-line { display: grid; grid-template-columns: 62px 68px 64px 72px 1fr; gap: 8px; align-items: baseline; padding: 4px 8px; border-radius: 4px; border-left: 2px solid transparent; line-height: 1.45; content-visibility: auto; contain-intrinsic-size: auto 28px; }
      .log-line.lvl-error, .log-line.lvl-fatal { border-left-color: var(--nx-err-fg); }
      .log-line.lvl-warn { border-left-color: var(--nx-warn-fg); }
      .log-line.lvl-info { border-left-color: var(--nx-accent-text); }
      .log-line.lvl-debug { border-left-color: var(--nx-ok-fg); }
      .jump-pill { position: absolute; right: 14px; bottom: 14px; z-index: 5; transition: none; }
      @media (hover: hover) and (pointer: fine) { .log-line:hover { background: var(--nx-row-hover); } }
      .msg { word-break: break-word; }
      @media (max-width: 720px) { .log-line { grid-template-columns: 56px 56px 1fr; } .hide-sm { display: none; } }
    `,
  ];

  @state() private entries: LogEntry[] = [];
  @state() private latestSeq = 0;
  @state() private level = 'all';
  @state() private domain = 'all';
  @state() private search = '';
  @state() private coreLevels: Record<string, string> = {};
  @state() private paused = false;
  @state() private autoScroll = true;
  @state() private pendingCount = 0;
  @state() private copied = false;
  @state() private toast = '';
  @state() private toastKind: 'ok' | 'err' = 'ok';

  private stream: ManagedStream<LogEntry> | null = null;
  private releaseLogsChannel: (() => void) | null = null;
  private pendingEntries: LogEntry[] = [];
  private seenSeq = new Set<number>();
  private reloadToken = 0;
  private unsubs: (() => void)[] = [];
  private searchTimer: ReturnType<typeof setTimeout> | null = null;

  connectedCallback(): void {
    super.connectedCallback();
    this.unsubs.push(
      appStore.onWsLog((entry) => {
        if (
          !this.paused &&
          entry.seq > this.latestSeq &&
          matchesLogFilters(entry, this.level, this.domain, this.search)
        ) {
          this.appendEntry(entry);
        }
      }),
      appStore.subscribe(() => this.syncTransport(), 'transport-change'),
      appStore.subscribe(() => this.requestUpdate(), 'change'),
      appStore.subscribe(() => void this.reloadStream(), 'refresh'),
      onLocaleChange(() => this.requestUpdate()),
    );
    void this.reloadStream();
  }

  private stopStream(): void {
    this.stream?.stop();
    this.stream = null;
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    this.reloadToken++;
    this.stopStream();
    this.releaseLogsChannel?.();
    this.releaseLogsChannel = null;
    if (this.searchTimer !== null) {
      clearTimeout(this.searchTimer);
      this.searchTimer = null;
    }
    for (const u of this.unsubs) u();
    this.unsubs = [];
  }

  private getFilterParams() {
    return {
      level: this.level === 'all' ? undefined : this.level,
      domain: this.domain === 'all' ? undefined : this.domain,
      search: this.search.trim() || undefined,
      since: this.latestSeq > 0 ? this.latestSeq : undefined,
    };
  }

  private syncTransport(): void {
    if (appStore.wsLive || appStore.authRequired) {
      this.stopStream();
      return;
    }
    if (appStore.shouldUseSseFallback && !this.stream && this.isConnected) {
      this.startFallbackSse(this.reloadToken);
    }
  }

  private startFallbackSse(token: number): void {
    this.stopStream();
    this.stream = createLogsStream(
      () => this.getFilterParams(),
      (entry) => {
        if (!this.paused && token === this.reloadToken) this.appendEntry(entry);
      },
      (resp) => {
        if (!this.paused && token === this.reloadToken) {
          this.applySnapshot(resp.entries ?? [], resp.latest_seq ?? 0);
        }
      },
      () => {},
      () => {},
    );
    this.stream.start();
  }

  private async reloadStream(): Promise<void> {
    const token = ++this.reloadToken;
    this.stopStream();

    try {
      const snap = await nexusApi.logs({
        level: this.level === 'all' ? undefined : this.level,
        domain: this.domain === 'all' ? undefined : this.domain,
        search: this.search.trim() || undefined,
        limit: 250,
      });
      if (!this.isConnected || token !== this.reloadToken) return;
      this.replaceSnapshot(snap.entries ?? [], snap.latest_seq ?? 0);
      appStore.setLogCursor(this.latestSeq);
    } catch (err) {
      if (!this.isConnected || token !== this.reloadToken) return;
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    }

    if (!this.isConnected || token !== this.reloadToken) return;
    if (!this.releaseLogsChannel) {
      this.releaseLogsChannel = appStore.acquireChannel('logs', this.latestSeq);
    }
    this.syncTransport();
  }

  private pruneSeenSeq(kept: LogEntry[]): void {
    if (this.seenSeq.size <= MAX_ENTRIES) return;
    this.seenSeq = new Set(kept.map((e) => e.seq));
  }

  private replaceSnapshot(items: LogEntry[], latest: number): void {
    let maxSeq = latest;
    for (const item of items) {
      if (item.seq > maxSeq) maxSeq = item.seq;
    }
    const kept = mergeLogEntries([], items, MAX_ENTRIES);
    this.pendingEntries = [];
    this.pendingCount = 0;
    this.seenSeq = new Set(kept.map((e) => e.seq));
    this.latestSeq = maxSeq;
    this.entries = kept;
    this.scrollToBottom();
  }

  private applySnapshot(items: LogEntry[], latest: number): void {
    this.latestSeq = Math.max(this.latestSeq, latest);
    const fresh: LogEntry[] = [];
    for (const item of items) {
      if (this.seenSeq.has(item.seq)) continue;
      this.seenSeq.add(item.seq);
      if (item.seq > this.latestSeq) this.latestSeq = item.seq;
      fresh.push(item);
    }
    if (fresh.length === 0) return;
    if (!this.autoScroll) {
      this.pendingEntries = mergeLogEntries(this.pendingEntries, fresh, MAX_ENTRIES);
      this.pendingCount = this.pendingEntries.length;
      return;
    }
    const kept = mergeLogEntries(this.entries, fresh, MAX_ENTRIES);
    this.pruneSeenSeq(kept);
    this.entries = kept;
    this.scrollToBottom();
  }

  private appendEntry(entry: LogEntry): void {
    if (this.seenSeq.has(entry.seq)) return;
    this.seenSeq.add(entry.seq);
    if (entry.seq > this.latestSeq) this.latestSeq = entry.seq;
    if (!this.autoScroll) {
      this.pendingEntries = mergeLogEntries(this.pendingEntries, [entry], MAX_ENTRIES);
      this.pendingCount = this.pendingEntries.length;
      return;
    }
    const kept = mergeLogEntries(this.entries, [entry], MAX_ENTRIES);
    this.pruneSeenSeq(kept);
    this.entries = kept;
    this.scrollToBottom();
  }

  private flushPendingAndScroll(): void {
    this.autoScroll = true;
    if (this.pendingEntries.length > 0) {
      const kept = mergeLogEntries(this.entries, this.pendingEntries, MAX_ENTRIES);
      this.pendingEntries = [];
      this.pendingCount = 0;
      this.seenSeq = new Set(kept.map((e) => e.seq));
      this.entries = kept;
    }
    this.scrollToBottom();
  }

  private scrollToBottom(): void {
    if (!this.autoScroll) return;
    void this.updateComplete.then(() => {
      const el = this.shadowRoot?.querySelector('.log-box');
      if (el) el.scrollTop = el.scrollHeight;
    });
  }

  private scheduleReload(): void {
    if (this.searchTimer !== null) clearTimeout(this.searchTimer);
    this.searchTimer = setTimeout(() => {
      this.searchTimer = null;
      void this.reloadStream();
    }, 280);
  }

  private async updateCoreLevel(newLevel: string): Promise<void> {
    if (!newLevel) return;
    const targetDomain = this.domain === 'all' ? 'global' : this.domain;
    const prev = this.coreLevels[targetDomain] ?? '';
    this.coreLevels = { ...this.coreLevels, [targetDomain]: newLevel };
    try {
      const res = await nexusApi.setLogLevel(newLevel, targetDomain);
      const applied = res.level || newLevel;
      this.coreLevels = { ...this.coreLevels, [targetDomain]: applied };
      this.toast = t('logs.levelApplied', {
        domain: formatLogDomain(targetDomain),
        level: applied.toUpperCase(),
      });
      this.toastKind = 'ok';
    } catch (err) {
      this.coreLevels = { ...this.coreLevels, [targetDomain]: prev };
      this.toast = formatErrorMessage(err);
      this.toastKind = 'err';
    }
  }

  private async copyLogs(): Promise<void> {
    try {
      await navigator.clipboard.writeText(formatLogPlainLines(this.entries));
      this.copied = true;
      setTimeout(() => (this.copied = false), 1400);
    } catch {
      // clipboard unavailable
    }
  }

  render() {
    const hasFilter = this.level !== 'all' || this.domain !== 'all' || this.search.trim().length > 0;
    const sev = countLogSeverities(this.entries);
    const targetDomain = this.domain === 'all' ? 'global' : this.domain;
    const activeCoreLevel = this.coreLevels[targetDomain] ?? '';

    const chipCount = (lvl: string): number | null => {
      if (lvl === 'info') return sev.info;
      if (lvl === 'warn') return sev.warn;
      if (lvl === 'error') return sev.error;
      return null;
    };

    return html`
      <div class="page">
        <div class="page-head">
          <div class="row">
            <h1>${t('logs.title')}</h1>
            <span class="muted tabular">${this.entries.length + this.pendingCount}</span>
          </div>
          <div class="row">
            <button type="button" class="sm" @click=${() => (this.paused = !this.paused)}>
              ${this.paused ? icons.play() : icons.pause()}
              ${this.paused ? t('common.resume') : t('common.pause')}
            </button>
            <button
              type="button"
              class="chip ${this.autoScroll ? 'active' : ''}"
              aria-pressed=${this.autoScroll ? 'true' : 'false'}
              @click=${() => {
                if (this.autoScroll) this.autoScroll = false;
                else this.flushPendingAndScroll();
              }}
            >
              ${t('logs.autoscroll')}
            </button>
            <button type="button" class="sm" ?disabled=${this.entries.length === 0} @click=${() => void this.copyLogs()}>
              ${icons.copy()} ${this.copied ? t('common.copied') : t('common.copy')}
            </button>
            <button type="button" class="sm" ?disabled=${this.entries.length === 0} @click=${() => downloadLogSnapshot(this.entries)}>
              ${icons.download()} ${t('common.export')}
            </button>
            <button type="button" class="primary sm" @click=${() => void this.reloadStream()}>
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

        <div class="card col" style="gap:10px">
          <div class="row">
            <input
              data-search-input
              type="search"
              aria-label=${t('logs.search')}
              autocomplete="off"
              spellcheck="false"
              autocapitalize="none"
              autocorrect="off"
              style="flex:1; min-width:200px"
              placeholder=${t('logs.search')}
              .value=${this.search}
              @input=${(e: Event) => {
                this.search = (e.target as HTMLInputElement).value;
                this.scheduleReload();
              }}
              @keydown=${(e: KeyboardEvent) => e.key === 'Enter' && void this.reloadStream()}
            />
            <select
              aria-label=${t('logs.domainLabel')}
              .value=${this.domain}
              @change=${(e: Event) => {
                this.domain = (e.target as HTMLSelectElement).value;
                void this.reloadStream();
              }}
            >
              ${LOG_DOMAINS.map(
                (d) =>
                  html`<option value=${d}>
                    ${t('logs.domainPrefix', { domain: formatLogDomain(d) })}
                  </option>`,
              )}
            </select>
            <select
              aria-label=${t('logs.coreLevelLabel')}
              .value=${activeCoreLevel}
              @change=${(e: Event) => {
                void this.updateCoreLevel((e.target as HTMLSelectElement).value);
              }}
            >
              <option value="" ?selected=${!activeCoreLevel} disabled>${t('logs.coreLevel')}</option>
              ${CORE_LEVELS.map(
                (lvl) => html`
                  <option value=${lvl} ?selected=${activeCoreLevel === lvl}>
                    ${t('logs.coreLevel')}: ${lvl.toUpperCase()}
                  </option>
                `,
              )}
            </select>
          </div>

          <div class="row">
            ${LOG_LEVELS.map((lvl) => {
              const cnt = chipCount(lvl);
              return html`
                <button
                  type="button"
                  class="chip ${this.level === lvl ? 'active' : ''}"
                  aria-pressed=${this.level === lvl ? 'true' : 'false'}
                  @click=${() => {
                    this.level = lvl;
                    void this.reloadStream();
                  }}
                >
                  ${lvl === 'all' ? t('common.all') : lvl.toUpperCase()}
                  ${cnt !== null && cnt > 0 ? html`<span class="muted tabular">${cnt}</span>` : ''}
                </button>
              `;
            })}
          </div>
        </div>

        <div class="card" style="padding:10px">
          <div class="log-wrap">
            <div
              class="log-box mono"
              @scroll=${(ev: Event) => {
                const el = ev.currentTarget as HTMLElement;
                const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight <= 36;
                if (!atBottom && this.autoScroll) this.autoScroll = false;
              }}
            >
              ${this.entries.length === 0
                ? html`
                    <div class="empty-state">
                      <span>${t('logs.empty')}</span>
                      ${hasFilter
                        ? html`<button type="button" class="sm" @click=${() => { this.level = 'all'; this.domain = 'all'; this.search = ''; void this.reloadStream(); }}>${t('common.clearFilters')}</button>`
                        : html`<button type="button" class="sm" @click=${() => void this.reloadStream()}>${icons.refresh()} ${t('common.refresh')}</button>`}
                    </div>
                  `
                : repeat(
                    this.entries,
                    (e) => e.seq,
                    (e) => html`
                      <div class="log-line lvl-${e.level}">
                        <span class="muted">#${e.seq}</span>
                        <span class="muted hide-sm">${formatTimestampNs(e.timestamp_ns)}</span>
                        <span class="badge ${levelBadgeClass(e.level)}">${e.level.toUpperCase()}</span>
                        <span class="muted hide-sm">${formatLogDomain(e.domain)}</span>
                        <span class="msg">${e.message}</span>
                      </div>
                    `,
                  )}
            </div>
            ${!this.autoScroll
              ? html`
                  <button
                    type="button"
                    class="primary sm jump-pill"
                    @click=${() => this.flushPendingAndScroll()}
                  >
                    ${t('logs.jumpLatest')}${this.pendingCount > 0 ? ` (+${this.pendingCount})` : ''}
                  </button>
                `
              : ''}
          </div>
        </div>
      </div>
    `;
  }
}
