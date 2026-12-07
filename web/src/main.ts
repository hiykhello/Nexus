import { LitElement, html, nothing } from 'lit';
import { customElement, state } from 'lit/decorators.js';
import { formatRate, paletteShortcutLabel, type ThemePreference } from './api.ts';
import './auth-modal.ts';
import './components/command-palette.ts';
import { icons } from './icons.ts';
import { getLocale, onLocaleChange, t, toggleLocale, type I18nKey } from './i18n.ts';
import { shellStyles } from './shell-styles.ts';
import { appStore } from './store.ts';
import { sharedStyles, themeVarsCss } from './styles.ts';
import './pages/overview-page.ts';
import './pages/outbounds-page.ts';
import './pages/connections-page.ts';
import './pages/rules-services-page.ts';
import './pages/logs-page.ts';
import './pages/diagnostics-page.ts';

interface NavSpec {
  path: string;
  key: string;
  labelKey: I18nKey;
  icon: () => ReturnType<typeof icons.overview>;
}

const NAV_ITEMS: NavSpec[] = [
  { path: '/', key: '1', labelKey: 'nav.overview', icon: icons.overview },
  { path: '/outbounds', key: '2', labelKey: 'nav.outbounds', icon: icons.outbounds },
  { path: '/connections', key: '3', labelKey: 'nav.connections', icon: icons.connections },
  { path: '/services', key: '4', labelKey: 'nav.rules', icon: icons.rules },
  { path: '/logs', key: '5', labelKey: 'nav.logs', icon: icons.logs },
  { path: '/diagnostics', key: '6', labelKey: 'nav.diagnostics', icon: icons.diagnostics },
];

const THEME_CYCLE: ThemePreference[] = ['system', 'obsidian', 'daylight', 'amber'];

const SWATCHES: Array<{ pref: ThemePreference; bg: string; accent: string; signal: string }> = [
  { pref: 'obsidian', bg: '#181b22', accent: '#2563eb', signal: '#34d399' },
  { pref: 'daylight', bg: '#f6f5f2', accent: '#1d4ed8', signal: '#047857' },
  { pref: 'amber', bg: '#1b1916', accent: '#e59a2e', signal: '#34d399' },
];

function normalizeRoutePath(pathname: string): string {
  const clean = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  return NAV_ITEMS.some((item) => item.path === clean) ? clean : '/';
}

@customElement('nexus-app')
export class NexusApp extends LitElement {
  static styles = [themeVarsCss, sharedStyles, shellStyles];

  @state() private routePath = normalizeRoutePath(window.location.pathname);
  @state() private authModalOpen = false;
  @state() private paletteOpen = false;
  @state() private paletteQuery = '';

  private unsubs: (() => void)[] = [];

  connectedCallback(): void {
    super.connectedCallback();
    appStore.start();
    this.syncHostTheme();
    this.syncTitle();
    this.unsubs.push(
      appStore.subscribe(() => {
        this.syncHostTheme();
        this.requestUpdate();
      }, 'change'),
      appStore.subscribe(() => this.requestUpdate(), 'auth-required'),
      appStore.onNavigate((path) => this.navigate(path)),
      appStore.onOpenPalette((q) => {
        this.paletteQuery = q;
        this.paletteOpen = true;
      }),
      appStore.onOpenAuth(() => {
        this.authModalOpen = true;
      }),
      onLocaleChange(() => {
        this.syncTitle();
        this.requestUpdate();
      }),
    );
    window.addEventListener('keydown', this.handleKeydown);
    window.addEventListener('popstate', this.handlePopState);
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    window.removeEventListener('keydown', this.handleKeydown);
    window.removeEventListener('popstate', this.handlePopState);
    for (const u of this.unsubs) u();
    this.unsubs = [];
    appStore.stop();
  }

  private syncHostTheme(): void {
    this.setAttribute('data-theme', appStore.resolvedTheme);
  }

  private syncTitle(): void {
    const cur = NAV_ITEMS.find((n) => n.path === this.routePath) ?? NAV_ITEMS[0];
    document.title = `${t(cur.labelKey)} · Nexus`;
  }

  private handlePopState = (): void => {
    this.routePath = normalizeRoutePath(window.location.pathname);
    this.syncTitle();
  };

  private navigate(path: string, ev?: MouseEvent): void {
    if (ev && (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0)) {
      return;
    }
    ev?.preventDefault();
    const target = normalizeRoutePath(path);
    if (target !== this.routePath) {
      window.history.pushState(null, '', target);
      this.routePath = target;
      this.syncTitle();
    }
  }

  private cycleTheme(): void {
    const idx = THEME_CYCLE.indexOf(appStore.themePref);
    const next = THEME_CYCLE[(idx + 1) % THEME_CYCLE.length];
    appStore.setTheme(next);
  }

  private isTypingTarget(ev: KeyboardEvent): boolean {
    for (const node of ev.composedPath()) {
      if (node instanceof HTMLElement) {
        const tag = node.tagName;
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || node.isContentEditable) {
          return true;
        }
      }
    }
    return false;
  }

  private focusActiveSearch(): void {
    const page = this.shadowRoot?.querySelector<HTMLElement>('[data-active-page]');
    const input = page?.shadowRoot?.querySelector<HTMLInputElement>('[data-search-input]');
    if (input) {
      input.focus();
      input.select();
    }
  }

  private handleKeydown = (ev: KeyboardEvent): void => {
    if (this.authModalOpen) {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        this.authModalOpen = false;
      }
      return;
    }
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') {
      ev.preventDefault();
      this.paletteQuery = '';
      this.paletteOpen = !this.paletteOpen;
      return;
    }
    if (this.paletteOpen) return;
    if (ev.metaKey || ev.ctrlKey || ev.altKey || this.isTypingTarget(ev)) return;

    const match = NAV_ITEMS.find((n) => n.key === ev.key);
    if (match) {
      ev.preventDefault();
      this.navigate(match.path);
      return;
    }
    if (ev.key === '/') {
      ev.preventDefault();
      this.focusActiveSearch();
      return;
    }
    if (ev.key === 'r' || ev.key === 'R') {
      ev.preventDefault();
      void appStore.refreshNow();
    }
  };

  private renderPage() {
    switch (this.routePath) {
      case '/outbounds':
        return html`<nexus-outbounds-page data-active-page></nexus-outbounds-page>`;
      case '/connections':
        return html`<nexus-connections-page data-active-page></nexus-connections-page>`;
      case '/services':
        return html`<nexus-rules-services-page data-active-page></nexus-rules-services-page>`;
      case '/logs':
        return html`<nexus-logs-page data-active-page></nexus-logs-page>`;
      case '/diagnostics':
        return html`<nexus-diagnostics-page data-active-page></nexus-diagnostics-page>`;
      default:
        return html`<nexus-overview-page data-active-page></nexus-overview-page>`;
    }
  }

  render() {
    const st = appStore.streamState;
    const connected = st === 'live' || st === 'polling';
    const badgeCls = connected ? 'ok' : st === 'connecting' ? 'warn' : 'err';
    const streamLabel = t(`stream.${st}`);
    const locale = getLocale();
    const activeSwatch = SWATCHES.find((s) => s.pref === appStore.resolvedTheme) ?? SWATCHES[0];

    return html`
      <a
        class="skip-link"
        href="#main"
        @click=${(e: MouseEvent) => {
          e.preventDefault();
          this.shadowRoot?.querySelector<HTMLElement>('#main')?.focus();
        }}
      >
        ${t('nav.skipToMain')}
      </a>
      <div class="shell">
        <aside>
          <div class="brand-row">
            <div class="brand">
              <span class="brand-mark" aria-hidden="true">N</span>
              <span class="brand-text" translate="no">NEXUS</span>
            </div>
            <div class="row" style="gap:6px">
              <span class="badge ${badgeCls}" role="status" aria-live="polite" title=${streamLabel}>
                <span
                  class="dot"
                  aria-hidden="true"
                  style=${connected ? 'background:var(--nx-signal)' : ''}
                ></span>
                ${streamLabel}
              </span>
              <div class="mob-controls">
                <button
                  type="button"
                  class="sm mob-btn"
                  aria-label=${t('palette.trigger')}
                  @click=${() => {
                    this.paletteQuery = '';
                    this.paletteOpen = true;
                  }}
                >
                  ${icons.search()}
                </button>
                <button
                  type="button"
                  class="sm mob-btn"
                  aria-label="${t('theme.label')}: ${t(`theme.${appStore.themePref}` as I18nKey)}"
                  title="${t('theme.label')}: ${t(`theme.${appStore.themePref}` as I18nKey)}"
                  @click=${() => this.cycleTheme()}
                >
                  <span class="swatch-chip" style="background:${activeSwatch.bg}" aria-hidden="true">
                    <span class="swatch-dot" style="background:${activeSwatch.accent}"></span>
                    <span class="swatch-dot" style="background:${activeSwatch.signal}"></span>
                  </span>
                </button>
                <button type="button" class="sm mob-btn" @click=${() => toggleLocale()}>
                  ${locale === 'zh' ? '中' : 'EN'}
                </button>
                <button
                  type="button"
                  class="sm mob-btn ${appStore.authRequired ? 'danger' : ''}"
                  aria-label=${t('auth.openConfig')}
                  @click=${() => (this.authModalOpen = true)}
                >
                  ${icons.lock()}
                </button>
              </div>
            </div>
          </div>

          <button
            type="button"
            class="palette-btn"
            aria-label=${t('palette.trigger')}
            @click=${() => {
              this.paletteQuery = '';
              this.paletteOpen = true;
            }}
          >
            <span class="row" style="gap:6px">${icons.search()} ${t('palette.trigger')}</span>
            <span class="mono" style="font-size:11px">${paletteShortcutLabel()}</span>
          </button>

          <nav aria-label=${t('nav.mainLabel')}>
            ${NAV_ITEMS.map((item) => {
              const active = this.routePath === item.path;
              return html`
                <a
                  href=${item.path}
                  class=${active ? 'active' : ''}
                  aria-current=${active ? 'page' : nothing}
                  title="${t(item.labelKey)} (${item.key})"
                  @click=${(e: MouseEvent) => this.navigate(item.path, e)}
                >
                  ${item.icon()}<span>${t(item.labelKey)}</span>
                </a>
              `;
            })}
          </nav>

          <div class="sidebar-foot">
            <div class="mini-rates mono">
              <span class="mini-rate-row" style="color:var(--nx-down)">
                <span aria-hidden="true">↓</span>
                <span class="rate-slot">${formatRate(appStore.downRate)}</span>
              </span>
              <span class="mini-rate-row" style="color:var(--nx-up)">
                <span aria-hidden="true">↑</span>
                <span class="rate-slot">${formatRate(appStore.upRate)}</span>
              </span>
            </div>

            <div class="theme-swatches" role="group" aria-label=${t('theme.label')}>
              <button
                type="button"
                class="swatch-btn ${appStore.themePref === 'system' ? 'active' : ''}"
                aria-pressed=${appStore.themePref === 'system' ? 'true' : 'false'}
                title=${t('theme.system')}
                @click=${() => appStore.setTheme('system')}
              >
                ${t('theme.system')}
              </button>
              ${SWATCHES.map(
                (sw) => html`
                  <button
                    type="button"
                    class="swatch-btn ${appStore.themePref === sw.pref ? 'active' : ''}"
                    aria-pressed=${appStore.themePref === sw.pref ? 'true' : 'false'}
                    aria-label=${t(`theme.${sw.pref}` as I18nKey)}
                    title=${t(`theme.${sw.pref}` as I18nKey)}
                    @click=${() => appStore.setTheme(sw.pref)}
                  >
                    <span class="swatch-chip" style="background:${sw.bg}" aria-hidden="true">
                      <span class="swatch-dot" style="background:${sw.accent}"></span>
                      <span class="swatch-dot" style="background:${sw.signal}"></span>
                    </span>
                  </button>
                `,
              )}
            </div>

            <div class="controls-row">
              <button type="button" class="sm" @click=${() => toggleLocale()}>
                ${icons.globe()} ${locale === 'zh' ? '中文' : 'EN'}
              </button>
              <button
                type="button"
                class="sm ${appStore.authRequired ? 'danger' : ''}"
                @click=${() => (this.authModalOpen = true)}
              >
                ${icons.lock()} ${t('auth.configure')}
              </button>
            </div>
          </div>
        </aside>

        <main id="main" tabindex="-1">
          ${appStore.authRequired
            ? html`
                <div class="auth-banner" role="alert">
                  <span>${t('auth.banner')}</span>
                  <button type="button" class="primary sm" @click=${() => (this.authModalOpen = true)}>
                    ${icons.lock()} ${t('auth.openConfig')}
                  </button>
                </div>
              `
            : ''}
          ${this.renderPage()}
        </main>
      </div>

      <nexus-auth-modal
        .open=${this.authModalOpen}
        @close=${() => (this.authModalOpen = false)}
      ></nexus-auth-modal>

      <nexus-command-palette
        .open=${this.paletteOpen}
        .initialQuery=${this.paletteQuery}
        @close=${() => {
          this.paletteOpen = false;
          this.paletteQuery = '';
        }}
      ></nexus-command-palette>
    `;
  }
}
