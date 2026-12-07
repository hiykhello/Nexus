import { LitElement, html, css } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import { ApiError, formatErrorMessage, getBearerToken, nexusApi, setBearerToken } from './api.ts';
import { captureDeepActiveElement, restoreFocusSafe, trapShadowFocus } from './focus-utils.ts';
import { icons } from './icons.ts';
import { onLocaleChange, t } from './i18n.ts';
import { appStore } from './store.ts';
import { sharedStyles } from './styles.ts';

@customElement('nexus-auth-modal')
export class NexusAuthModal extends LitElement {
  static styles = [
    sharedStyles,
    css`
      .backdrop {
        position: fixed;
        inset: 0;
        background: var(--scrim);
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 16px;
        z-index: 100;
        overscroll-behavior: contain;
        transition: opacity 160ms ease-out;
      }
      .modal-head {
        display: flex;
        align-items: center;
        gap: 10px;
        min-width: 0;
      }
      .modal-icon {
        width: 34px;
        height: 34px;
        border-radius: 999px;
        background: var(--primary-soft);
        color: var(--primary-text);
        display: inline-flex;
        align-items: center;
        justify-content: center;
        flex-shrink: 0;
      }
      .modal-title {
        font-size: 17px;
        font-weight: 800;
        letter-spacing: -0.02em;
        color: var(--text);
      }
      .modal {
        width: min(460px, 100%);
        max-height: 90dvh;
        overflow-y: auto;
        overscroll-behavior: contain;
        background: var(--overlay);
        border: 1px solid var(--hairline);
        border-radius: 26px;
        padding: 22px 24px;
        display: flex;
        flex-direction: column;
        gap: 14px;
        transition:
          opacity 180ms cubic-bezier(0.23, 1, 0.32, 1),
          transform 180ms cubic-bezier(0.23, 1, 0.32, 1);
      }
      .token-input {
        width: 100%;
        border-radius: 16px;
        background: var(--tone);
        border: 1px solid var(--hairline);
        padding: 11px 14px;
        font-size: 13.5px;
      }
      .token-input:focus {
        border-color: var(--primary-border);
      }
      @starting-style {
        .backdrop {
          opacity: 0;
        }
        .modal {
          opacity: 0;
          transform: scale(0.96);
        }
      }
    `,
  ];

  @property({ type: Boolean }) open = false;
  @state() private tokenInput = '';
  @state() private feedback = '';
  @state() private feedbackKind: 'ok' | 'err' = 'ok';
  @state() private saving = false;

  private prevFocus: HTMLElement | null = null;
  private closeTimer: ReturnType<typeof setTimeout> | null = null;
  private unsubLocale: (() => void) | null = null;

  connectedCallback(): void {
    super.connectedCallback();
    this.unsubLocale = onLocaleChange(() => this.requestUpdate());
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    if (this.closeTimer !== null) {
      clearTimeout(this.closeTimer);
      this.closeTimer = null;
    }
    this.unsubLocale?.();
    this.unsubLocale = null;
  }

  protected updated(changed: Map<string, unknown>): void {
    if (!changed.has('open')) return;
    if (this.open) {
      this.prevFocus = captureDeepActiveElement();
      this.tokenInput = getBearerToken();
      this.feedback = '';
      this.saving = false;
      void this.updateComplete.then(() => {
        this.shadowRoot?.querySelector<HTMLInputElement>('input[type="password"]')?.focus();
      });
    } else {
      if (this.closeTimer !== null) {
        clearTimeout(this.closeTimer);
        this.closeTimer = null;
      }
      restoreFocusSafe(this.prevFocus);
      this.prevFocus = null;
    }
  }

  private close(): void {
    this.dispatchEvent(new CustomEvent('close', { bubbles: true, composed: true }));
  }

  private handleKeydown(ev: KeyboardEvent): void {
    if (ev.key === 'Escape') {
      ev.preventDefault();
      ev.stopPropagation();
      this.close();
      return;
    }
    if (ev.key === 'Tab') {
      trapShadowFocus(this.shadowRoot, ev, 'input:not(:disabled), button:not(:disabled)');
    }
  }

  private async verifyAndSave(): Promise<void> {
    if (this.saving) return;
    const candidate = this.tokenInput;
    this.saving = true;
    this.feedback = '';
    try {
      const h = await nexusApi.health(candidate);
      setBearerToken(candidate);
      appStore.ingestHealth(h);
      this.feedback = t('auth.verified', { instance: h.instance });
      this.feedbackKind = 'ok';
      if (this.closeTimer !== null) clearTimeout(this.closeTimer);
      this.closeTimer = setTimeout(() => {
        this.closeTimer = null;
        if (this.open) this.close();
      }, 450);
    } catch (err) {
      this.feedback =
        err instanceof ApiError && err.status === 401
          ? t('auth.failed')
          : formatErrorMessage(err);
      this.feedbackKind = 'err';
    } finally {
      this.saving = false;
    }
  }

  render() {
    if (!this.open) return null;
    return html`
      <div
        class="backdrop"
        @click=${(e: Event) => {
          if (e.target === e.currentTarget) this.close();
        }}
      >
        <div
          class="modal"
          role="dialog"
          aria-modal="true"
          aria-labelledby="nx-auth-title"
          @keydown=${(e: KeyboardEvent) => this.handleKeydown(e)}
        >
          <div class="row between nowrap">
            <div class="modal-head">
              <span class="modal-icon" aria-hidden="true">${icons.lock()}</span>
              <h2 id="nx-auth-title" class="modal-title">${t('auth.title')}</h2>
            </div>
            <button type="button" class="ghost sm" aria-label=${t('common.close')} @click=${() => this.close()}>
              ${icons.close()}
            </button>
          </div>
          <p class="muted" style="margin:0">${t('auth.desc')}</p>
          <input
            class="token-input"
            type="password"
            name="access-key"
            aria-label=${t('auth.tokenLabel')}
            autocomplete="off"
            spellcheck="false"
            autocapitalize="none"
            autocorrect="off"
            placeholder=${t('auth.placeholder')}
            .value=${this.tokenInput}
            @input=${(e: Event) => (this.tokenInput = (e.target as HTMLInputElement).value)}
            @keydown=${(e: KeyboardEvent) => e.key === 'Enter' && !this.saving && void this.verifyAndSave()}
          />
          ${this.feedback
            ? html`<div class="toast ${this.feedbackKind}" role="status" aria-live="polite">${this.feedback}</div>`
            : ''}
          <div class="row between">
            <button
              type="button"
              class="sm"
              ?disabled=${this.saving}
              @click=${() => {
                this.tokenInput = '';
                setBearerToken('');
                this.feedback = t('auth.cleared');
                this.feedbackKind = 'ok';
              }}
            >
              ${t('auth.clear')}
            </button>
            <div class="row">
              <button type="button" class="sm" @click=${() => this.close()}>${t('auth.close')}</button>
              <button
                type="button"
                class="primary sm"
                ?disabled=${this.saving}
                @click=${() => void this.verifyAndSave()}
              >
                ${icons.lock()} ${this.saving ? t('auth.saving') : t('auth.save')}
              </button>
            </div>
          </div>
        </div>
      </div>
    `;
  }
}
