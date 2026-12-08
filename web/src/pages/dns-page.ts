import { LitElement, html } from 'lit';
import { customElement } from 'lit/decorators.js';
import { onLocaleChange, t } from '../i18n.ts';
import { sharedStyles } from '../styles.ts';
import './dns-query-card.ts';

@customElement('nexus-dns-page')
export class NexusDnsPage extends LitElement {
  static styles = [sharedStyles];

  private unsubLocale: (() => void) | null = null;

  connectedCallback(): void {
    super.connectedCallback();
    this.unsubLocale = onLocaleChange(() => this.requestUpdate());
  }

  disconnectedCallback(): void {
    super.disconnectedCallback();
    this.unsubLocale?.();
    this.unsubLocale = null;
  }

  render() {
    return html`
      <div class="page">
        <div class="page-head">
          <h1>${t('nav.dns')}</h1>
        </div>
        <nexus-dns-query-card></nexus-dns-query-card>
      </div>
    `;
  }
}
