import { css } from 'lit';

export const shellStyles = css`
  :host {
    display: block;
    min-height: 100dvh;
    background: var(--nx-bg);
    color: var(--nx-text);
    font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  }
  .skip-link {
    position: fixed;
    top: -100px;
    left: 12px;
    z-index: 200;
    padding: 8px 14px;
    border-radius: 8px;
    background: var(--nx-accent);
    color: var(--nx-accent-fg);
    font-size: 13px;
    font-weight: 600;
    text-decoration: none;
  }
  .skip-link:focus-visible {
    top: max(12px, env(safe-area-inset-top));
  }
  .shell {
    display: grid;
    grid-template-columns: 224px 1fr;
    min-height: 100dvh;
  }
  aside {
    background: var(--nx-sidebar);
    border-right: 1px solid var(--nx-border);
    padding: max(16px, env(safe-area-inset-top)) 12px max(14px, env(safe-area-inset-bottom))
      max(12px, env(safe-area-inset-left));
    display: flex;
    flex-direction: column;
    gap: 10px;
    position: sticky;
    top: 0;
    height: 100dvh;
    overflow-y: auto;
    overscroll-behavior: contain;
  }
  .brand-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 4px 6px;
    gap: 6px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 9px;
    min-width: 0;
  }
  .brand-mark {
    width: 26px;
    height: 26px;
    border-radius: 7px;
    background: var(--nx-accent);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: var(--nx-accent-fg);
    font-weight: 700;
    font-size: 13px;
    flex-shrink: 0;
  }
  .brand-text {
    font-size: 15px;
    font-weight: 700;
    letter-spacing: 0.08em;
  }
  .palette-btn {
    width: 100%;
    justify-content: space-between;
    padding: 7px 10px;
    background: var(--nx-well);
    border: 1px solid var(--nx-border);
    color: var(--nx-muted);
    font-size: 12px;
    font-weight: 500;
  }
  .mob-controls {
    display: none;
    align-items: center;
    gap: 4px;
  }
  .mob-btn {
    padding: 5px 7px;
    font-size: 11.5px;
  }
  nav {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  nav a {
    display: flex;
    align-items: center;
    gap: 9px;
    text-decoration: none;
    color: var(--nx-text-secondary);
    padding: 8px 10px;
    border-radius: 8px;
    font-size: 13.5px;
    font-weight: 600;
  }
  nav a.active {
    background: var(--nx-accent-soft);
    color: var(--nx-accent-text, var(--nx-accent));
  }
  .sidebar-foot {
    margin-top: auto;
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-top: 10px;
    border-top: 1px solid var(--nx-border);
  }
  .mini-rates {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 8px 10px;
    border-radius: 8px;
    background: var(--nx-well);
    font-size: 11.5px;
  }
  .mini-rate-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }
  .theme-segment {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 2px;
    background: var(--nx-inset);
    border: 1px solid var(--nx-border);
    border-radius: 9px;
    padding: 3px;
  }
  button.theme-seg-btn {
    min-width: 0;
    border: 1px solid transparent;
    background: transparent;
    color: var(--nx-text-secondary);
    border-radius: 6px;
    padding: 5px 2px;
    font-size: 11px;
    font-weight: 600;
    min-height: 28px;
    white-space: nowrap;
  }
  button.theme-seg-btn.active {
    background: var(--nx-surface);
    color: var(--nx-text);
    border-color: var(--nx-accent-border);
  }
  .controls-row {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 5px;
  }
  .controls-row button {
    padding: 6px;
    font-size: 11.5px;
  }
  main {
    padding: 20px max(24px, env(safe-area-inset-right)) max(24px, env(safe-area-inset-bottom)) 24px;
    max-width: 1280px;
    width: 100%;
    margin: 0 auto;
    min-width: 0;
  }
  main:focus:not(:focus-visible) {
    outline: none;
  }
  .auth-banner {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 14px;
    padding: 10px 14px;
    border-radius: 10px;
    background: var(--nx-warn-bg);
    border: 1px solid var(--nx-warn-border);
    color: var(--nx-warn-fg);
    font-size: 13px;
    font-weight: 500;
  }
  @media (hover: hover) and (pointer: fine) {
    nav a:hover:not(.active) {
      background: var(--nx-well);
      color: var(--nx-text);
    }
    button.theme-seg-btn:hover:not(:disabled):not(.active) {
      background: var(--nx-well);
      border-color: transparent;
      color: var(--nx-text);
    }
    button.theme-seg-btn.active:hover:not(:disabled) {
      background: var(--nx-surface);
      border-color: var(--nx-accent-border);
    }
  }
  @media (pointer: coarse) {
    nav a,
    button.theme-seg-btn,
    .mob-btn {
      min-height: 44px;
    }
    .mob-btn,
    button.theme-seg-btn {
      min-width: 44px;
    }
  }
  @media (max-width: 860px) {
    .shell {
      grid-template-columns: 1fr;
    }
    aside {
      position: sticky;
      top: 0;
      height: auto;
      overflow-y: visible;
      z-index: 30;
      border-right: none;
      border-bottom: 1px solid var(--nx-border);
      padding: max(6px, env(safe-area-inset-top)) max(10px, env(safe-area-inset-right)) 6px
        max(10px, env(safe-area-inset-left));
      gap: 6px;
    }
    .brand-row {
      padding: 0 2px;
    }
    .palette-btn,
    .sidebar-foot {
      display: none;
    }
    .mob-controls {
      display: inline-flex;
    }
    nav {
      flex-direction: row;
      overflow-x: auto;
      overscroll-behavior: contain;
      scrollbar-width: none;
    }
    nav::-webkit-scrollbar {
      display: none;
    }
    nav a {
      padding: 6px 10px;
      white-space: nowrap;
      font-size: 13px;
    }
    main {
      padding: 14px max(14px, env(safe-area-inset-right))
        max(20px, env(safe-area-inset-bottom)) max(14px, env(safe-area-inset-left));
    }
  }
`;
