export function captureDeepActiveElement(): HTMLElement | null {
  if (typeof document === 'undefined') return null;
  let el: Element | null = document.activeElement;
  while (el && el.shadowRoot?.activeElement) {
    el = el.shadowRoot.activeElement;
  }
  return el instanceof HTMLElement ? el : null;
}

export function restoreFocusSafe(el: HTMLElement | null): void {
  if (el && el.isConnected) {
    el.focus();
  }
}

export function trapShadowFocus(
  root: ShadowRoot | null,
  ev: KeyboardEvent,
  selector: string,
): void {
  if (!root) return;
  const nodes = Array.from(root.querySelectorAll<HTMLElement>(selector));
  if (nodes.length === 0) return;
  ev.preventDefault();
  const cur = nodes.indexOf(root.activeElement as HTMLElement);
  const next = ev.shiftKey
    ? cur <= 0
      ? nodes.length - 1
      : cur - 1
    : (cur + 1) % nodes.length;
  nodes[next].focus();
}
