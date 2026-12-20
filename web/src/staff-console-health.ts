import { CONSOLE_SLOW_MS } from './staff-console-records';
import type { LineLook } from './staff-console-state';

export function routeLabel(route: 'Direct' | 'WSS' | null): string {
  return route === 'Direct' ? 'Direct' : route === 'WSS' ? 'WSS' : '';
}

const WARNING_MS = 750;
const RECENT_MS = 5 * 60_000;

// Viewer challenge to verified reply, including browser and service time. A late callback can be
// the first observation of a gap. Never count the same gap again or infer packet loss from it.
export class ConnectionHealth {
  #last: number | null = null;
  #delay = 0;
  #unsteadyUntil = 0;
  #drops: number[] = [];
  #visibleSince = -Infinity;

  visibility(hidden: boolean, at: number): void {
    // The browser can suspend timers and hold a reply across either transition.
    // Keep the history, but start a new interval with a wholly visible exchange.
    this.#visibleSince = hidden ? Infinity : at;
    this.#last = null;
    this.#unsteadyUntil = 0;
  }

  renewed(at: number, delay: number): void {
    if (at - delay < this.#visibleSince) return;
    if (this.#last !== null) {
      const gap = at - this.#last;
      if (gap >= WARNING_MS) this.#unsteadyUntil = at + 3_000;
      if (gap >= CONSOLE_SLOW_MS) this.#drops.push(at);
    }
    if (delay >= 350) this.#unsteadyUntil = at + 3_000;
    this.#delay = Math.round(delay);
    this.#last = at;
  }

  read(now: number, look: LineLook) {
    while (this.#drops.length && now - this.#drops[0]! >= RECENT_MS) this.#drops.shift();
    const age = this.#last === null ? 0 : now - this.#last;
    const interrupted = age >= CONSOLE_SLOW_MS;
    const state = this.#last === null ? 'Checking' : interrupted ? 'Interrupted' :
      age >= WARNING_MS || now < this.#unsteadyUntil || look !== 'live' ? 'Unsteady' : 'Good';
    const drops = this.#drops.length + Number(interrupted);
    const delay = this.#last === null ? 'Waiting for a reply from the Frontera service.' :
      'Round trip to the Frontera service (not the computer) took ' + this.#delay + ' ms.';
    const current = age >= WARNING_MS ? ' Waiting for another renewal.' :
      look === 'slow' || look === 'covered' ? ' Waiting for a picture despite recent replies.' :
      look === 'paused' ? ' Control paused.' : '';
    const detail = delay + current + ' Renewal gaps of 1.5 s or more while visible in the last 5 min: ' + drops +
      '. Includes browser and service delays.';
    return { state, drops, detail, next: this.#last === null || interrupted ? null :
      this.#last + (age >= WARNING_MS ? CONSOLE_SLOW_MS : WARNING_MS) };
  }
}

export function connectionIndicator(signal: AbortSignal) {
  const health = new ConnectionHealth();
  const indicator = document.createElement('span');
  indicator.id = 'ft-connection';
  indicator.tabIndex = 0;
  indicator.setAttribute('role', 'group');
  indicator.setAttribute('aria-label', 'Connection');
  const label = document.createElement('span');
  const detail = document.createElement('span');
  detail.id = 'ft-delay';
  detail.setAttribute('role', 'tooltip');
  indicator.setAttribute('aria-describedby', detail.id);
  indicator.append(label, detail);
  const dismiss = (): void => { detail.hidden = true; };
  dismiss();
  const show = (): void => { detail.hidden = false; };
  indicator.addEventListener('focus', show, { signal });
  indicator.addEventListener('pointerenter', show, { signal });
  indicator.addEventListener('blur', dismiss, { signal });
  indicator.addEventListener('pointerleave', () => { if (document.activeElement !== indicator) dismiss(); }, { signal });
  indicator.addEventListener('keydown', event => { if (event.key === 'Escape') dismiss(); }, { signal });

  let look: LineLook = 'live';
  let timer: ReturnType<typeof setTimeout> | undefined;
  const update = (): void => {
    clearTimeout(timer);
    if (signal.aborted) return;
    const now = performance.now();
    const { state, detail: text, next } = health.read(now, look);
    if (label.textContent !== state) {
      indicator.dataset.state = state;
      label.textContent = state;
      indicator.setAttribute('aria-label', 'Connection ' + state);
    }
    if (detail.textContent !== text) detail.textContent = text;
    if (next !== null) timer = setTimeout(update, Math.max(1, Math.ceil(next - now)));
  };
  signal.addEventListener('abort', () => { clearTimeout(timer); indicator.remove(); }, { once: true });
  const visibility = (): void => { health.visibility(document.hidden, performance.now()); update(); };
  document.addEventListener('visibilitychange', visibility, { signal });
  if (document.hidden) health.visibility(true, performance.now());
  update();
  return {
    indicator,
    renewed(at: number, delay: number) { health.renewed(at, delay); update(); },
    picture(next: LineLook) { if (next !== look) { look = next; update(); } },
  };
}
