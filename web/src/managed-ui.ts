import { canonicalBase64Url, record, type Identity, type Invitation, type Role } from './protocol';

export function managedInvitation(value: unknown, role: Role): Invitation {
  const keyField = role === 'host' ? 'host_key' : 'viewer_key';
  if (!record(value) || Object.keys(value).length !== 2 ||
      !Object.hasOwn(value, 'session') || !Object.hasOwn(value, keyField)) {
    throw new Error('Invalid managed session credentials.');
  }
  const id = value.session;
  const key = value[keyField];
  if (!canonicalBase64Url(id, 16) || !canonicalBase64Url(key, 32)) throw new Error('Invalid managed session credentials.');
  const { origin, protocol, hostname } = location;
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(hostname);
  if (protocol !== 'https:' && !(protocol === 'http:' && loopback)) {
    throw new Error('The managed session needs a secure origin.');
  }
  return { id, key, role, origin };
}

function managedStylesheet(): void {
  const href = new URL('/frontera/managed.css', location.origin).href;
  if ([...document.querySelectorAll<HTMLLinkElement>('link[rel="stylesheet"]')].some(link => link.href === href)) return;
  const link = document.createElement('link');
  link.rel = 'stylesheet';
  link.href = href;
  document.head.append(link);
}

export function mountManaged(computer: string, controls: string, workspace: string, privateTitle?: 'Remote support' | 'Work from home') {
  const previous = document.getElementById('frontera-managed');
  if (previous?.hasAttribute('data-live')) throw new Error('A managed session is already open.');
  previous?.remove();
  managedStylesheet();
  const root = document.createElement('section');
  root.id = 'frontera-managed';
  root.setAttribute('data-live', '');
  root.setAttribute('role', 'dialog');
  root.setAttribute('aria-modal', 'true');
  root.setAttribute('aria-labelledby', 'managed-title');
  if (privateTitle) {
    root.setAttribute('data-private-viewer', '');
    root.setAttribute('aria-describedby', 'managed-device');
  }
  // Both fragments are fixed markup owned by the entry points. Participant data is text only.
  root.innerHTML = `
    <header id="managed-toolbar" class="fm-toolbar">
      <div id="managed-context" class="fm-context">
        <div class="fm-device">
          <h1 id="managed-title" tabindex="-1"></h1>
          ${privateTitle ? '' : '<span class="fm-test">Test document</span>'}
        </div>
        ${privateTitle ? '<p id="managed-device" dir="auto"></p>' : '<p id="managed-identity" hidden></p>'}
      </div>
      <div id="managed-status" class="fm-status" role="status" aria-atomic="true">
        <strong id="status-label" tabindex="-1">Connecting</strong>
        <p id="status-detail">${privateTitle ? 'Starting the viewer.' : 'Waiting for the managed test session.'}</p>
      </div>
      <div class="fm-actions">
        ${controls}
        <button id="stop-session" class="fm-stop" type="button"${privateTitle ? ' aria-label="Stop session"' : ''}>Stop session</button>
      </div>
    </header>
    <div class="fm-workspace">${workspace}</div>`;

  function element<T extends HTMLElement = HTMLElement>(id: string): T {
    return root.querySelector<T>(`#${id}`)!;
  }
  const title = element('managed-title');
  const label = element('status-label');
  const detail = element('status-detail');
  const identity = privateTitle ? undefined : element('managed-identity');
  const stop = element<HTMLButtonElement>('stop-session');
  title.textContent = privateTitle ?? computer;
  if (privateTitle) element('managed-device').textContent = computer;
  const priorFocus = document.activeElement;
  const background = new Map<HTMLElement, { hidden: string | null; inert: boolean }>();
  function suspend() {
    for (const node of document.body.children) {
      if (!(node instanceof HTMLElement) || node === root || background.has(node) ||
          node.matches('link, script, style, template')) continue;
      background.set(node, { hidden: node.getAttribute('hidden'), inert: node.inert });
      node.hidden = true;
      node.inert = true;
    }
  }

  const scope = new AbortController();
  const signal = scope.signal;
  document.body.prepend(root);
  suspend();
  const observer = new MutationObserver(suspend);
  observer.observe(document.body, { childList: true });
  root.addEventListener('keydown', event => {
    if (event.key !== 'Tab') return;
    const focusable = [...root.querySelectorAll<HTMLElement>('button:enabled, [tabindex="0"]')]
      .filter(item => !item.closest('[hidden], [inert]'));
    const first = focusable[0];
    const last = focusable.at(-1);
    const active = document.activeElement;
    if (event.shiftKey ? active === first || active === title : active === last) {
      event.preventDefault();
      (event.shiftKey ? last : first)?.focus();
    }
  }, { signal });
  title.focus({ preventScroll: true });

  function restoreFocus(): void {
    if (priorFocus instanceof HTMLElement && priorFocus !== document.body && priorFocus.isConnected) {
      priorFocus.focus({ preventScroll: true });
      if (document.activeElement === priorFocus) return;
    }
    label.focus({ preventScroll: true });
  }

  function restoreAfterFullscreen(): void {
    if (document.fullscreenElement === root) return;
    document.removeEventListener('fullscreenchange', restoreAfterFullscreen);
    window.requestAnimationFrame(restoreFocus);
  }

  return {
    root, element, stop, signal,
    joined(session: Identity) {
      if (!identity) return;
      identity.textContent = `${session.technician} · ${session.business} · ${session.device}`;
      identity.hidden = false;
    },
    progress(state: string, description: string) {
      if (label.textContent !== state) label.textContent = state;
      if (detail.textContent !== description) detail.textContent = description;
    },
    restore() {
      if (signal.aborted) return;
      scope.abort();
      observer.disconnect();
      root.removeAttribute('data-live');
      root.removeAttribute('aria-modal');
      root.setAttribute('role', 'region');
      stop.hidden = true;
      root.querySelector<HTMLElement>('.fm-workspace')!.hidden = true;
      for (const [node, state] of background) {
        if (state.hidden === null) node.removeAttribute('hidden');
        else node.setAttribute('hidden', state.hidden);
        node.inert = state.inert;
      }
      background.clear();
      const inFullscreen = document.fullscreenElement === root;
      if (inFullscreen) document.addEventListener('fullscreenchange', restoreAfterFullscreen);
      const requestStatus = document.querySelector('.card > #frontera-request-status');
      if (requestStatus?.querySelector('form#frontera-status')) {
        root.setAttribute('data-receipt', '');
        requestStatus.before(root);
      }
      if (!inFullscreen) restoreFocus();
    },
  };
}
