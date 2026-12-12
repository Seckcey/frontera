import { pairingCode, readPairedClaim, readPairedSession, type Invitation } from './protocol';
import { bindHostLink, element, windowsCopyAction } from './ui';

const invitationLifetimeMs = 120_000;

type InvitationDeadline = { wall: number; monotonic: number };

export type PairingHandoff = { address: string; code: string; deadline: InvitationDeadline };

export const pairingHandoffMarkup = `
  <section id="pairing-handoff" class="pairing-handoff" aria-labelledby="private-viewer-title" hidden>
    <h2 id="private-viewer-title">On the laptop</h2>
    <p>Open this address on the laptop and enter the one-time code.</p>
    <div class="pairing-transfer">
      <div>
        <label class="manual-copy" for="laptop-address">Private laptop address</label>
        <input id="laptop-address" class="pairing-address" type="text" readonly autocomplete="off" spellcheck="false">
      </div>
      <div>
        <label class="manual-copy" for="pair-code">One-time code</label>
        <input id="pair-code" class="pairing-code" type="text" readonly autocomplete="off" aria-describedby="pair-expiry">
      </div>
    </div>
    <p class="pairing-time">Invitation time remaining <span id="pair-countdown" role="timer" aria-live="off"></span></p>
    <p id="pair-expiry">Use once. Request and approve access before the invitation ends. An active session has its own time limit.</p>
  </section>`;

function invitationRemaining(deadline: InvitationDeadline): number {
  return Math.min(deadline.wall - Date.now(), deadline.monotonic - performance.now());
}

export function bindPairingHandoff(onExpired: () => void) {
  const panel = element('pairing-handoff');
  const address = element<HTMLInputElement>('laptop-address');
  const code = element<HTMLInputElement>('pair-code');
  const countdown = element('pair-countdown');
  let deadline: InvitationDeadline | undefined;
  let timer: number | undefined;
  let listeners: AbortController | undefined;

  function clear(): void {
    window.clearTimeout(timer);
    listeners?.abort();
    deadline = undefined;
    address.value = '';
    code.value = '';
    countdown.textContent = '';
    panel.hidden = true;
  }

  function checkExpiry(): void {
    if (!deadline) return;
    window.clearTimeout(timer);
    const remaining = invitationRemaining(deadline);
    if (remaining <= 0) {
      clear();
      onExpired();
      return;
    }
    const seconds = Math.ceil(remaining / 1000);
    countdown.textContent = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
    timer = window.setTimeout(checkExpiry, Math.min(1_000, remaining));
  }

  for (const field of [address, code]) field.addEventListener('focus', () => field.select());
  return {
    clear,
    show(handoff: PairingHandoff): boolean {
      clear();
      deadline = handoff.deadline;
      address.value = handoff.address;
      code.value = `${handoff.code.slice(0, 5)} ${handoff.code.slice(5)}`;
      checkExpiry();
      if (!deadline) return false;
      listeners = new AbortController();
      const options = { signal: listeners.signal };
      document.addEventListener('visibilitychange', checkExpiry, options);
      window.addEventListener('pageshow', checkExpiry, options);
      window.addEventListener('pagehide', clear, options);
      panel.hidden = false;
      return true;
    },
  };
}

function post(path: '/api/sessions' | '/api/claim', body: { relay: true } | { code: string }, signal: AbortSignal): Promise<Response> {
  return fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    cache: 'no-store',
    credentials: 'omit',
    redirect: 'error',
    body: JSON.stringify(body),
    signal,
  });
}

export function pairedOperator(app: HTMLElement, viewerOrigin: string, onDocument: (invitation: Invitation, handoff: PairingHandoff) => void): void {
  app.innerHTML = `
    <section class="intro">
      <h1>Start a private session</h1>
      <p>Connect this desktop and the laptop over Tailscale. Approve the laptop’s request on this desktop.</p>
    </section>
    <div class="work-grid">
      <section class="panel" aria-labelledby="pairing-title">
        <div class="pairing-heading">
          <h2 id="pairing-title">Session setup</h2>
          <button id="refresh-code" class="button secondary" type="button" hidden>Create a fresh code</button>
        </div>
        <form id="create-private-form">
          <p id="test-session-description">Open a test document in this tab and get a code for the laptop.</p>
          <button id="create-private" class="button primary" type="submit" aria-describedby="test-session-description">Create private session</button>
          <div class="windows-sharing-choice">
            <p id="windows-sharing-description">Use the Windows helper to share this desktop’s screen.</p>
            <button id="setup-windows" class="button secondary" type="button" aria-describedby="windows-sharing-description">Set up Windows sharing</button>
          </div>
        </form>
        <p id="pairing-status" class="notice" role="status" hidden></p>
        <div id="private-invitation" hidden>
          <section class="invite-row" aria-labelledby="private-host-title">
            <h3 id="private-host-title">In the Windows helper</h3>
            <p>Paste the host link into the Windows helper on this desktop. Approve the laptop’s request in the helper.</p>
            ${windowsCopyAction}
          </section>
          ${pairingHandoffMarkup}
          <p class="notice">A fresh code starts a separate session.</p>
        </div>
        <button id="back-to-private-setup" class="text-button" type="button" hidden>Back to session setup</button>
      </section>
      <aside class="panel lab-panel" aria-labelledby="pairing-lab-title">
        <h2 id="pairing-lab-title">Test participants</h2>
        <p>Test names only.</p>
        <dl class="facts">
          <div><dt>Technician</dt><dd>Alex Morgan</dd></div>
          <div><dt>Business</dt><dd>8 West Lab</dd></div>
          <div><dt>Device</dt><dd>DEMO-PC</dd></div>
        </dl>
      </aside>
    </div>`;

  const title = element('pairing-title');
  const form = element<HTMLFormElement>('create-private-form');
  const create = element<HTMLButtonElement>('create-private');
  const windows = element<HTMLButtonElement>('setup-windows');
  const refresh = element<HTMLButtonElement>('refresh-code');
  const back = element<HTMLButtonElement>('back-to-private-setup');
  const status = element('pairing-status');
  const invitation = element('private-invitation');
  const host = bindHostLink(false);
  const handoff = bindPairingHandoff(showExpired);
  let request: AbortController | undefined;

  const showStatus = (message: string) => {
    status.hidden = !message;
    status.textContent = message;
  };

  function clearInvitation(): void {
    handoff.clear();
    host.clear();
    invitation.hidden = true;
  }

  function showExpired(): void {
    clearInvitation();
    title.textContent = 'Invitation expired';
    form.hidden = true;
    refresh.hidden = false;
    back.hidden = false;
    showStatus('Create a fresh code and copy its new Windows host link to continue.');
  }

  const createSession = async (mode: 'document' | 'windows') => {
    if (request) return;
    clearInvitation();
    const controller = new AbortController();
    request = controller;
    create.disabled = true;
    windows.disabled = true;
    refresh.disabled = true;
    showStatus('Creating a private session…');
    const expires = { wall: Date.now() + invitationLifetimeMs, monotonic: performance.now() + invitationLifetimeMs };
    try {
      const response = await post('/api/sessions', { relay: true }, controller.signal);
      if (!response.ok) throw new Error('Session creation was unavailable.');
      const created = readPairedSession(await response.json(), viewerOrigin);
      if (controller.signal.aborted) return;
      if (!created) throw new Error('Invalid private session response.');
      if (invitationRemaining(expires) <= 0) {
        if (mode === 'windows') showExpired();
        else showStatus('The invitation expired before the test document connected. Try creating a private session again.');
        return;
      }

      const details = { address: viewerOrigin, code: created.pairCode, deadline: expires };
      if (mode === 'document') {
        window.removeEventListener('pagehide', reset);
        onDocument({ id: created.id, key: created.key, origin: location.origin, role: 'host' }, details);
        return;
      }
      host.show(new URL(`/#host=${created.id}.${created.key}`, location.origin).href);
      if (!handoff.show(details)) return;
      title.textContent = 'Windows sharing setup';
      form.hidden = true;
      refresh.hidden = false;
      back.hidden = false;
      invitation.hidden = false;
      showStatus('');
      title.tabIndex = -1;
      title.focus();
    } catch {
      if (!controller.signal.aborted) {
        title.textContent = 'Session setup';
        form.hidden = false;
        refresh.hidden = true;
        back.hidden = true;
        showStatus('Could not create a private session. Check the local service and try again.');
      }
    } finally {
      if (request === controller) {
        request = undefined;
        create.disabled = false;
        windows.disabled = false;
        refresh.disabled = false;
      }
    }
  };

  function reset(): void {
    request?.abort();
    request = undefined;
    clearInvitation();
    title.textContent = 'Session setup';
    create.disabled = false;
    windows.disabled = false;
    form.hidden = false;
    refresh.hidden = true;
    back.hidden = true;
    showStatus('');
  }

  form.addEventListener('submit', event => { event.preventDefault(); void createSession('document'); });
  windows.addEventListener('click', () => { void createSession('windows'); });
  refresh.addEventListener('click', () => { void createSession('windows'); });
  back.addEventListener('click', () => { reset(); create.focus(); });
  window.addEventListener('pagehide', reset);
}

function claimError(response: Response): string {
  if (response.status === 404) return 'This code is unavailable. Ask for a fresh code and try again.';
  if (response.status === 429) {
    const retryAfter = response.headers.get('Retry-After');
    const seconds = retryAfter && /^[1-9][0-9]{0,4}$/.test(retryAfter) ? Number(retryAfter) : undefined;
    return seconds ? `Too many attempts. Try again in ${seconds} ${seconds === 1 ? 'second' : 'seconds'}.` : 'Too many attempts. Wait a moment and try again.';
  }
  if (response.status === 403) return 'Access was denied. Check this laptop’s Tailscale connection and try again.';
  return 'Could not join the session. Check the private address and try again.';
}

export function pairedViewer(app: HTMLElement, onJoin: (invitation: Invitation) => void): void {
  app.innerHTML = `
    <section class="intro">
      <h1>Join a private session</h1>
      <p>Enter the one-time code shown on the shared computer. You can request access after you join.</p>
    </section>
    <section class="panel compact" aria-labelledby="join-private-title">
      <h2 id="join-private-title">Session code</h2>
      <form id="claim-form" method="post">
        <label class="manual-copy" for="claim-code">One-time code</label>
        <input id="claim-code" class="pairing-code" type="text" inputmode="numeric" enterkeyhint="go" autocomplete="off" autocapitalize="off" spellcheck="false" aria-describedby="claim-help claim-status" required>
        <p class="muted notice" id="claim-help">Enter all 10 digits, including any leading zero.</p>
        <button id="join-private" class="button primary" type="submit">Join session</button>
        <p id="claim-status" class="notice" role="status" hidden></p>
      </form>
    </section>`;

  const form = element<HTMLFormElement>('claim-form');
  const input = element<HTMLInputElement>('claim-code');
  const button = element<HTMLButtonElement>('join-private');
  const status = element('claim-status');
  let request: AbortController | undefined;
  const showStatus = (message: string) => {
    status.hidden = !message;
    status.textContent = message;
  };

  input.addEventListener('input', () => {
    input.removeAttribute('aria-invalid');
    if (!request) showStatus('');
  });
  window.addEventListener('pagehide', () => {
    request?.abort();
    request = undefined;
    input.value = '';
    input.removeAttribute('aria-invalid');
    input.readOnly = false;
    button.disabled = false;
    showStatus('');
  });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (request) return;
    const code = pairingCode(input.value);
    input.value = '';
    if (!code) {
      input.setAttribute('aria-invalid', 'true');
      showStatus('Enter a code with exactly 10 digits.');
      input.focus();
      return;
    }

    const controller = new AbortController();
    request = controller;
    input.readOnly = true;
    button.disabled = true;
    showStatus('Checking the one-time code…');
    try {
      const response = await post('/api/claim', { code }, controller.signal);
      if (controller.signal.aborted) return;
      if (!response.ok) {
        if (response.status === 404) input.setAttribute('aria-invalid', 'true');
        showStatus(claimError(response));
        input.focus();
        return;
      }
      const invitation = readPairedClaim(await response.json(), location.origin);
      if (controller.signal.aborted) return;
      if (!invitation) throw new Error('Invalid private session claim.');
      onJoin(invitation);
    } catch {
      if (!controller.signal.aborted) {
        showStatus('Could not join the session. Check the private address and try again.');
        input.focus();
      }
    } finally {
      if (request === controller) {
        request = undefined;
        input.readOnly = false;
        button.disabled = false;
      }
    }
  });
}
