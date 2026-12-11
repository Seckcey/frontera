import { pairingCode, readPairedClaim, readPairedSession, type Invitation } from './protocol';
import { bindHostLink, element, hostLinkActions } from './ui';

const invitationLifetimeMs = 120_000;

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

export function pairedOperator(app: HTMLElement, viewerOrigin: string): void {
  app.innerHTML = `
    <section class="intro">
      <h1>Start a private session</h1>
      <p>Connect this computer and the laptop over your private Tailscale connection. The shared device approves access.</p>
    </section>
    <div class="work-grid">
      <section class="panel" aria-labelledby="pairing-title">
        <div class="pairing-heading">
          <h2 id="pairing-title">Session setup</h2>
          <button id="refresh-code" class="button secondary" type="button" hidden>Create a fresh code</button>
        </div>
        <form id="create-private-form">
          <button id="create-private" class="button primary" type="submit">Create private session</button>
        </form>
        <p id="pairing-status" class="notice" role="status" hidden></p>
        <div id="private-invitation" hidden>
          <section class="invite-row" aria-labelledby="private-host-title">
            <h3 id="private-host-title">On this computer</h3>
            <p>Open the test document here, or paste the host link into the Windows helper on this computer.</p>
            ${hostLinkActions}
          </section>
          <section class="pairing-handoff" aria-labelledby="private-viewer-title">
            <h3 id="private-viewer-title">On the laptop</h3>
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
          </section>
          <p class="notice">A fresh code starts a separate session.</p>
        </div>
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
  const refresh = element<HTMLButtonElement>('refresh-code');
  const status = element('pairing-status');
  const invitation = element('private-invitation');
  const host = bindHostLink();
  const address = element<HTMLInputElement>('laptop-address');
  const code = element<HTMLInputElement>('pair-code');
  const countdown = element('pair-countdown');
  let request: AbortController | undefined;
  let deadline: { wall: number; monotonic: number } | undefined;
  let inviteTimer: number | undefined;

  const showStatus = (message: string) => {
    status.hidden = !message;
    status.textContent = message;
  };

  const clearInvitation = () => {
    window.clearTimeout(inviteTimer);
    deadline = undefined;
    host.clear();
    address.value = '';
    code.value = '';
    countdown.textContent = '';
    invitation.hidden = true;
  };

  const showExpired = () => {
    clearInvitation();
    title.textContent = 'Invitation expired';
    form.hidden = true;
    refresh.hidden = false;
    showStatus('Create a fresh code and open its new host link to continue.');
  };

  const checkExpiry = () => {
    if (!deadline) return;
    window.clearTimeout(inviteTimer);
    const remaining = Math.min(deadline.wall - Date.now(), deadline.monotonic - performance.now());
    if (remaining <= 0) { showExpired(); return; }
    const seconds = Math.ceil(remaining / 1000);
    countdown.textContent = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
    inviteTimer = window.setTimeout(checkExpiry, Math.min(1_000, remaining));
  };

  const createSession = async () => {
    if (request) return;
    clearInvitation();
    const controller = new AbortController();
    request = controller;
    create.disabled = true;
    refresh.disabled = true;
    showStatus('Creating a private session…');
    const expires = { wall: Date.now() + invitationLifetimeMs, monotonic: performance.now() + invitationLifetimeMs };
    try {
      const response = await post('/api/sessions', { relay: true }, controller.signal);
      if (!response.ok) throw new Error('Session creation was unavailable.');
      const created = readPairedSession(await response.json(), viewerOrigin);
      if (controller.signal.aborted) return;
      if (!created) throw new Error('Invalid private session response.');
      if (Date.now() >= expires.wall || performance.now() >= expires.monotonic) { showExpired(); return; }

      host.show(new URL(`/#host=${created.id}.${created.key}`, location.origin).href);
      address.value = viewerOrigin;
      code.value = `${created.pairCode.slice(0, 5)} ${created.pairCode.slice(5)}`;
      deadline = expires;
      checkExpiry();
      if (!deadline) return;
      title.textContent = 'Private session ready';
      form.hidden = true;
      refresh.hidden = false;
      invitation.hidden = false;
      showStatus('');
      title.tabIndex = -1;
      title.focus();
    } catch {
      if (!controller.signal.aborted) {
        title.textContent = 'Session setup';
        form.hidden = false;
        refresh.hidden = true;
        showStatus('Could not create a private session. Check the local service and try again.');
      }
    } finally {
      if (request === controller) {
        request = undefined;
        create.disabled = false;
        refresh.disabled = false;
      }
    }
  };

  form.addEventListener('submit', event => { event.preventDefault(); void createSession(); });
  refresh.addEventListener('click', () => { void createSession(); });
  for (const field of [address, code]) field.addEventListener('focus', () => field.select());
  document.addEventListener('visibilitychange', checkExpiry);
  window.addEventListener('pageshow', checkExpiry);
  window.addEventListener('pagehide', () => {
    request?.abort();
    request = undefined;
    clearInvitation();
    title.textContent = 'Session setup';
    create.disabled = false;
    form.hidden = false;
    refresh.hidden = true;
    showStatus('');
  });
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
