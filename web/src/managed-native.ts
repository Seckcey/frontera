import { canonicalBase64Url, isManagedRelayIPv4, pairedViewerOrigin, type Invitation } from './protocol';
import { PeerSession, type ManagedSessionMode, type SessionView } from './session';
import { managedNativePage, NativeSurface, type Bridge } from './surfaces';

const nativeHost = 'frontera-host.invalid';
// The helper sends this fixed notice for its own panel Stop, and only after this page received
// its ticket. It is a stop request, not a receipt. "stopped" still follows native cleanup.
const localStopIntent = 'local-stop';

export function reservedManagedPage(address: URL): boolean {
  if (address.hostname === nativeHost && (address.origin !== `https://${nativeHost}` || address.pathname !== '/index.html')) return true;
  let path = address.pathname;
  try { path = decodeURIComponent(path); } catch { /* Check the verbatim path on malformed input. */ }
  return /(?:^|\/)managed\.html(?:[\/;]|$)/i.test(path);
}

function masthead(): void {
  document.title = 'Frontera · Managed pilot';
  const environment = document.querySelector('.environment');
  if (environment) environment.textContent = 'Managed pilot';
}

export function managedNativeUnavailable(app: HTMLElement): void {
  masthead();
  app.innerHTML = `<section class="intro">
    <h1>Managed connection unavailable</h1>
    <p role="status">Open this screen in the Windows helper.</p>
  </section>`;
}

function handoff(value: unknown): { invitation: Invitation; mode: ManagedSessionMode; label: string } | undefined {
  if (typeof value !== 'string' || value.length > 256 || /[^\x20-\x7e]/.test(value)) return;
  const fields = value.split(' ');
  if (fields.length !== 6) return;
  const [kind, role, id, key, origin, trustedIPv4] = fields;
  if (kind !== 'MANAGED' || (role !== 'STAFF' && role !== 'ASSIGNED') ||
      !canonicalBase64Url(id, 16) || !canonicalBase64Url(key, 32) || !pairedViewerOrigin(origin) ||
      !trustedIPv4 || trustedIPv4 === '127.0.0.1' || !isManagedRelayIPv4(trustedIPv4)) return;
  return {
    invitation: { role: 'host', id, key, origin },
    mode: { kind: role === 'STAFF' ? 'managed-relay' : 'assigned', trustedIPv4 },
    label: role === 'STAFF' ? 'Managed support' : 'Assigned computer',
  };
}

function surfaceNotice(value: unknown): boolean {
  return typeof value === 'string' && !/[^\x20-\x7e]/.test(value) &&
    (/^accepted \d{1,5} \d{1,5}$/.test(value) || /^error [\w-]{1,96}$/.test(value) ||
    value === 'idle' || value === 'stopped' || value === 'declined');
}

export function startManagedNative(app: HTMLElement, bridge: Bridge): void {
  if (location.href !== managedNativePage) {
    managedNativeUnavailable(app);
    return;
  }
  masthead();
  app.innerHTML = `
    <section id="managed-waiting" aria-labelledby="managed-title">
      <header class="intro">
        <h1 id="managed-title">Managed connection</h1>
        <p>You can stop the connection at any time.</p>
      </header>
      <div class="status-toolbar">
        <div class="status-strip" role="status" aria-atomic="true">
          <strong id="managed-status">Waiting for authorization</strong>
          <span id="managed-detail">No screen is shared.</span>
        </div>
        <div class="session-actions">
          <button class="button danger" id="stop-session" type="button">Stop session</button>
        </div>
      </div>
    </section>`;
  const title = app.querySelector('#managed-title')!;
  const status = app.querySelector('#managed-status')!;
  const detail = app.querySelector('#managed-detail')!;
  const stop = app.querySelector<HTMLButtonElement>('#stop-session')!;
  let terminal = false;
  let usedTicket = false;
  let session: PeerSession | undefined;
  let surface: NativeSurface | undefined;

  function update(label: string, text: string): void {
    if (status.textContent !== label) status.textContent = label;
    if (detail.textContent !== text) detail.textContent = text;
  }

  function close(label: string, text: string, options: { local?: boolean; alreadyStopped?: boolean } = {}): void {
    if (terminal) return;
    terminal = true;
    stop.disabled = true;
    update(label, text);
    if (session) session.stop(options.local ? undefined : text);
    else if (surface) void surface.stop();
    else if (!options.alreadyStopped) {
      try { bridge.postMessage('stop'); } catch { /* The native connection is already unavailable. */ }
    }
  }

  const failed = () => close('Connection unavailable', 'The Windows helper could not continue the managed connection.');
  const currentPage = () => {
    if (location.href === managedNativePage) return true;
    close('Connection unavailable', 'This page is no longer the managed connection page.');
    return false;
  };
  const requestStop = () => {
    if (session) close('Stopping session', 'Waiting for confirmation that sharing has stopped.', { local: true });
    else close('Connection cancelled', 'No screen was shared.', { local: true });
  };
  stop.addEventListener('click', requestStop);
  window.addEventListener('pagehide', () => close('Session ended', 'This page was closed.'), { once: true });
  window.addEventListener('hashchange', currentPage);
  window.addEventListener('popstate', currentPage);

  const view: SessionView = {
    joined() { if (!terminal) update('Connecting', 'The session was verified. Waiting for the requesting viewer.'); },
    ready() { if (!terminal) update('Waiting for the viewer', 'No screen is shared.'); },
    progress(label) {
      if (terminal) return;
      if (label === 'Sharing is active') update(label, 'Your primary Windows display is being shared.');
      else update('Preparing the connection', 'Verifying the shared display connection.');
    },
    consent() {
      if (!terminal && currentPage()) void session?.accept().catch(failed);
    },
    inputs() {},
    video() {},
    stats() {},
    stopped(label) {
      terminal = true;
      stop.disabled = true;
      if (label === 'Stopping session') update(label, 'Waiting for confirmation that sharing has stopped.');
      else if (label === 'Session ended · confirmed') update(label, 'The session service confirmed the stop.');
      else update('Session ended · unconfirmed', 'The connection closed before the stop could be confirmed.');
    },
  };

  try {
    bridge.addEventListener('message', event => {
      if (terminal || !currentPage()) return;
      const value = event.data;
      if (usedTicket) {
        // The panel Stop takes this page's requested-stop path once. Later copies arrive after
        // the page is terminal and are ignored, as is the intent after any other ending.
        if (value === localStopIntent) requestStop();
        else if (!surfaceNotice(value)) failed();
        return;
      }
      if (value === 'stopped') {
        close('Session stopped', 'No screen is shared.', { alreadyStopped: true });
        return;
      }
      if (value === 'declined') {
        close('Connection declined', 'No screen is shared.');
        return;
      }
      try {
        const ticket = handoff(value);
        if (!ticket) { failed(); return; }
        usedTicket = true;
        title.textContent = ticket.label;
        update('Connecting', 'Checking the managed session.');
        surface = new NativeSurface(bridge, message => {
          if (message) failed();
          else close('Session stopped', 'The Windows helper ended the connection.', { alreadyStopped: true });
        }, true);
        session = new PeerSession(ticket.invitation, view, surface, ticket.mode);
      } catch {
        failed();
      }
    });
  } catch {
    failed();
  }
}
