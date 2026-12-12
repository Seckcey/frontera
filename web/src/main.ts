import { bindViewerDisplay } from './expanded-view';
import { bindViewerInput } from './input';
import { managedNativeUnavailable, reservedManagedPage, startManagedNative } from './managed-native';
import { bindPairingHandoff, pairedOperator, pairedViewer, pairingHandoffMarkup, type PairingHandoff } from './pairing';
import { invitationFrom, nativeInvitation, pairedOperatorOrigin, pairedViewerOrigin, readCapabilities, record, type Invitation } from './protocol';
import { PeerSession, type SessionView } from './session';
import { managedNativePage, NativeSurface, SyntheticSurface, trustedBridge } from './surfaces';
import { bindHostLink, bindInviteLink, element, hostLinkActions } from './ui';

const app = element('app');
const bridge = trustedBridge();

function operator(relayAvailable: boolean): void {
  app.innerHTML = `
    <section class="intro">
      <h1>Start an attended session</h1>
      <p>Invite a technician to help at a shared device. The person at the device approves access and can end it at any time.</p>
    </section>
    <div class="work-grid">
      <section class="panel" aria-labelledby="create-title">
        <h2 id="create-title">Session setup</h2>
        <form id="create-form">
          <fieldset class="routes">
            <legend>Connection route</legend>
            <label class="route-choice"><input type="radio" name="route" value="direct" checked>
              <span><strong>Direct connection</strong><small>The two browsers connect to each other.</small></span>
            </label>
            <label class="route-choice"><input type="radio" name="route" value="relay" ${relayAvailable ? '' : 'disabled'}>
              <span><strong>Local relay test</strong><small>${relayAvailable ? 'Both browsers connect through the local test relay.' : 'The local test relay is unavailable.'}</small></span>
            </label>
          </fieldset>
          <button id="create-button" class="button primary" type="submit">Create session</button>
          <p id="create-status" class="notice" role="status" hidden></p>
        </form>
        <div id="session-links" hidden>
          <p id="invitation-instructions" class="muted" aria-live="polite"></p>
          <section class="invite-row" aria-labelledby="host-link-title">
            <h3 id="host-link-title">Shared device</h3>
            <p>Choose the browser test document or paste the one-use link into the Windows helper.</p>
            ${hostLinkActions}
          </section>
          <section class="invite-row" aria-labelledby="viewer-link-title">
            <h3 id="viewer-link-title">Technician</h3>
            <p>Request access and wait for the shared device to accept.</p>
            <div class="actions">
              <a id="viewer-link" class="button primary" target="_blank" rel="noopener noreferrer">Open technician view</a>
              <button id="copy-viewer-link" class="button secondary" type="button">Copy technician link</button>
            </div>
            <label id="manual-viewer-copy" class="manual-copy" hidden>One-use technician link
              <input id="manual-viewer-link" type="text" readonly autocomplete="off" spellcheck="false">
            </label>
            <p id="copy-viewer-status" class="notice" role="status" hidden></p>
          </section>
          <button id="new-session" class="text-button" type="button">Start another session</button>
        </div>
      </section>
      <aside class="panel lab-panel" aria-labelledby="lab-title">
        <h2 id="lab-title">Test workspace</h2>
        <p>Test names only.</p>
        <dl class="facts">
          <div><dt>Technician</dt><dd>Alex Morgan</dd></div>
          <div><dt>Business</dt><dd>8 West Lab</dd></div>
          <div><dt>Device</dt><dd>DEMO-PC</dd></div>
        </dl>
      </aside>
    </div>`;

  const form = element<HTMLFormElement>('create-form');
  const create = element<HTMLButtonElement>('create-button');
  const createStatus = element('create-status');
  const links = element('session-links');
  const host = bindHostLink();
  const viewer = bindInviteLink({ link: 'viewer-link', button: 'copy-viewer-link', manual: 'manual-viewer-link',
    wrapper: 'manual-viewer-copy', status: 'copy-viewer-status', name: 'Technician' });
  const title = element('create-title');
  const instructions = element('invitation-instructions');
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  let inviteTimer: number | undefined;

  const clearLinks = () => {
    window.clearTimeout(inviteTimer);
    host.clear();
    viewer.clear();
  };

  const reset = () => {
    clearLinks();
    links.hidden = true;
    form.hidden = false;
    title.textContent = 'Session setup';
    create.disabled = false;
  };

  element('new-session').addEventListener('click', () => { reset(); create.focus(); });
  window.addEventListener('pagehide', reset);

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (create.disabled) return;
    create.disabled = true;
    createStatus.hidden = false;
    createStatus.textContent = 'Creating a local session…';
    try {
      const wantsRelay = new FormData(form).get('route') === 'relay';
      const response = await fetch('/api/sessions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        cache: 'no-store',
        credentials: 'omit',
        redirect: 'error',
        body: JSON.stringify({ relay: wantsRelay }),
      });
      if (!response.ok) throw new Error('The service rejected the creation request');
      const result: unknown = await response.json();
      if (!record(result) || typeof result.id !== 'string' || typeof result.hostKey !== 'string' ||
          typeof result.viewerKey !== 'string' || result.relay !== wantsRelay) throw new Error('Invalid session response');
      const hostUrl = new URL(`/#host=${result.id}.${result.hostKey}`, location.origin);
      const viewerUrl = new URL(`/#viewer=${result.id}.${result.viewerKey}`, location.origin);
      if (!invitationFrom(hostUrl) || !invitationFrom(viewerUrl)) throw new Error('Invalid invitation');
      host.show(hostUrl.href);
      viewer.show(viewerUrl.href);
      form.hidden = true;
      createStatus.hidden = true;
      title.textContent = wantsRelay ? 'Relay test session ready' : 'Direct session ready';
      const originNote = loopback ? ' These loopback links work only on this computer.' : '';
      instructions.textContent = `Open the host first, then the technician view. Each link can be used once and expires after two minutes.${originNote}`;
      links.hidden = false;
      inviteTimer = window.setTimeout(() => {
        clearLinks();
        instructions.textContent = 'The invitation window ended. Start another session to issue fresh links.';
      }, 120_000);
      instructions.tabIndex = -1;
      instructions.focus();
    } catch {
      create.disabled = false;
      createStatus.textContent = 'Could not create a session. Check that the local service is running and try again.';
    }
  });

}

function nativeStart(): void {
  app.innerHTML = `
    <section class="intro">
      <h1>Connect the Windows helper</h1>
      <p>Paste the one-use host link from the Frontera test workspace. You will review who is requesting access before your primary screen is shared.</p>
    </section>
    <section class="panel compact" aria-labelledby="native-title">
      <h2 id="native-title">Host invitation</h2>
      <form id="native-connect">
        <label class="manual-copy">Windows host link
          <input id="native-link" type="text" inputmode="url" autocomplete="off" autocapitalize="off" spellcheck="false" required>
        </label>
        <p class="muted" id="native-origin-note">Use the local test service’s loopback HTTP or private HTTPS address.</p>
        <button class="button primary" type="submit">Connect</button>
        <p id="native-error" class="notice" role="status" hidden></p>
      </form>
    </section>`;
  const link = element<HTMLInputElement>('native-link');
  link.setAttribute('aria-describedby', 'native-origin-note');
  element('native-connect').addEventListener('submit', event => {
    event.preventDefault();
    const invitation = nativeInvitation(link.value);
    link.value = '';
    if (invitation) openSession(invitation, 'native');
    else {
      const error = element('native-error');
      error.textContent = 'Paste a valid one-use Windows host link from the local test service.';
      error.hidden = false;
      link.focus();
    }
  });
  window.addEventListener('pagehide', () => { link.value = ''; }, { once: true });
}

function openSession(invitation: Invitation, mode: 'browser' | 'native' | 'paired' | 'paired-document' = 'browser', details?: PairingHandoff): void {
  const host = invitation.role === 'host';
  const native = mode === 'native';
  const paired = mode === 'paired';
  const inlineDocument = mode === 'paired-document';
  const privateSession = paired || inlineDocument;
  app.classList.toggle('paired-view', paired);
  app.classList.toggle('paired-document-host', inlineDocument);
  app.classList.toggle('viewer-session', !host);
  app.innerHTML = `
    <section class="intro">
      <h1 id="session-title" tabindex="-1">${host ? (native ? 'Share this Windows device' : 'Share the test document') : 'Technician view'}</h1>
      <p id="session-intro-detail">${host ? (native ? 'Approve access here and in the Windows helper to share your primary display.' :
        inlineDocument ? 'Keep this tab open. The laptop’s request appears here for you to approve.' : 'This browser shares only the simulated document shown below.') :
        paired ? 'Follow the instructions in Shared view.' : 'Request access and wait for the person at the device to accept.'}</p>
    </section>
    <div class="status-toolbar">
      <div class="status-strip" role="status" aria-atomic="true" id="session-status">
        <strong id="status-label">${privateSession ? 'Connecting to the private service' : 'Connecting to the local service'}</strong>
        <span id="status-detail">Checking the one-use invitation.</span>
        ${host ? '' : '<span id="expanded-context" hidden></span>'}
      </div>
      <div class="session-actions">
        ${host ? '' : `
          <button id="expand-view" class="button secondary" type="button" aria-expanded="false" aria-controls="video-stage" hidden>Expand view</button>
          <button id="fullscreen-view" class="button secondary" type="button" hidden>Full screen</button>
          <div id="zoom-controls" class="zoom-controls" role="group" aria-label="Picture zoom" hidden>
            <button id="zoom-out" class="button secondary" type="button" aria-label="Zoom out">−</button>
            <button id="fit-view" class="button secondary" type="button">Fit</button>
            <button id="zoom-in" class="button secondary" type="button" aria-label="Zoom in">+</button>
            <output id="zoom-level" aria-label="Zoom level">100%</output>
          </div>`}
        <button id="stop-session" class="button danger" type="button">Stop session</button>
        ${privateSession ? `<a id="new-pairing" class="button secondary" href="/" hidden>${inlineDocument ? 'Start another session' : 'Enter a new code'}</a>` : ''}
      </div>
      ${host ? '' : '<p id="fullscreen-notice" class="viewer-notice" role="status" hidden></p>'}
    </div>
    <div class="work-grid session-grid">
      <aside class="panel lab-panel session-facts" aria-labelledby="participant-title">
        <h2 id="participant-title">Test participants</h2>
        <p>Test names only.</p>
        <dl class="facts">
          <div><dt>Technician</dt><dd id="technician">Verifying</dd></div>
          <div><dt>Business</dt><dd id="business">Verifying</dd></div>
          <div><dt>Device</dt><dd id="device">Verifying</dd></div>
          <div><dt>Signaling service</dt><dd id="signal-origin" class="address"></dd></div>
        </dl>
      </aside>
      <div class="workspace">
        ${host ? `
          <section id="consent-card" class="panel consent" aria-labelledby="consent-title" hidden>
            <h2 id="consent-title">Incoming access request</h2>
            <p id="consent-identity"></p>
            <dl class="disclosure">
              <div><dt>Shared view</dt><dd>${native ? 'The primary Windows display and everything visible on it.' : 'One simulated document on this page.'}</dd></div>
              <div><dt>Capabilities</dt><dd>View, click, type, and scroll ${native ? 'on the shared display' : 'inside the test document'}.</dd></div>
            </dl>
            <div class="actions">
              <button id="accept" class="button primary" type="button">Accept access</button>
              <button id="decline" class="button secondary" type="button">Decline</button>
            </div>
          </section>
          ${inlineDocument ? pairingHandoffMarkup : ''}
          ${native ? '' : `<section class="panel media-panel" aria-labelledby="document-title">
            <div class="media-heading"><h2 id="document-title">Test document</h2><span class="muted">Synthetic content</span></div>
            <canvas id="test-document" class="document" aria-label="Simulated attended-session test document"></canvas>
            <p class="media-note" id="document-activity" role="status">Waiting for an approved request.</p>
          </section>`}
        ` : `
          <section class="panel media-panel" aria-labelledby="view-title">
            <div class="media-heading"><h2 id="view-title">Shared view</h2><button id="request" class="button primary" type="button" disabled>Request access</button></div>
            <div id="video-stage" class="video-stage" role="region" aria-label="Picture viewport">
              <div id="video-placeholder" class="empty-video">${paired ?
                'Waiting for the desktop to connect. Keep this tab open and check the test document tab or Windows helper on the desktop.' :
                'The shared view appears after approval.'}</div>
              <video id="remote-video" class="remote-video" autoplay muted playsinline aria-label="Shared view from the device" aria-describedby="session-intro-detail" tabindex="-1" hidden></video>
            </div>
          </section>`}
        <section class="panel diagnostics" aria-labelledby="diagnostic-title">
          <h2 id="diagnostic-title">Connection details</h2>
          <dl class="stats">
            <div><dt>Media route</dt><dd id="connection-route">Awaiting connection</dd></div>
            <div><dt>Picture</dt><dd id="connection-picture">Awaiting video</dd></div>
            <div><dt>Timing</dt><dd id="connection-timing">Awaiting measurements</dd></div>
          </dl>
        </section>
      </div>
    </div>`;

  element('signal-origin').textContent = invitation.origin;
  if (privateSession) element('session-title').focus();
  const stop = element<HTMLButtonElement>('stop-session');
  const status = element('session-status');
  const label = element('status-label');
  const detail = element('status-detail');
  const introduction = element('session-intro-detail');
  const consent = host ? element('consent-card') : undefined;
  const request = host ? undefined : element<HTMLButtonElement>('request');
  const video = host ? undefined : element<HTMLVideoElement>('remote-video');
  const placeholder = host ? undefined : element('video-placeholder');
  let session: PeerSession;
  let releaseInput: (() => void) | undefined;
  const testContext = video ? element('expanded-context') : undefined;
  const display = video && testContext ? bindViewerDisplay(app, element('video-stage'), video, {
    expand: element<HTMLButtonElement>('expand-view'),
    fullscreen: element<HTMLButtonElement>('fullscreen-view'),
    context: testContext,
    notice: element('fullscreen-notice'),
    zoomControls: element('zoom-controls'),
    zoomOut: element<HTMLButtonElement>('zoom-out'),
    fit: element<HTMLButtonElement>('fit-view'),
    zoomIn: element<HTMLButtonElement>('zoom-in'),
    zoomLevel: element('zoom-level'),
  }, () => releaseInput?.()) : undefined;
  const handoff = inlineDocument ? bindPairingHandoff(() => session.stop('The invitation expired before the laptop joined.')) : undefined;
  const view: SessionView = {
    joined(identity) {
      element('technician').textContent = identity.technician;
      element('business').textContent = identity.business;
      element('device').textContent = identity.device;
      if (testContext) testContext.textContent = `${identity.business} · ${identity.device} · Test names only`;
      element('connection-route').textContent = identity.relay ? 'Relay requested' : 'Direct requested';
      if (host) element('consent-identity').textContent = `${identity.technician} from ${identity.business} is requesting access to ${identity.device}.`;
      if (inlineDocument) view.progress('Desktop connected', 'Use the address and one-time code below to connect the laptop.');
      else if (paired) view.progress('Waiting for the desktop to connect', 'Keep the laptop and desktop sessions open.');
      else view.progress(host ? 'Waiting for the technician' : 'Waiting for the shared device', 'The participant invitation was verified.');
    },
    progress(title, description) {
      label.textContent = title;
      detail.textContent = description;
      if (title === 'Sharing is active') introduction.textContent = native ? 'Your primary display is being shared.' : 'The simulated document is being shared.';
      if (host && !native && title === 'Sharing is active') {
        const activity = element('document-activity');
        if (activity.textContent?.startsWith('Access accepted')) activity.textContent = 'Test document is being shared.';
      }
    },
    ready() {
      handoff?.clear();
      if (request) request.disabled = false;
      if (inlineDocument) {
        view.progress('Waiting for an access request', 'On the laptop, select Request access. The request will appear in this tab.');
        return;
      }
      if (paired && placeholder) {
        placeholder.textContent = 'Select Request access. The desktop will then show Accept access and Decline.';
        view.progress('Desktop is ready', 'Select Request access to ask the person at the desktop.');
        return;
      }
      view.progress(host ? 'Waiting for an access request' : 'Shared device is ready',
        host ? 'You can review the request as soon as it arrives.' : 'Select Request access to ask the person at the device.');
    },
    requestPhase(phase) {
      if (!paired || !placeholder) return;
      if (phase === 'sending') placeholder.textContent = 'Preparing the access request…';
      else if (phase === 'sent') placeholder.textContent = 'Request sent. On the desktop, choose Accept access or Decline.';
      else placeholder.textContent = 'The desktop accepted. Waiting for the verified shared view.';
    },
    consent() {
      if (consent) consent.hidden = false;
      view.progress('Your approval is needed', 'Review the requesting technician and shared view.');
      if (inlineDocument) consent?.scrollIntoView({ block: 'nearest' });
    },
    inputs(enabled) {
      if (!display) return;
      display.verify(enabled);
      if (enabled) {
        introduction.textContent = 'Focus the shared view to click, type, or scroll. Press Escape to release controls.';
        if (paired && placeholder) placeholder.hidden = true;
      }
    },
    video(stream) {
      if (!video || !placeholder) return;
      video.srcObject = stream;
      video.hidden = !stream;
      if (!paired || !stream) placeholder.hidden = !!stream;
      display?.watch(stream, () => session.presentedFrame());
      if (stream) {
        void video.play().catch(() => { /* The picture timeout will report a playback failure. */ });
      }
    },
    stats(route, frame, transport) {
      element('connection-route').textContent = route;
      element('connection-picture').textContent = frame;
      element('connection-timing').textContent = transport;
    },
    stopped(title, description) {
      handoff?.clear();
      if (consent) consent.hidden = true;
      if (request) request.hidden = true;
      if (placeholder) placeholder.textContent = paired ? 'The shared view closed. Ask the desktop operator for a fresh code to join again.' : 'The shared view closed.';
      stop.hidden = true;
      const closing = title === 'Stopping session';
      if (privateSession) element('new-pairing').hidden = closing;
      introduction.textContent = closing ? 'This connection is closing.' :
        inlineDocument ? 'Create another private session for a new laptop code.' :
          paired ? 'Ask for a fresh code to join another session.' : 'Use a fresh invitation for another session.';
      status.classList.add('ended');
      view.progress(title, description);
    },
  };

  try {
    const surface = native && bridge ? new NativeSurface(bridge, message => session.stop(message)) : host
      ? new SyntheticSurface(element<HTMLCanvasElement>('test-document'), element('document-activity')) : undefined;
    session = new PeerSession(invitation, view, surface);
    if (details) handoff?.show(details);
    details = undefined;
  } catch {
    view.stopped('Session unavailable', 'This browser could not start an attended session.');
    return;
  }

  stop.addEventListener('click', () => session.stop());
  request?.addEventListener('click', () => {
    request.hidden = true;
    if (!paired) introduction.textContent = 'Waiting for the shared device to approve access.';
    stop.focus();
    void session.request();
  });
  if (video && display) releaseInput = bindViewerInput(video, input => {
    if (input.type !== 'release' && !display.canInteract()) return false;
    return session.sendInput(input);
  });
  if (consent) {
    element('accept').addEventListener('click', () => {
      consent.hidden = true;
      if (!native) element('document-activity').textContent = 'Access accepted. Preparing the test document.';
      stop.focus();
      void session.accept();
    });
    element('decline').addEventListener('click', () => session.decline());
  }
}

function invalidInvitation(): void {
  app.innerHTML = `
    <section class="intro">
      <h1>Invitation unavailable</h1>
      <p>Open a fresh one-use link from a Frontera test workspace.</p>
    </section>
    <a class="button primary" href="/">Open the test workspace</a>`;
}

function workspaceUnavailable(): void {
  const laptop = pairedViewerOrigin(location.origin);
  app.innerHTML = `
    <section class="intro">
      <h1>Session access unavailable</h1>
      <p role="status">${laptop ? 'Connect this laptop to Tailscale and check the private address from the operator.' : 'Check that the local Frontera service is running at this address.'}</p>
    </section>
    <button id="retry-workspace" class="button primary" type="button">Retry</button>`;
  element('retry-workspace').addEventListener('click', () => { void loadWorkspace(); });
}

async function loadWorkspace(): Promise<void> {
  app.innerHTML = `
    <section class="intro">
      <h1>Connecting to Frontera</h1>
      <p role="status">Checking session access…</p>
    </section>`;
  const controller = new AbortController();
  const leave = () => { controller.abort(); workspaceUnavailable(); };
  window.addEventListener('pagehide', leave, { once: true });
  try {
    const response = await fetch('/api/capabilities', { cache: 'no-store', credentials: 'omit', redirect: 'error', signal: controller.signal });
    if (!response.ok) throw new Error('Capabilities request failed.');
    const capability = readCapabilities(await response.json());
    if (controller.signal.aborted) return;
    if (capability?.pairing === 'standalone') operator(capability.relay);
    else if (capability?.pairing === 'operator' && pairedOperatorOrigin(location.origin)) {
      pairedOperator(app, capability.viewerOrigin, (invitation, handoff) => openSession(invitation, 'paired-document', handoff));
    }
    else if (capability?.pairing === 'viewer' && pairedViewerOrigin(location.origin)) pairedViewer(app, invitation => openSession(invitation, 'paired'));
    else workspaceUnavailable();
  } catch {
    if (!controller.signal.aborted) workspaceUnavailable();
  } finally {
    window.removeEventListener('pagehide', leave);
  }
}

function start(): void {
  const address = new URL(location.href);
  if (address.href === managedNativePage) {
    if (bridge) startManagedNative(app, bridge);
    else managedNativeUnavailable(app);
    return;
  }
  if (reservedManagedPage(address)) {
    managedNativeUnavailable(app);
    return;
  }
  if (address.hash) history.replaceState(null, '', address.pathname);
  if (bridge) nativeStart();
  else if (address.hash) {
    const invitation = invitationFrom(address);
    if (invitation && (address.protocol === 'https:' || address.protocol === 'http:')) openSession(invitation);
    else invalidInvitation();
  } else if (address.origin === 'https://frontera-host.invalid') invalidInvitation();
  else void loadWorkspace();
}

start();
