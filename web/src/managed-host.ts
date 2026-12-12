import { managedInvitation, mountManaged } from './managed-ui';
import { PeerSession, type SessionView } from './session';
import { SyntheticSurface } from './surfaces';

const hostWorkspace = `
  <div class="fm-stage">
    <canvas id="test-document" aria-label="Synthetic test document"></canvas>
  </div>
  <p id="document-activity" class="fm-notice" role="status">Waiting for the viewer.</p>`;

export function startManagedTestHost(credentials: unknown): { stop(): void } {
  if (location.pathname !== '/frontera/lab-host') throw new Error('The synthetic host needs its lab page.');
  const invitation = managedInvitation(credentials, 'host');
  const ui = mountManaged('Frontera test host', '', hostWorkspace);
  const activity = ui.element('document-activity');
  let session: PeerSession | undefined;
  const view: SessionView = {
    joined: ui.joined,
    progress(label, detail) {
      ui.progress(label, detail);
      if (label === 'Sharing is active' && activity.textContent === 'Preparing the test document.') {
        activity.textContent = 'Test document is being shared.';
      }
    },
    ready() { ui.progress('Connecting', 'Waiting for the managed viewer.'); },
    consent() {
      activity.textContent = 'Preparing the test document.';
      void session?.accept();
    },
    inputs() {},
    video() {},
    stats() {},
    stopped(label, detail) {
      ui.progress(label, detail);
      ui.restore();
    },
  };

  try {
    const synthetic = new SyntheticSurface(ui.element<HTMLCanvasElement>('test-document'), activity, true);
    session = new PeerSession(invitation, view, synthetic, 'managed-test');
    ui.stop.addEventListener('click', () => session?.stop(), { signal: ui.signal });
  } catch {
    view.stopped('Session unavailable', 'This browser could not open the synthetic test host.');
  }

  return { stop: () => session?.stop() };
}
