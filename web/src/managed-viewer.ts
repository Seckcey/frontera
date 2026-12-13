import { bindViewerDisplay } from './expanded-view';
import { bindViewerInput } from './input';
import { mountManaged } from './managed-ui';
import { isManagedRelayIPv4, type Invitation } from './protocol';
import { PeerSession, type ManagedSessionMode, type SessionView } from './session';

const viewerActions = (privateViewer: boolean) => `
  ${privateViewer ? '<button id="fullscreen-controls" type="button" aria-expanded="false" aria-controls="managed-context managed-status zoom-controls" hidden>Controls</button>' : ''}
  <div id="zoom-controls" class="fm-zoom" role="group" aria-label="Picture zoom" hidden>
    <button id="fit-view" type="button">Fit</button>
    ${privateViewer ? '<button id="fill-view" type="button" hidden>Fill</button>' : ''}
    <button id="zoom-out" type="button" aria-label="Zoom out">−</button>
    <output id="zoom-level" aria-label="Zoom level">100%</output>
    <button id="zoom-in" type="button" aria-label="Zoom in">+</button>
    ${privateViewer ? '<button id="move-controls" type="button" hidden>Move to bottom</button>' : ''}
  </div>
  <button id="fullscreen-view" type="button" hidden>Full screen</button>`;

const viewerWorkspace = (privateRelay: boolean) => `
  <div id="video-stage" class="fm-stage" role="region" aria-label="${privateRelay ? 'Remote screen' : 'Managed test picture'}">
    <p id="video-placeholder">${privateRelay ? 'Waiting for the computer’s screen.' : 'Waiting for the verified test picture.'}</p>
    <video id="remote-video" autoplay muted playsinline tabindex="-1" aria-label="${privateRelay ? 'Shared computer screen' : 'Shared test document'}" hidden></video>
  </div>
  <p id="fullscreen-notice" class="fm-notice" role="status" hidden></p>`;

export function showManagedViewer(invitation: Invitation, computerName: string, onStop: () => void, mode: ManagedSessionMode): { stop(): void } {
  if (typeof onStop !== 'function') throw new Error('The managed session needs a stop handler.');
  const privateTitle = typeof mode === 'object' && mode.trustedIPv4 !== undefined &&
      mode.trustedIPv4 !== '127.0.0.1' && isManagedRelayIPv4(mode.trustedIPv4)
    ? (mode.kind === 'assigned' ? 'Work from home' : 'Remote support')
    : undefined;
  const ui = mountManaged(computerName.trim() || 'Computer', viewerActions(!!privateTitle), viewerWorkspace(!!privateTitle), privateTitle);
  const { element } = ui;
  const video = element<HTMLVideoElement>('remote-video');
  const placeholder = element('video-placeholder');
  let session: PeerSession | undefined;
  let releaseInput: (() => void) | undefined;
  let display: ReturnType<typeof bindViewerDisplay> | undefined;
  let stopNotified = false;

  const view: SessionView = {
    joined(identity) {
      ui.joined(identity);
      if (privateTitle) ui.progress('Connecting', 'Waiting for the selected computer.');
    },
    progress(label, detail) {
      if (label === 'Preparing access request' || label === 'Waiting for approval') {
        ui.progress('Connecting', privateTitle ? 'Opening the connection to the selected computer.' : 'Opening the test document.');
      } else if (privateTitle && label === 'Connected to the shared device') {
        ui.progress('Connected', '');
      } else ui.progress(label, detail);
    },
    ready() { void session?.request(); },
    consent() {},
    inputs(enabled) {
      display?.verify(enabled);
      if (enabled) placeholder.hidden = true;
    },
    video(stream) {
      video.srcObject = stream;
      video.hidden = !stream;
      placeholder.hidden = false;
      display?.watch(stream, () => session?.presentedFrame() === true);
      if (stream) void video.play().catch(() => { /* PeerSession reports the picture timeout. */ });
    },
    stats() {},
    stopped(label, detail) {
      if (privateTitle) {
        detail = detail.replace(/^The selected network route did not match the requested test\./, 'The connection did not use the configured relay.')
          .replace(/^The person at the device declined this request\./, 'The shared device declined the connection.')
          .replace(/^The technician /, 'The viewer ')
          .replace(/Waiting for the shared device’s receipt\.$/, 'Waiting for the computer to confirm the session ended.')
          .replace(/The shared device confirmed its shutdown\.$/, 'The computer confirmed the session ended.')
          .replace(/A shutdown receipt was unavailable\.$/, 'The computer did not confirm the session ended.');
      }
      ui.progress(label, detail);
      if (!stopNotified) {
        stopNotified = true;
        try { void Promise.resolve(onStop()).catch(() => {}); } catch { /* Local shutdown still completes. */ }
        display?.dispose();
        display = undefined;
        ui.restore();
      }
    },
  };

  try {
    display = bindViewerDisplay(ui.root, element('video-stage'), video, {
      fullscreen: element<HTMLButtonElement>('fullscreen-view'),
      notice: element('fullscreen-notice'),
      zoomControls: element('zoom-controls'),
      zoomOut: element<HTMLButtonElement>('zoom-out'),
      fit: element<HTMLButtonElement>('fit-view'),
      zoomIn: element<HTMLButtonElement>('zoom-in'),
      zoomLevel: element('zoom-level'),
      fullscreenTools: privateTitle ? {
        toolbar: element('managed-toolbar'),
        disclosure: element<HTMLButtonElement>('fullscreen-controls'),
        fill: element<HTMLButtonElement>('fill-view'),
        dock: element<HTMLButtonElement>('move-controls'),
        stop: ui.stop,
      } : undefined,
    }, () => releaseInput?.());
    releaseInput = bindViewerInput(video, input => {
      if (input.type !== 'release' && !display?.canInteract()) return false;
      return session?.sendInput(input) === true;
    }, ui.signal, () => display?.fillsStage() === true);
    session = new PeerSession(invitation, view, undefined, mode);
    ui.stop.addEventListener('click', () => session?.stop(), { signal: ui.signal });
  } catch {
    view.stopped('Session unavailable', privateTitle ? 'This browser could not open the session.' : 'This browser could not open the managed test session.');
  }

  const closedByPortal = typeof mode === 'object' && mode.kind === 'assigned' ? 'The portal closed this session.' : 'Milepost closed this session.';
  return { stop: () => session?.stop(closedByPortal) };
}
