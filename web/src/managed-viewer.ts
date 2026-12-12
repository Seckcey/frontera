import { bindViewerDisplay } from './expanded-view';
import { bindViewerInput } from './input';
import { mountManaged } from './managed-ui';
import type { Invitation } from './protocol';
import { PeerSession, type ManagedSessionMode, type SessionView } from './session';

const viewerActions = `
  <div id="zoom-controls" class="fm-zoom" role="group" aria-label="Picture zoom" hidden>
    <button id="fit-view" type="button">Fit</button>
    <button id="zoom-out" type="button" aria-label="Zoom out">−</button>
    <output id="zoom-level" aria-label="Zoom level">100%</output>
    <button id="zoom-in" type="button" aria-label="Zoom in">+</button>
  </div>
  <button id="fullscreen-view" type="button" hidden>Full screen</button>`;

const viewerWorkspace = `
  <div id="video-stage" class="fm-stage" role="region" aria-label="Managed test picture">
    <p id="video-placeholder">Waiting for the verified test picture.</p>
    <video id="remote-video" autoplay muted playsinline tabindex="-1" aria-label="Shared test document" hidden></video>
  </div>
  <p id="fullscreen-notice" class="fm-notice" role="status" hidden></p>`;

export function showManagedViewer(invitation: Invitation, computerName: string, onStop: () => void, mode: ManagedSessionMode): { stop(): void } {
  if (typeof onStop !== 'function') throw new Error('The managed session needs a stop handler.');
  const ui = mountManaged(computerName.trim() || 'Computer', viewerActions, viewerWorkspace);
  const { element } = ui;
  const video = element<HTMLVideoElement>('remote-video');
  const placeholder = element('video-placeholder');
  let session: PeerSession | undefined;
  let releaseInput: (() => void) | undefined;
  let display: ReturnType<typeof bindViewerDisplay> | undefined;
  let stopNotified = false;

  const view: SessionView = {
    joined: ui.joined,
    progress(label, detail) {
      if (label === 'Preparing access request' || label === 'Waiting for approval') {
        ui.progress('Connecting', 'Opening the test document.');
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
    }, () => releaseInput?.());
    releaseInput = bindViewerInput(video, input => {
      if (input.type !== 'release' && !display?.canInteract()) return false;
      return session?.sendInput(input) === true;
    }, ui.signal);
    session = new PeerSession(invitation, view, undefined, mode);
    ui.stop.addEventListener('click', () => session?.stop(), { signal: ui.signal });
  } catch {
    view.stopped('Session unavailable', 'This browser could not open the managed test session.');
  }

  const closedByPortal = typeof mode === 'object' && mode.kind === 'assigned' ? 'The portal closed this session.' : 'Milepost closed this session.';
  return { stop: () => session?.stop(closedByPortal) };
}
