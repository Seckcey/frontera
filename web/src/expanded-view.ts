type DisplayControls = {
  expand?: HTMLButtonElement;
  fullscreen: HTMLButtonElement;
  context?: HTMLElement;
  notice: HTMLElement;
  zoomControls: HTMLElement;
  zoomOut: HTMLButtonElement;
  fit: HTMLButtonElement;
  zoomIn: HTMLButtonElement;
  zoomLevel: HTMLElement;
};

const fitZoom = 100;
const minZoom = 50;
const maxZoom = 300;
const zoomStep = 25;

export function bindViewerDisplay(app: HTMLElement, stage: HTMLElement, video: HTMLVideoElement, controls: DisplayControls, releaseInput: () => void) {
  let verified = false;
  let picture = false;
  let trackListeners: AbortController | undefined;
  let frameRequest: number | undefined;
  let fullscreen = false;
  let entering: { cancelled: boolean } | undefined;
  let exiting = false;
  let exitForLoss = false;
  let zoom = fitZoom;
  const listeners = new AbortController();
  const events = { signal: listeners.signal };

  function canInteract(): boolean {
    return verified && picture && !exitForLoss;
  }

  function showNotice(message = ''): void {
    controls.notice.textContent = message;
    controls.notice.hidden = !message;
  }

  function sizePicture(): void {
    if (!canInteract() || !video.videoWidth || !video.videoHeight) return;
    // Fit against the whole stage so the appearance of scrollbars cannot change the zoom scale.
    const bounds = stage.getBoundingClientRect();
    const scale = Math.min(bounds.width / video.videoWidth, bounds.height / video.videoHeight) * zoom / fitZoom;
    if (!scale) return;
    const width = `${video.videoWidth * scale}px`;
    const height = `${video.videoHeight * scale}px`;
    if (stage.style.getPropertyValue('--picture-width') === width && stage.style.getPropertyValue('--picture-height') === height) return;

    const centerX = (stage.scrollLeft + stage.clientWidth / 2) / stage.scrollWidth;
    const centerY = (stage.scrollTop + stage.clientHeight / 2) / stage.scrollHeight;
    stage.style.setProperty('--picture-width', width);
    stage.style.setProperty('--picture-height', height);
    stage.scrollLeft = zoom > fitZoom ? centerX * stage.scrollWidth - stage.clientWidth / 2 : 0;
    stage.scrollTop = zoom > fitZoom ? centerY * stage.scrollHeight - stage.clientHeight / 2 : 0;
  }

  function render(): void {
    const interactive = canInteract();
    const expanded = app.classList.contains('view-expanded');
    const zoomed = interactive && zoom > fitZoom;
    video.tabIndex = interactive ? 0 : -1;
    video.inert = !interactive;
    if (controls.expand) {
      controls.expand.hidden = !interactive || fullscreen;
      controls.expand.disabled = entering !== undefined;
      controls.expand.textContent = expanded ? 'Restore view' : 'Expand view';
      controls.expand.setAttribute('aria-expanded', String(expanded));
    }
    controls.fullscreen.hidden = !interactive;
    controls.fullscreen.textContent = fullscreen ? 'Exit full screen' : 'Full screen';
    controls.fullscreen.setAttribute('aria-disabled', String(exiting || !fullscreen && entering !== undefined));
    if (controls.context) controls.context.hidden = !expanded && !fullscreen;
    controls.zoomControls.hidden = !interactive;
    controls.zoomOut.disabled = zoom === minZoom;
    controls.zoomIn.disabled = zoom === maxZoom;
    controls.zoomLevel.textContent = `${zoom}%`;
    stage.tabIndex = zoomed ? 0 : -1;
    stage.classList.toggle('video-zoomed', zoomed);
    if (!interactive) {
      stage.style.removeProperty('--picture-width');
      stage.style.removeProperty('--picture-height');
    }
    sizePicture();
  }

  function syncFullscreen(cancelledEntry = false): void {
    const active = document.fullscreenElement === app;
    const changed = active !== fullscreen;
    fullscreen = active;
    if (!active) exitForLoss = false;
    else if (cancelledEntry || entering?.cancelled || !verified || !picture) exitForLoss = true;
    if (changed) {
      showNotice();
      releaseInput();
    }
    render();
  }

  function reconcileFullscreen(cancelledEntry = false): void {
    syncFullscreen(cancelledEntry);
    if (exitForLoss) void leaveFullscreen();
  }

  async function leaveFullscreen(): Promise<void> {
    if (exiting || document.fullscreenElement !== app) return;
    exiting = true;
    releaseInput();
    showNotice();
    render();
    try {
      await document.exitFullscreen();
    } catch {
      if (document.fullscreenElement === app) showNotice('Press Escape to exit full screen.');
    } finally {
      exiting = false;
      syncFullscreen();
    }
  }

  async function enterFullscreen(): Promise<void> {
    if (entering || exiting || !canInteract()) return;
    const attempt = { cancelled: false };
    entering = attempt;
    releaseInput();
    showNotice();
    render();
    try {
      if (attempt.cancelled) return;
      if (!document.fullscreenEnabled || typeof app.requestFullscreen !== 'function' || typeof document.exitFullscreen !== 'function') {
        throw new Error('Native full screen is unavailable.');
      }
      await app.requestFullscreen();
    } catch {
      if (!attempt.cancelled && canInteract() && document.fullscreenElement !== app) {
        if (controls.expand) {
          app.classList.add('view-expanded');
          showNotice('Full screen is unavailable. The shared view is expanded in this tab.');
        } else showNotice('Full screen is unavailable in this browser.');
      }
    } finally {
      entering = undefined;
      reconcileFullscreen(attempt.cancelled);
    }
  }

  function updateAccess(): void {
    if (!verified || !picture) {
      // A browser request may still succeed after a stop or a later frame restores access.
      if (entering) entering.cancelled = true;
      app.classList.remove('view-expanded');
      if (!exitForLoss) showNotice();
      releaseInput();
    }
    reconcileFullscreen();
  }

  function losePicture(): void {
    if (frameRequest !== undefined) video.cancelVideoFrameCallback(frameRequest);
    frameRequest = undefined;
    picture = false;
    updateAccess();
  }

  function setZoom(value: number): void {
    if (!canInteract()) return;
    zoom = Math.max(minZoom, Math.min(maxZoom, value));
    render();
  }

  controls.expand?.addEventListener('click', () => {
    if (!canInteract() || fullscreen || entering) return;
    releaseInput();
    showNotice();
    app.classList.toggle('view-expanded');
    render();
  }, events);
  controls.fullscreen.addEventListener('click', () => {
    if (!canInteract()) return;
    if (document.fullscreenElement === app) void leaveFullscreen();
    else void enterFullscreen();
  }, events);
  controls.zoomOut.addEventListener('click', () => setZoom(zoom - zoomStep), events);
  controls.fit.addEventListener('click', () => setZoom(fitZoom), events);
  controls.zoomIn.addEventListener('click', () => setZoom(zoom + zoomStep), events);
  stage.addEventListener('scroll', releaseInput, events);
  document.addEventListener('fullscreenchange', () => reconcileFullscreen(), events);
  const resize = new ResizeObserver(sizePicture);
  resize.observe(stage, { box: 'border-box' });
  video.addEventListener('resize', sizePicture, events);
  video.addEventListener('ended', losePicture, events);
  video.addEventListener('error', losePicture, events);
  updateAccess();

  return {
    dispose() {
      listeners.abort();
      resize.disconnect();
      trackListeners?.abort();
      verified = false;
      losePicture();
    },
    canInteract,
    verify(enabled: boolean) {
      verified = enabled;
      updateAccess();
    },
    watch(stream: MediaStream | null, presented: () => boolean) {
      trackListeners?.abort();
      losePicture();
      const track = stream?.getVideoTracks()[0];
      if (!track) return;
      trackListeners = new AbortController();
      const options = { signal: trackListeners.signal };
      const watchFrame = () => {
        if (frameRequest !== undefined) video.cancelVideoFrameCallback(frameRequest);
        frameRequest = video.requestVideoFrameCallback(() => {
          frameRequest = undefined;
          if (video.srcObject !== stream || track.muted || track.readyState !== 'live' || video.error) return;
          picture = true;
          verified = presented();
          updateAccess();
        });
      };
      track.addEventListener('mute', losePicture, options);
      track.addEventListener('unmute', watchFrame, options);
      track.addEventListener('ended', losePicture, options);
      watchFrame();
    },
  };
}
