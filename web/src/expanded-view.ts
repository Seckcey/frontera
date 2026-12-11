export function bindExpandedView(app: HTMLElement, video: HTMLVideoElement, toggle: HTMLButtonElement, context: HTMLElement) {
  let verified = false;
  let picture = false;
  let trackListeners: AbortController | undefined;
  let frameRequest: number | undefined;
  const pointers = new Set<number>();

  function canInteract(): boolean {
    return verified && picture;
  }

  function layout(expanded: boolean): void {
    app.classList.toggle('view-expanded', expanded);
    toggle.textContent = expanded ? 'Restore view' : 'Expand view';
    toggle.setAttribute('aria-expanded', String(expanded));
    context.hidden = !expanded;
  }

  function update(): void {
    const interactive = canInteract();
    if (!interactive) {
      video.blur();
      layout(false);
    }
    video.tabIndex = interactive ? 0 : -1;
    video.inert = !interactive;
    toggle.hidden = !interactive;
  }

  function losePicture(): void {
    if (frameRequest !== undefined) video.cancelVideoFrameCallback(frameRequest);
    frameRequest = undefined;
    picture = false;
    update();
  }

  toggle.addEventListener('click', () => {
    if (canInteract()) layout(!app.classList.contains('view-expanded'));
  });
  video.addEventListener('pointerdown', event => pointers.add(event.pointerId));
  for (const eventType of ['pointerup', 'pointercancel', 'lostpointercapture'] as const) {
    video.addEventListener(eventType, event => pointers.delete(event.pointerId));
  }
  video.addEventListener('blur', () => {
    for (const pointer of pointers) {
      if (video.hasPointerCapture(pointer)) video.releasePointerCapture(pointer);
    }
    pointers.clear();
  });
  video.addEventListener('ended', losePicture);
  video.addEventListener('error', losePicture);
  update();

  return {
    canInteract,
    verify(enabled: boolean) {
      verified = enabled;
      update();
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
          update();
        });
      };
      track.addEventListener('mute', losePicture, options);
      track.addEventListener('unmute', watchFrame, options);
      track.addEventListener('ended', losePicture, options);
      watchFrame();
    },
  };
}
