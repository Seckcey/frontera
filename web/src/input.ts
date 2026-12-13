import { messageFrom } from './protocol';

export type RemoteInput =
  | { type: 'move'; x: number; y: number }
  | { type: 'button'; button: number; down: boolean }
  | { type: 'key'; key: string; vk: number; down: boolean }
  | { type: 'wheel'; delta: number }
  | { type: 'release' };

function integer(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
}

export function typingKey(vk: number): boolean {
  return [8, 13, 16, 32, 35, 36, 37, 38, 39, 40, 46, 186, 187, 188, 189, 190, 191, 192, 219, 220, 221, 222].includes(vk) ||
    integer(vk, 48, 57) || integer(vk, 65, 90) || integer(vk, 96, 111);
}

export function parseInput(text: unknown): RemoteInput | undefined {
  if (typeof text !== 'string' || text.length > 192) return;
  const message = messageFrom(text);
  if (!message) return;
  const { type, x, y, button, down, key, vk, delta } = message;
  if (type === 'move' && integer(x, 0, 65535) && integer(y, 0, 65535)) return { type, x, y };
  if (type === 'button' && integer(button, 0, 2) && typeof down === 'boolean') return { type, button, down };
  if (type === 'key' && typeof key === 'string' && key.length > 0 && key.length <= 12 &&
      integer(vk, 1, 254) && typingKey(vk) && typeof down === 'boolean') return { type, key, vk, down };
  if (type === 'wheel' && integer(delta, -480, 480) && delta !== 0 && delta % 120 === 0) return { type, delta };
  if (type === 'release') return { type };
}

export function nativeCommand(input: RemoteInput): string {
  switch (input.type) {
    case 'move': return `move ${input.x} ${input.y}`;
    case 'button': return `button ${input.button} ${Number(input.down)}`;
    case 'key': return `key ${input.vk} ${Number(input.down)}`;
    case 'wheel': return `wheel ${input.delta}`;
    case 'release': return 'release';
  }
}

export function bindViewerInput(video: HTMLVideoElement, send: (input: RemoteInput) => boolean, signal?: AbortSignal, fillsStage?: () => boolean): () => void {
  const keys = new Map<number, string>();
  const buttons = new Set<number>();
  const pointers = new Set<number>();
  let lastMove = 0;

  const release = () => {
    const held = keys.size > 0 || buttons.size > 0;
    keys.clear();
    buttons.clear();
    for (const pointer of pointers) {
      if (video.hasPointerCapture(pointer)) video.releasePointerCapture(pointer);
    }
    pointers.clear();
    if (held) send({ type: 'release' });
  };

  const releaseFocus = () => {
    video.blur();
    release();
  };

  const move = (event: PointerEvent) => {
    // Capture still targets the video when its zoomed picture is clipped or covered by the toolbar.
    if (pointers.has(event.pointerId) && document.elementFromPoint(event.clientX, event.clientY) !== video) return false;
    const bounds = video.getBoundingClientRect();
    if (!bounds.width || !bounds.height || !video.videoWidth || !video.videoHeight) return false;
    const fill = fillsStage?.() === true;
    const scale = Math.min(bounds.width / video.videoWidth, bounds.height / video.videoHeight);
    const shownWidth = fill ? bounds.width : video.videoWidth * scale;
    const shownHeight = fill ? bounds.height : video.videoHeight * scale;
    const left = bounds.left + (bounds.width - shownWidth) / 2;
    const top = bounds.top + (bounds.height - shownHeight) / 2;
    const x = (event.clientX - left) / shownWidth;
    const y = (event.clientY - top) / shownHeight;
    if (x < 0 || x > 1 || y < 0 || y > 1) return false;
    return send({ type: 'move', x: Math.round(x * 65535), y: Math.round(y * 65535) });
  };

  video.addEventListener('pointermove', event => {
    if (document.activeElement !== video || performance.now() - lastMove < 24) return;
    lastMove = performance.now();
    move(event);
  });
  video.addEventListener('pointerdown', event => {
    if (event.button < 0 || event.button > 2) return;
    video.focus({ preventScroll: true });
    if (move(event) && send({ type: 'button', button: event.button, down: true })) {
      buttons.add(event.button);
      try {
        video.setPointerCapture(event.pointerId);
        pointers.add(event.pointerId);
      } catch {
        release();
      }
      event.preventDefault();
    }
  });
  video.addEventListener('pointerup', event => {
    if (!buttons.delete(event.button)) return;
    move(event);
    send({ type: 'button', button: event.button, down: false });
    event.preventDefault();
  });
  video.addEventListener('pointercancel', release);
  video.addEventListener('lostpointercapture', event => {
    pointers.delete(event.pointerId);
    if (buttons.size) release();
  });
  video.addEventListener('contextmenu', event => event.preventDefault());
  video.addEventListener('wheel', event => {
    if (document.activeElement !== video || !event.deltaY) return;
    const notches = Math.min(4, Math.max(1, Math.round(Math.abs(event.deltaY) / 120)));
    if (send({ type: 'wheel', delta: -Math.sign(event.deltaY) * notches * 120 })) event.preventDefault();
  }, { passive: false });

  video.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      releaseFocus();
      return;
    }
    if (event.altKey || event.ctrlKey || event.metaKey || event.isComposing || !typingKey(event.keyCode)) return;
    if (send({ type: 'key', key: event.key, vk: event.keyCode, down: true })) {
      keys.set(event.keyCode, event.key);
      event.preventDefault();
    }
  });
  video.addEventListener('keyup', event => {
    const key = keys.get(event.keyCode);
    if (key === undefined) return;
    keys.delete(event.keyCode);
    send({ type: 'key', key, vk: event.keyCode, down: false });
    event.preventDefault();
  });
  video.addEventListener('blur', release);
  window.addEventListener('blur', release, { signal });
  document.addEventListener('visibilitychange', () => { if (document.hidden) release(); }, { signal });
  return releaseFocus;
}
