import { typingKey, type RemoteInput } from './input';

export interface CanvasRect {
  readonly left: number;
  readonly top: number;
  readonly width: number;
  readonly height: number;
}

export type ImpossibleKey = 'escape' | 'shortcut' | 'other';

export interface StaffCanvasInputOptions {
  readonly canvas: HTMLCanvasElement;
  // `at` is when the technician did it, on the clock of performance.now(). Without it, now.
  readonly canSendInput: (at?: number) => boolean;
  readonly sendInput: (input: RemoteInput, at?: number) => boolean;
  readonly fillsStage: () => boolean;
  // Whether the pointer may be followed while no button is down. Without it, always.
  readonly followsPointer?: () => boolean;
  // A key that was already down when the keyboard came here, or when it was let go, is not typed any more while it stays down.
  readonly onlyNewKeys?: boolean;
  // Control comes back by itself in a moment. Until then keys and the wheel do nothing here, so that the page does not scroll.
  readonly waits?: () => boolean;
  readonly onPausedInput?: () => void;
  readonly onTabStep?: (down: boolean, at: number) => boolean;
  // Somebody pressed a key that can never be sent. Nobody is told which one. Escape has already let go of the keyboard.
  readonly onImpossibleKey?: (why: ImpossibleKey) => void;
  readonly onInteractionStateChange?: (
    active: boolean,
    reason: 'active' | 'blurred' | 'hidden',
  ) => void;
  readonly signal?: AbortSignal;
}

export interface StaffCanvasInputBinding {
  readonly release: () => void;
  readonly releaseFocus: () => void;
  readonly dispose: () => void;
  readonly isInputActive: () => boolean;
}

const MOVE_PACE_MS = 24;

// These change what other keys do, and are not meant to arrive by themselves.
const QUIET_KEYS = ['Shift', 'CapsLock', 'NumLock', 'ScrollLock'];

// AltGr makes characters, and Windows reports it as Ctrl and Alt together. That is no shortcut.
const isShortcut = (event: KeyboardEvent): boolean => !event.isComposing && event.key !== 'AltGraph' &&
  !(event.ctrlKey && event.altKey && event.key.length === 1) &&
  (event.ctrlKey || event.altKey || event.metaKey || ['Control', 'Alt', 'Meta'].includes(event.key));

export function mapCanvasPointToRemote(
  bounds: CanvasRect,
  frameWidth: number,
  frameHeight: number,
  clientX: number,
  clientY: number,
  fill: boolean,
): { readonly x: number; readonly y: number } | null {
  if (
    !(bounds.width > 0) ||
    !(bounds.height > 0) ||
    !Number.isInteger(frameWidth) ||
    !Number.isInteger(frameHeight) ||
    frameWidth < 1 ||
    frameHeight < 1 ||
    !Number.isFinite(clientX) ||
    !Number.isFinite(clientY)
  ) {
    return null;
  }

  const scale = Math.min(bounds.width / frameWidth, bounds.height / frameHeight);
  if (!(scale > 0) || !Number.isFinite(scale)) {
    return null;
  }

  const shownWidth = fill ? bounds.width : frameWidth * scale;
  const shownHeight = fill ? bounds.height : frameHeight * scale;
  if (!(shownWidth > 0) || !(shownHeight > 0)) {
    return null;
  }

  const left = bounds.left + (bounds.width - shownWidth) / 2;
  const top = bounds.top + (bounds.height - shownHeight) / 2;
  const normX = (clientX - left) / shownWidth;
  const normY = (clientY - top) / shownHeight;
  if (normX < 0 || normX > 1 || normY < 0 || normY > 1) {
    return null;
  }

  return {
    x: Math.min(65535, Math.max(0, Math.round(normX * 65535))),
    y: Math.min(65535, Math.max(0, Math.round(normY * 65535))),
  };
}

export function bindStaffCanvasInput(options: StaffCanvasInputOptions): StaffCanvasInputBinding {
  const { canvas, canSendInput, sendInput, fillsStage, followsPointer, onlyNewKeys, waits, onImpossibleKey, onInteractionStateChange, signal } = options;
  const localAbort = new AbortController();
  const listenerSignal = localAbort.signal;

  const keys = new Map<number, string>();
  const buttons = new Set<number>();
  const pointers = new Set<number>();
  let lastMoveMonoMs = -Infinity;
  let windowFocused = true;
  let disposed = false;

  const isCanvasVisible = (): boolean => {
    if (
      disposed ||
      !canvas.isConnected ||
      canvas.hidden ||
      document.hidden ||
      canvas.width < 1 ||
      canvas.height < 1
    ) {
      return false;
    }
    const rect = canvas.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };

  const isInputActive = (): boolean => {
    return (
      !disposed &&
      windowFocused &&
      document.activeElement === canvas &&
      isCanvasVisible() &&
      canSendInput()
    );
  };

  const notifyState = (): void => {
    if (disposed || !onInteractionStateChange) {
      return;
    }
    if (document.hidden) {
      onInteractionStateChange(false, 'hidden');
    } else if (isInputActive()) {
      onInteractionStateChange(true, 'active');
    } else {
      onInteractionStateChange(false, 'blurred');
    }
  };

  const release = (): void => {
    const held = keys.size > 0 || buttons.size > 0;
    keys.clear();
    buttons.clear();
    for (const pointerId of pointers) {
      try {
        if (canvas.hasPointerCapture(pointerId)) {
          canvas.releasePointerCapture(pointerId);
        }
      } catch {
        // Ignore capture release errors during teardown.
      }
    }
    pointers.clear();
    if (held && !disposed && canSendInput()) {
      sendInput({ type: 'release' });
    }
  };

  const releaseFocus = (): void => {
    try {
      if (document.activeElement === canvas) {
        canvas.blur();
      }
    } catch {
      // Ignore blur errors during teardown.
    }
    release();
    notifyState();
  };

  const dispose = (): void => {
    if (disposed) {
      return;
    }
    releaseFocus();
    disposed = true;
    localAbort.abort();
  };

  if (signal?.aborted) {
    disposed = true;
    localAbort.abort();
    return Object.freeze({ release, releaseFocus, dispose, isInputActive });
  }

  signal?.addEventListener('abort', dispose, { once: true, signal: listenerSignal });

  const move = (event: PointerEvent): boolean => {
    if (!isInputActive()) {
      return false;
    }
    if (
      pointers.has(event.pointerId) &&
      document.elementFromPoint(event.clientX, event.clientY) !== canvas
    ) {
      return false;
    }
    const bounds = canvas.getBoundingClientRect();
    const mapped = mapCanvasPointToRemote(
      bounds,
      canvas.width,
      canvas.height,
      event.clientX,
      event.clientY,
      fillsStage() === true,
    );
    if (!mapped) {
      return false;
    }
    return sendInput({ type: 'move', x: mapped.x, y: mapped.y }, event.timeStamp);
  };

  canvas.addEventListener(
    'pointermove',
    (event: PointerEvent): void => {
      if (!isInputActive() || (buttons.size === 0 && followsPointer?.() === false)) {
        return;
      }
      const now = performance.now();
      if (now - lastMoveMonoMs < MOVE_PACE_MS) {
        return;
      }
      lastMoveMonoMs = now;
      move(event);
    },
    { signal: listenerSignal },
  );

  canvas.addEventListener(
    'pointerdown',
    (event: PointerEvent): void => {
      if (disposed || event.button < 0 || event.button > 2) {
        return;
      }
      if (!isCanvasVisible() || !canSendInput(event.timeStamp)) {
        if (isCanvasVisible() && waits?.()) options.onPausedInput?.();
        return;
      }
      windowFocused = true;
      canvas.focus({ preventScroll: true });
      notifyState();
      if (!isInputActive()) {
        return;
      }
      if (move(event) && sendInput({ type: 'button', button: event.button, down: true }, event.timeStamp)) {
        lastMoveMonoMs = performance.now();
        buttons.add(event.button);
        try {
          canvas.setPointerCapture(event.pointerId);
          pointers.add(event.pointerId);
        } catch {
          release();
          return;
        }
        event.preventDefault();
      }
    },
    { signal: listenerSignal },
  );

  canvas.addEventListener(
    'pointerup',
    (event: PointerEvent): void => {
      if (!buttons.delete(event.button)) {
        return;
      }
      if (pointers.delete(event.pointerId)) {
        try {
          if (canvas.hasPointerCapture(event.pointerId)) {
            canvas.releasePointerCapture(event.pointerId);
          }
        } catch {
          // Capture may already be released by the browser.
        }
      }
      if (isInputActive()) {
        move(event);
      }
      if (!disposed && canSendInput()) {
        sendInput({ type: 'button', button: event.button, down: false }, event.timeStamp);
      }
      event.preventDefault();
    },
    { signal: listenerSignal },
  );

  canvas.addEventListener('pointercancel', release, { signal: listenerSignal });

  canvas.addEventListener(
    'lostpointercapture',
    (event: PointerEvent): void => {
      pointers.delete(event.pointerId);
      if (buttons.size > 0) {
        release();
      }
    },
    { signal: listenerSignal },
  );

  canvas.addEventListener(
    'contextmenu',
    (event: MouseEvent): void => {
      if (!canvas.hidden) {
        event.preventDefault();
      }
    },
    { signal: listenerSignal },
  );

  canvas.addEventListener(
    'wheel',
    (event: WheelEvent): void => {
      if (!isInputActive() || !event.deltaY || !Number.isFinite(event.deltaY)) {
        if (waits?.() && document.activeElement === canvas) {
          options.onPausedInput?.();
          event.preventDefault();
        }
        return;
      }
      const notches = Math.min(4, Math.max(1, Math.round(Math.abs(event.deltaY) / 120)));
      const delta = -Math.sign(event.deltaY) * notches * 120;
      if (delta !== 0 && sendInput({ type: 'wheel', delta }, event.timeStamp)) {
        event.preventDefault();
      }
    },
    { passive: false, signal: listenerSignal },
  );

  canvas.addEventListener(
    'keydown',
    (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        const active = isInputActive();
        releaseFocus();
        if (active) onImpossibleKey?.('escape');
        return;
      }
      const vk = event.keyCode;
      const key = event.key;
      if (event.altKey && (key === 'ArrowLeft' || key === 'ArrowRight')) {
        event.preventDefault(); // Keep browser history shortcuts from leaving the focused canvas, even during a pause.
        return;
      }
      if (!isInputActive()) {
        if (waits?.() && typingKey(vk) && !event.altKey && !event.ctrlKey && !event.metaKey) {
          options.onPausedInput?.();
          event.preventDefault();
        }
        return;
      }
      // The technician can leave the shared pointer where they deliberately
      // placed it. Never synthesize a move away from somebody reaching for Stop.
      if (event.altKey && !event.shiftKey && !event.ctrlKey && !event.metaKey && !event.isComposing &&
          (key === 'ArrowUp' || key === 'ArrowDown') && !event.repeat && !keys.size && !buttons.size && !pointers.size &&
          options.onTabStep?.(key === 'ArrowDown', event.timeStamp)) {
        event.preventDefault();
        return;
      }
      if (onlyNewKeys && event.repeat && !keys.has(vk)) {
        event.preventDefault();
        return;
      }
      if (event.altKey || event.ctrlKey || event.metaKey || event.isComposing || key.length === 0 || key.length > 12 || !typingKey(vk)) {
        if (!QUIET_KEYS.includes(key)) onImpossibleKey?.(isShortcut(event) ? 'shortcut' : 'other');
        return;
      }
      if (sendInput({ type: 'key', key, vk, down: true }, event.timeStamp)) {
        keys.set(vk, key);
        event.preventDefault();
      }
    },
    { signal: listenerSignal },
  );

  canvas.addEventListener(
    'keyup',
    (event: KeyboardEvent): void => {
      const vk = event.keyCode;
      const key = keys.get(vk);
      if (key === undefined) {
        return;
      }
      keys.delete(vk);
      if (!disposed && canSendInput()) {
        sendInput({ type: 'key', key, vk, down: false }, event.timeStamp);
      }
      event.preventDefault();
    },
    { signal: listenerSignal },
  );

  canvas.addEventListener(
    'focus',
    (): void => {
      windowFocused = true;
      notifyState();
    },
    { signal: listenerSignal },
  );

  canvas.addEventListener(
    'blur',
    (): void => {
      release();
      notifyState();
    },
    { signal: listenerSignal },
  );

  window.addEventListener(
    'focus',
    (): void => {
      windowFocused = true;
      notifyState();
    },
    { signal: listenerSignal },
  );

  window.addEventListener(
    'blur',
    (): void => {
      windowFocused = false;
      release();
      notifyState();
    },
    { signal: listenerSignal },
  );

  document.addEventListener(
    'visibilitychange',
    (): void => {
      if (document.hidden) {
        release();
      }
      notifyState();
    },
    { signal: listenerSignal },
  );

  document.addEventListener(
    'fullscreenchange',
    (): void => {
      if (document.activeElement !== canvas) {
        release();
      }
      notifyState();
    },
    { signal: listenerSignal },
  );

  return Object.freeze({
    release,
    releaseFocus,
    dispose,
    isInputActive,
  });
}
