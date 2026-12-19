// Shows Windows screens that change while a technician is connected: lock screen, sign-in page and desktop. The rules are in
// staff-console-state.ts. This is the part that touches the page: it decodes, paints, clears and sends input for exactly the
// picture on the canvas. A picture of a screen that is gone is never painted, and no key ever belongs to one.

import type { RemoteInput } from './input';
import { type ConsoleMessage, MAX_SCREEN_DIMENSION, type ScreenKind, type StopCoverage } from './staff-console-records';
import { type FrameRef, ViewerScreen } from './staff-console-state';
import { readJpegSize } from './staff-jpeg';
import { bindStaffCanvasInput, type StaffCanvasInputBinding } from './staff-tunnel-input';

// The host's own sizes, from native/staff_console_encoder.hpp.
const SCALES = [1, 0.8, 0.75, 0.6, 0.5, 0.4, 0.375, 0.25] as const;

// Between screens the host says nothing about the reason. After this long the technician reads what it can be.
const EXPLAIN_MS = 3_000;

// What the host accepts in a second, counting every press and every letting go. It takes control away from a viewer that sends more.
// Letting go is never held back, so each press pays for that too.
const INPUT_BURST = 24;
const INPUT_PER_SECOND = { all: 120, key: 60, button: 30, wheel: 30 } as const;

// The browser needs a moment to hand over a key or a click. What was done just before a new picture appeared still belongs to the
// picture before it, so the host hears about the new one only after this. Otherwise such a key would be lost.
const EVENTS_ARRIVE_MS = 8;

// Names that stand for no key and no character. The host would have to guess what was typed.
const NO_KEY = ['Dead', 'Process', 'Unidentified'];

// The lock screen only has to be opened. Nobody knows where a character would end up that is typed on it.
const OPENS_LOCK = ['Enter', ' ', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight'];

const IMPOSSIBLE_KEY = 'This key cannot be sent. Use another key or type at the computer.';
const OPEN_FIRST = 'Press Enter or click to open the sign-in page first.';
const PAUSED = 'Input paused. Check the screen before you continue.';

export interface ConsoleViewOptions {
  readonly canvas: HTMLCanvasElement;
  readonly live: () => boolean; // The connection may carry pictures and input right now.
  readonly send: (message: ConsoleMessage, at?: number) => boolean; // `at` is when the technician did it, or when the picture was painted.
  readonly fillsStage: () => boolean;
  readonly clearCanvas: (canvas: HTMLCanvasElement) => void;
  readonly onStatus: (text: string) => void;
  readonly onFirstPaint: () => void;
  readonly signal: AbortSignal;
}

export interface ConsoleView {
  readonly input: StaffCanvasInputBinding;
  readonly start: () => void; // The connection is up, and the first screen is still to come.
  readonly receive: (message: ConsoleMessage) => void;
  readonly refreshStatus: () => void;
  readonly close: () => void;
}

const NAMES: Readonly<Record<ScreenKind, string>> = {
  locked: 'Lock screen', sign_in: 'Windows sign-in', ordinary: 'Live session', uac: '', unknown: '',
};
const APPROVAL = 'Windows needs local approval. Only somebody at the computer can answer it.';

// What can keep the next screen away, by the screen before it.
function explain(before: ScreenKind | null): string {
  if (before === null) return 'Windows display may be asleep. Waiting for the display to wake.';
  if (before === 'locked' || before === 'sign_in') return 'The Windows desktop cannot be shown here yet, or the display is asleep. Waiting for a screen that can be shown.';
  return 'Windows may need local approval. Only somebody at the computer can answer it. Waiting for the screen to come back.';
}

export function createConsoleView(options: ConsoleViewOptions): ConsoleView {
  const { canvas, live, send } = options;
  const screen = new ViewerScreen();
  let closed = false;
  let work = 0; // Goes up whenever pending decoding has become worthless.
  let shown: FrameRef | null = null; // The picture on the canvas, after its acknowledgment was sent.
  let current: { readonly kind: ScreenKind; readonly coverage: StopCoverage; readonly width: number; readonly height: number } | null = null;
  let before: ScreenKind | null = null;
  let switched = false;
  let pageChanged = false;
  let pressed = false; // A key or a button went to this screen.
  let paused = false;  // Something was typed, and then the host closed the screen. Not all of it may have arrived.
  let note: string | null = null; // For the technician, until the next key or click arrives.
  let sequence = 0;
  let began = 0;
  let shownSince = 0; // When this screen's first picture appeared.
  let elapsed = 0;
  const allowance = { all: INPUT_BURST, key: INPUT_BURST, button: INPUT_BURST, wheel: INPUT_BURST };
  let allowedAt = 0;
  let painted = false;
  let waitedLong = false;
  let explainTimer: ReturnType<typeof setTimeout> | undefined;

  const waitForScreen = (): void => {
    waitedLong = false;
    clearTimeout(explainTimer);
    explainTimer = setTimeout(() => {
      waitedLong = true;
      refreshStatus();
    }, EXPLAIN_MS);
  };

  const refreshStatus = (): void => {
    if (closed) return;
    if (!current) return options.onStatus(waitedLong ? explain(before) : before === null && !switched ? 'Waiting for remote screen…' : 'Switching screens…');
    if (current.kind === 'uac') return options.onStatus(APPROVAL);
    if (!shown) return options.onStatus('Waiting for remote screen…');
    const active = input.isInputActive();
    if (active) pageChanged = paused = false;
    if (note) return options.onStatus(note);
    if (paused) return options.onStatus(PAUSED);
    if (pageChanged) return options.onStatus('Windows changed the sign-in page. Check the selected account before continuing.');
    const state = document.hidden ? 'input paused while page is hidden.' : active ? 'input active.' : 'select screen to control.';
    const stop = current.coverage === 'milepost' ? ' Stop works only from here on this screen.' : '';
    options.onStatus(`${NAMES[current.kind]} — ${state}${stop}`);
  };

  // Control ends before focus does, so that letting go of keys here sends nothing for a screen that is gone. The host lets go of
  // them where they were pressed. The technician has to select the screen again before typing.
  const drop = (): void => {
    work++;
    shown = null;
    input.releaseFocus();
    options.clearCanvas(canvas);
  };

  // Something done before this screen could be seen was meant for another one, also when the browser hands it over only now.
  const mayControl = (at = performance.now()): boolean =>
    !closed && shown !== null && current !== null && current.kind !== 'uac' && at >= shownSince && live();

  const say = (text: string | null): void => {
    note = text;
    refreshStatus();
  };
  const stopTyping = (): void => {
    note = PAUSED;
    input.releaseFocus();
    refreshStatus();
  };

  const withinRate = (event: RemoteInput): boolean => {
    if (event.type === 'release' || ('down' in event && !event.down)) return true;
    const now = performance.now();
    for (const kind of ['all', 'key', 'button', 'wheel'] as const)
      allowance[kind] = Math.min(INPUT_BURST, allowance[kind] + (now - allowedAt) * INPUT_PER_SECOND[kind] / 1_000);
    allowedAt = now;
    const cost = event.type === 'key' || event.type === 'button' ? 2 : 1;
    if (allowance.all < cost || (event.type !== 'move' && allowance[event.type] < cost)) return false;
    allowance.all -= cost;
    if (event.type !== 'move') allowance[event.type] -= cost;
    return true;
  };

  const input = bindStaffCanvasInput({
    canvas,
    canSendInput: mayControl,
    sendInput: (event: RemoteInput, at = performance.now()): boolean => {
      if (!mayControl(at) || !shown || !current) return false;
      const secure = current.kind !== 'ordinary';
      const press = (event.type === 'key' || event.type === 'button') && event.down;
      if (event.type === 'key' && secure && event.key === 'Shift') return false; // Characters arrive complete there.
      if (event.type === 'key' && event.down && (NO_KEY.includes(event.key) || (current.kind === 'locked' && !OPENS_LOCK.includes(event.key)))) {
        say(NO_KEY.includes(event.key) ? IMPOSSIBLE_KEY : OPEN_FIRST);
        return false;
      }
      if (!withinRate(event)) {
        if (press && secure) stopTyping(); // Nobody may go on with a password that has a hole in it.
        return false;
      }
      // Letting go is never too late and never belongs to an earlier picture, so it counts from now. Otherwise a key could stay down.
      const now = performance.now();
      const done = event.type === 'release' || ('down' in event && !event.down) ? now : Math.min(at, now);
      // When it happened, counted from the start of this screen. It never goes back.
      const elapsedMs = Math.min(0xffff_ffff, Math.max(elapsed, Math.floor(done - began)));
      if (!send({ op: 'input', generation: shown.generation, mapping: shown.mapping, frame: shown.id, sequence: sequence + 1, elapsedMs, input: event }, done)) {
        if (press && secure) stopTyping();
        return false;
      }
      sequence++;
      elapsed = elapsedMs;
      if (press) {
        pressed = true;
        if (note) say(null);
      }
      return true;
    },
    fillsStage: options.fillsStage,
    // Pointing at something changes how a sign-in page looks, and then it counts as another page. A click brings its own place.
    followsPointer: () => current?.kind === 'ordinary',
    onImpossibleKey: () => say(IMPOSSIBLE_KEY),
    onInteractionStateChange: refreshStatus,
    signal: options.signal,
  });

  const fits = (width: number, height: number): boolean => current !== null && SCALES.some((scale) =>
    width === Math.max(1, Math.floor(current!.width * scale)) && height === Math.max(1, Math.floor(current!.height * scale)));

  const show = async (ref: FrameRef, jpeg: Uint8Array): Promise<void> => {
    const own = work;
    const wanted = (): boolean => !closed && own === work && screen.mayPaint(ref) && live();
    let bitmap: ImageBitmap | null = null;
    let done = false;
    let drawn = 0;
    try {
      const header = readJpegSize(jpeg, MAX_SCREEN_DIMENSION);
      if (header && fits(header.width, header.height)) {
        bitmap = await createImageBitmap(new Blob([new Uint8Array(jpeg)], { type: 'image/jpeg' }));
        const context = wanted() && bitmap.width === header.width && bitmap.height === header.height ? canvas.getContext('2d') : null;
        if (context) {
          if (canvas.width !== bitmap.width) canvas.width = bitmap.width;
          if (canvas.height !== bitmap.height) canvas.height = bitmap.height;
          context.drawImage(bitmap, 0, 0, bitmap.width, bitmap.height);
          drawn = performance.now();
          if (input.isInputActive()) await new Promise((resolve) => setTimeout(resolve, EVENTS_ARRIVE_MS));
          done = true;
        }
      }
    } catch {
      // A picture that cannot be decoded is simply not painted.
    } finally {
      bitmap?.close();
    }
    if (closed || own !== work || !screen.mayPaint(ref)) return; // A newer screen has already cleared everything.
    const answer = screen.painted(ref, done);
    if (!answer || !send(answer, drawn)) {
      // Nothing that failed, or that the host does not know about, may look like a live picture. The screen is still the same one,
      // so what was held there is let go first.
      input.releaseFocus();
      drop();
      refreshStatus();
      return;
    }
    if (!shown) shownSince = drawn;
    shown = ref;
    canvas.hidden = false;
    if (!painted) {
      painted = true;
      options.onFirstPaint();
    }
    refreshStatus();
  };

  const receive = (message: ConsoleMessage): void => {
    if (closed) return;
    const { clear, decode, cleared } = screen.receive(message);
    if (clear) drop();
    if (message.op === 'switch' && clear) {
      before = current?.kind ?? before;
      current = null;
      switched = true;
      waitForScreen();
      if (cleared) send(cleared); // Only now: the canvas is empty and nothing from before can be painted.
    }
    if (message.op === 'screen' && clear) {
      pageChanged = message.kind === 'sign_in' && before === 'sign_in';
      paused = pressed && message.kind !== 'ordinary' && message.kind === before;
      pressed = false;
      note = null;
      current = { kind: message.kind, coverage: message.coverage, width: message.width, height: message.height };
      clearTimeout(explainTimer);
      sequence = 0;
      elapsed = 0;
      began = performance.now();
    }
    if (clear) refreshStatus();
    if (decode && message.op === 'frame') void show(decode, message.jpeg);
  };

  const start = (): void => {
    if (closed || current || switched) return;
    waitForScreen();
    refreshStatus();
  };

  const close = (): void => {
    if (closed) return;
    clearTimeout(explainTimer);
    input.dispose(); // While it may still say that held keys are let go.
    closed = true;
    work++;
    shown = null;
    current = null;
    screen.close();
    options.clearCanvas(canvas);
  };

  return Object.freeze({ input, start, receive, refreshStatus, close });
}
