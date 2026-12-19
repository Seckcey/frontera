// Shows Windows screens that change while a technician is connected: lock screen, sign-in page and desktop. The rules are in
// staff-console-state.ts. This is the part that touches the page: it decodes, paints, clears and sends input for exactly the
// picture on the canvas. A picture of a screen that is gone is never painted, and no key ever belongs to one.

import type { RemoteInput } from './input';
import { type ConsoleMessage, type ScreenKind, type StopCoverage } from './staff-console-records';
import { type FrameRef, ViewerScreen } from './staff-console-state';
import { bindStaffCanvasInput, type StaffCanvasInputBinding } from './staff-tunnel-input';

// The host's own sizes, from native/staff_console_encoder.hpp.
const SCALES = [1, 0.8, 0.75, 0.6, 0.5, 0.4, 0.375, 0.25] as const;
const MAX_JPEG_BYTES = 262_144;

export interface ConsoleViewOptions {
  readonly canvas: HTMLCanvasElement;
  readonly live: () => boolean; // The connection may carry pictures and input right now.
  readonly send: (message: ConsoleMessage) => boolean;
  readonly fillsStage: () => boolean;
  readonly clearCanvas: (canvas: HTMLCanvasElement) => void;
  readonly dimensions: (jpeg: Uint8Array) => { readonly width: number; readonly height: number } | null;
  readonly onStatus: (text: string) => void;
  readonly onFirstPaint: () => void;
  readonly signal: AbortSignal;
}

export interface ConsoleView {
  readonly input: StaffCanvasInputBinding;
  readonly receive: (message: ConsoleMessage) => void;
  readonly refreshStatus: () => void;
  readonly close: () => void;
}

const NAMES: Readonly<Record<ScreenKind, string>> = {
  locked: 'Lock screen', sign_in: 'Windows sign-in', ordinary: 'Live session', uac: 'Windows approval prompt', unknown: '',
};

export function createConsoleView(options: ConsoleViewOptions): ConsoleView {
  const { canvas, live, send } = options;
  const screen = new ViewerScreen();
  let closed = false;
  let work = 0; // Goes up whenever pending decoding has become worthless.
  let shown: FrameRef | null = null; // The picture on the canvas, after its acknowledgment was sent.
  let current: { readonly kind: ScreenKind; readonly coverage: StopCoverage; readonly width: number; readonly height: number } | null = null;
  let before: ScreenKind | null = null;
  let pageChanged = false;
  let sequence = 0;
  let began = 0;
  let painted = false;

  const refreshStatus = (): void => {
    if (closed) return;
    if (!current) return options.onStatus('Switching screens…');
    if (!shown) return options.onStatus('Waiting for remote screen…');
    const active = input.isInputActive();
    if (active) pageChanged = false;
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

  const input = bindStaffCanvasInput({
    canvas,
    canSendInput: () => !closed && shown !== null && live(),
    sendInput: (event: RemoteInput): boolean => {
      if (closed || !shown || !live()) return false;
      const elapsedMs = Math.min(0xffff_ffff, Math.max(0, Math.floor(performance.now() - began)));
      if (!send({ op: 'input', generation: shown.generation, mapping: shown.mapping, frame: shown.id, sequence: sequence + 1, elapsedMs, input: event })) return false;
      sequence++;
      return true;
    },
    fillsStage: options.fillsStage,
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
    try {
      const header = jpeg.byteLength <= MAX_JPEG_BYTES ? options.dimensions(jpeg) : null;
      if (header && fits(header.width, header.height)) {
        bitmap = await createImageBitmap(new Blob([new Uint8Array(jpeg)], { type: 'image/jpeg' }));
        const context = wanted() && bitmap.width === header.width && bitmap.height === header.height ? canvas.getContext('2d') : null;
        if (context) {
          if (canvas.width !== bitmap.width) canvas.width = bitmap.width;
          if (canvas.height !== bitmap.height) canvas.height = bitmap.height;
          context.drawImage(bitmap, 0, 0, bitmap.width, bitmap.height);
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
    if (!answer || !send(answer)) {
      // Nothing that failed, or that the host does not know about, may look like a live picture.
      drop();
      refreshStatus();
      return;
    }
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
      if (cleared) send(cleared); // Only now: the canvas is empty and nothing from before can be painted.
    }
    if (message.op === 'screen' && clear) {
      pageChanged = message.kind === 'sign_in' && before === 'sign_in';
      current = { kind: message.kind, coverage: message.coverage, width: message.width, height: message.height };
      sequence = 0;
      began = performance.now();
    }
    if (clear) refreshStatus();
    if (decode && message.op === 'frame') void show(decode, message.jpeg);
  };

  const close = (): void => {
    if (closed) return;
    input.dispose(); // While it may still say that held keys are let go.
    closed = true;
    work++;
    shown = null;
    current = null;
    screen.close();
    options.clearCanvas(canvas);
  };

  return Object.freeze({ input, receive, refreshStatus, close });
}
