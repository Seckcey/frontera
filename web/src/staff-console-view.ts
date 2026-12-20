// Shows Windows screens that change while a technician is connected: lock screen, sign-in page and desktop. The rules are in
// staff-console-state.ts. This is the part that touches the page: it decodes, paints, clears and sends input for exactly the
// picture on the canvas. A picture of a screen that is gone is never painted, and no key ever belongs to one.

import type { DirectSurface } from './staff-direct';
import type { RemoteInput } from './input';
import { type ConsoleMessage, MAX_SCREEN_DIMENSION, offersQuality, offersTabMove, type PictureQuality, type ScreenKind, type StopCoverage, takesInput, type Tile, tileCount, tileRect } from './staff-console-records';
import { type FrameRef, type LineLook, ViewerLine, ViewerScreen } from './staff-console-state';
import { tilePictureFits } from './staff-console-tiles';
import { readJpegSize } from './staff-jpeg';
import { bindStaffCanvasInput, type StaffCanvasInputBinding } from './staff-tunnel-input';

// The host's own sizes for a picture of the whole screen, from native/staff_console_encoder.hpp. When nothing else fits, it sends one
// that is as large as 64 x 48 pixels allow, or 48 x 64 for an upright screen.
const SCALES = [1, 0.75, 0.6, 0.5, 0.4, 0.375, 0.25, 0.1875, 0.125, 0.0625] as const;
const LEAST = { long: 64, short: 48 } as const;
const scaled = (side: number, scale: number): number => Math.max(1, Math.floor(side * scale + 1e-9));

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
const ESCAPED = 'Keyboard released. Click the screen to control it again. Esc is not sent to the computer.';
const SHORTCUT = 'Ctrl, Alt and Windows-key shortcuts are not sent to the computer.';
const TYPING_STOPPED = 'Typing stopped. Some keys may not have arrived. Click the screen, clear the password box and type it again.';
const CONTROL_STOPPED = 'Control stopped. Your last key or click may not have arrived. Check the screen, then click it to continue.';
const PAGE_CHANGED = 'Windows changed the sign-in screen. Click it, then check which account is selected before you type a password.';
const CHANGED_WHILE_TYPING = 'Windows changed the sign-in screen while you were typing. Some characters may already be in the box. Click the screen, clear the box and type it again.';
const CHECK_SIGN_IN = 'Check the sign-in screen before continuing. Some keys may not have arrived. Click the screen to control it.';
export const SLOW = 'Connection is slow. Waiting for the picture…';
export const PAUSED = 'Keyboard and mouse are paused until the connection recovers.';
const MOVING = 'Stop tab move requested. Keyboard and mouse paused.';

// A pause that is over by then is not worth a word. The host needs this long at least to say that it listens again.
const TELL_PAUSE_MS = 400;
const NEEDS_KEYBOARD = 'Windows sign-in. Typing a password needs a physical keyboard. Sign in from a computer.';

export interface ConsoleViewOptions {
  readonly direct?: boolean;
  readonly releaseFailed?: () => void;
  readonly onRoute?: (route: 'Direct' | 'WSS') => void;
  readonly canvas: HTMLCanvasElement;
  readonly live: () => boolean; // The connection may carry pictures and input right now.
  readonly send: (message: ConsoleMessage, at?: number) => boolean; // `at` is when the technician did it, or when the picture was painted.
  readonly fillsStage: () => boolean;
  readonly clearCanvas: (canvas: HTMLCanvasElement) => void;
  readonly onStatus: (text: string) => void;
  readonly onFirstPaint: () => void;
  readonly onLook: (look: LineLook) => void; // `paused`: nothing is typed. `slow`: the picture is old. `covered`: it must not be seen any more.
  // The computer's screen, and how large the picture of it is that came. Nothing between screens.
  readonly onSize: (screen: PictureSize | null, picture: PictureSize | null) => void;
  readonly onMovement?: (enabled: boolean, reason?: string) => void;
  readonly onHealth?: (look: LineLook) => void; // Even a short pause that does not need a banner.
  readonly onQuality?: (choice: PictureQuality | null) => void; // Null while the displayed desktop has no offer.
  // How many pixels of the display the picture takes. Without it, as many as the picture has.
  readonly shownAt?: () => PictureSize | null;
  readonly signal: AbortSignal;
}

export interface PictureSize { readonly width: number; readonly height: number }

// How often something happened, for whoever looks into it afterwards.
export interface ConsoleCounts { pictures: number; tiles: number; paused: number; slow: number; covered: number; restarts: number; failed: number }

export interface ConsoleView {
  readonly surface: DirectSurface;
  readonly moveTab: (down: boolean) => void;
  readonly quality: (mode: PictureQuality) => void;
  readonly input: StaffCanvasInputBinding;
  readonly start: () => void; // The connection is up, and the first screen is still to come.
  readonly receive: (message: ConsoleMessage) => void;
  readonly renewed: (at: number) => void; // This viewer's own lease was renewed, also before and between screens.
  readonly refreshStatus: () => void;
  readonly redraw: () => void; // The picture takes another number of pixels of the display now.
  readonly counts: Readonly<ConsoleCounts>;
  readonly close: () => void;
}

const NAMES: Readonly<Record<ScreenKind, string>> = {
  locked: 'Lock screen', sign_in: 'Windows sign-in', ordinary: 'Desktop', uac: '', unknown: '',
};
const APPROVAL = 'Windows is showing an administrator prompt. It cannot be answered from here. Somebody at the computer must answer it.';
const VIEWING_ONLY = 'Viewing only. Release the keyboard and mouse buttons to restore control.';

export function controlStatus(kind: ScreenKind, active: boolean): string {
  if (document.hidden) return 'Control is paused while this tab is hidden.';
  if (!active) return `${NAMES[kind]}. Click the screen to control it.`;
  if (kind === 'locked') return 'Lock screen. Press Enter or click to open the sign-in page. Esc releases your keyboard and mouse.';
  return `${NAMES[kind]}. Your keyboard and mouse now go to this computer. Esc releases them.`;
}

// A canvas never opens the keyboard on the screen of a phone or tablet.
const touchOnly = (): boolean => navigator.maxTouchPoints > 0 && !matchMedia('(any-pointer: fine)').matches;

// What can keep the next screen away. Nobody tells this page which it is, and the last part depends on the screen before.
function explain(before: ScreenKind | null): string {
  const also = before === null ? 'Its display may also be asleep.' :
    before === 'locked' || before === 'sign_in' ? 'Windows may also still be getting the next screen ready.' :
      'Windows may also be showing an administrator prompt, which only somebody at the computer can answer.';
  return `Waiting for the computer's screen. Something may be covering its Stop button. ${also}`;
}

export function createConsoleView(options: ConsoleViewOptions): ConsoleView {
  const { canvas, live, send } = options;
  const screen = new ViewerScreen();
  let closed = false;
  let swapping = false, generation = 0;
  let cancelPresentation: (() => void) | undefined;
  const decoding = new Set<Promise<void>>();
  const visible = () => !closed && !document.hidden && canvas.isConnected;
  const opportunity = () => new Promise<boolean>(resolve => {
    let id = requestAnimationFrame(() => {
      id = requestAnimationFrame(() => { cancelPresentation = undefined; resolve(true); });
    });
    cancelPresentation = () => { cancelAnimationFrame(id); cancelPresentation = undefined; resolve(false); };
  });
  // The old acknowledged image still owns input while the next ordinary
  // desktop is offscreen. Swap during rendering and check again in a task
  // after that presentation opportunity. Never buffer a key across a swap.
  const presentDesktop = (wanted: () => boolean) => new Promise<boolean>(resolve => {
    const checked = (step: () => void) => () => {
      cancelPresentation = undefined;
      try { step(); } catch { resolve(false); }
    };
    const id = requestAnimationFrame(checked(() => {
      if (!wanted()) return resolve(false);
      swapping = true;
      if (!present()) return resolve(false);
      canvas.hidden = false;
      const overlay = canvas.closest('#ft-root')?.querySelector<HTMLElement>('#ft-cover');
      if (overlay) overlay.hidden = true;
      const timer = setTimeout(checked(() => {
        resolve(wanted() && !canvas.hidden && !!canvas.getClientRects().length &&
          getComputedStyle(canvas).visibility === 'visible' && !!brush(canvas) &&
          (!overlay || getComputedStyle(overlay).display === 'none'));
      }), 0);
      cancelPresentation = () => { clearTimeout(timer); cancelPresentation = undefined; resolve(false); };
    }));
    cancelPresentation = () => { cancelAnimationFrame(id); cancelPresentation = undefined; resolve(false); };
  });
  let work = 0; // Goes up whenever pending decoding has become worthless.
  let shown: FrameRef | null = null; // The picture on the canvas, after its acknowledgment was sent.
  let choice: PictureQuality = 'automatic', sentChoice: PictureQuality = 'automatic';
  let canChoose = false;
  let canMove = false, pendingMove = 0;
  let current: { readonly kind: ScreenKind; readonly coverage: StopCoverage; readonly width: number; readonly height: number; readonly control: boolean } | null = null;
  // A desktop can come in parts. They are put together here, where nobody sees a picture that is only half there.
  const behind = document.createElement('canvas');
  let halfway = false; // Some new parts are there already, and others are not.
  let blurred: Set<number> | null = null; // The tiles that the technician still sees enlarged from a smaller picture.
  let line: ViewerLine | null = null; // For the current screen.
  let look: LineLook = 'live'; // What the page was told last.
  let renewedAt: number | null = null;
  let typing = true; // The line does not stand in the way. It can do so a moment before the page is told.
  let pausedAt: number | null = null;
  let lineTimer: ReturnType<typeof setTimeout> | undefined;
  let stalled = false; // The screen before ended while the line was silent. Its cover stays until there is something new to see.
  let lettingGo = false;
  let hostPaused = false;
  let untold = false; // There is a pause, and the page was not told yet.
  let broken = false; // A picture could not be shown, and this has asked for a new beginning since.
  const counts: ConsoleCounts = { pictures: 0, tiles: 0, paused: 0, slow: 0, covered: 0, restarts: 0, failed: 0 };
  let before: ScreenKind | null = null;
  let switched = false;
  let pageChanged = false;
  let pressed = false; // A key or a button went to this screen.
  let typed = false;   // A key did.
  let keyboard = false; // A key arrived from somewhere, so this device has a keyboard.
  let interrupted = false; // The line was silent when a screen ended on which a key may be missing.
  let paused: string | null = null; // Something was done, and then the host closed the screen. Not all of it may have arrived.
  let note: string | null = null; // For the technician, until the next key or click arrives.
  let sequence = 0;
  let began = 0;
  let controlSince = 0; // When this screen's first picture appeared, or when the line came back.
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
      stalled = false;
      followLine();
      refreshStatus();
    }, EXPLAIN_MS);
  };

  // Tells the page when the line falls silent and when it is back. This runs by itself, and before every key and click as well,
  // because the browser can be late with its timers.
  const followLine = (): void => {
    clearTimeout(lineTimer);
    if (closed) return;
    const now = performance.now();
    const seen = line?.look(now) ?? 'live';
    options.onHealth?.(stalled && !shown ? 'covered' : seen);
    if (typing !== (seen === 'live')) {
      typing = !typing;
      if (typing) controlSince = now; // What was done meanwhile is not typed now.
      else {
        lettingGo = !hostPaused; // What is held is let go now, and nothing of it comes back later. The keyboard stays where it is.
        input.release(); // When the host has paused, it has let go of everything already, and nothing is sent.
        lettingGo = false;
      }
    }
    const reason = pendingMove ? MOVING : typing ? undefined : PAUSED;
    options.onMovement?.(canMove && !reason, canMove ? reason : undefined);
    const ordinary = options.direct && current?.kind === 'ordinary' && !!shown;
    pausedAt = (ordinary ? seen !== 'live' : seen === 'paused') ? pausedAt ?? now : null;
    const explainAt = pausedAt === null ? null : ordinary && line ?
      line.ordinaryWarningAt(pausedAt) : pausedAt + TELL_PAUSE_MS;
    untold = explainAt !== null && now < explainAt;
    const next = stalled && !shown ? 'covered' : untold ? 'live' : seen;
    if (next !== look) {
      if (next === 'covered') counts.covered++;
      else if (next === 'paused') counts.paused++;
      else if (next === 'slow') counts.slow++;
      look = next;
      options.onLook(look);
      refreshStatus();
    }
    // A desktop goes on by itself. On the other screens a key may be missing in a password, so they begin again.
    if (current && current.kind !== 'ordinary' && line?.silent(now)) startAgain();
    const at = untold ? Math.min(explainAt!, line?.next(now) ?? Infinity) : line?.next(now) ?? null;
    if (at !== null) lineTimer = setTimeout(followLine, Math.max(1, Math.ceil(at - now)));
  };

  const startAgain = (): void => {
    const ask = screen.again();
    if (!ask) return;
    work++; // What is being decoded now is of no use any more.
    if (send(ask)) counts.restarts++;
  };

  const refreshStatus = (): void => {
    if (closed) return;
    if (look !== 'live') return options.onStatus(look === 'paused' ? PAUSED : SLOW);
    if (untold) return; // What it says now is right again in a moment, or there is something to tell.
    if (!current) return options.onStatus(waitedLong ? explain(before) : before === null && !switched ? 'Waiting for remote screen…' : 'Switching screens…');
    if (current.kind === 'uac') return options.onStatus(APPROVAL);
    if (!shown) return options.onStatus('Waiting for remote screen…');
    if (pendingMove) return options.onStatus(MOVING);
    const active = input.isInputActive();
    if (active) {
      pageChanged = false;
      paused = null;
      if (note === ESCAPED) note = null; // The keyboard can also come back without a click.
    }
    if (note) return options.onStatus(note);
    if (paused) return options.onStatus(paused);
    if (pageChanged) return options.onStatus(PAGE_CHANGED);
    if (!takesInput(current.kind, current.control)) return options.onStatus(VIEWING_ONLY);
    const state = current.kind === 'sign_in' && !keyboard && touchOnly() ? NEEDS_KEYBOARD : controlStatus(current.kind, active);
    const stop = current.coverage === 'milepost' && !document.hidden ? ' The person at the computer has no Stop button on this screen. Only you can stop.' : '';
    options.onStatus(`${state}${stop}`);
  };

  // Control ends before focus does, so that letting go of keys here sends nothing for a screen that is gone. The host lets go of
  // them where they were pressed. The technician has to select the screen again before typing.
  const drop = (): void => {
    work++;
    cancelPresentation?.();
    const overlay = options.direct && canvas.closest('#ft-root')?.querySelector<HTMLElement>('#ft-cover');
    if (overlay) overlay.hidden = false;
    swapping = false;
    shown = null;
    canChoose = false;
    canMove = false;
    pendingMove = 0;
    options.onMovement?.(false);
    options.onQuality?.(null);
    input.releaseFocus();
    options.clearCanvas(canvas);
    behind.width = behind.height = 0;
    halfway = false;
    blurred = null;
  };

  // Nothing that failed, or that the host does not know about, may look like a live picture. The screen is still the same one, so
  // what was held there is let go first. Then it begins again, but not for a second picture in a row that cannot be shown.
  const lose = (): void => {
    counts.failed++;
    input.releaseFocus();
    drop();
    if (!broken) startAgain();
    broken = true;
    refreshStatus();
  };

  // Something done before this screen could be seen was meant for another one, also when the browser hands it over only now. The same
  // goes for what was done while the line was silent.
  const mayControl = (at = performance.now()): boolean =>
    !closed && !swapping && (!options.direct || visible()) && !pendingMove && shown !== null && current !== null && takesInput(current.kind, current.control) && at >= controlSince &&
    (lettingGo || line?.look(performance.now()) === 'live') && live();

  const say = (text: string | null): void => {
    note = text;
    refreshStatus();
  };
  const stopTyping = (event: RemoteInput): void => {
    note = event.type === 'key' && current?.kind === 'sign_in' ? TYPING_STOPPED : CONTROL_STOPPED;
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

  const refusedKey = () => {
    if (!current || current.kind === 'ordinary' || closed) return;
    note = current.kind === 'sign_in' ? TYPING_STOPPED : CONTROL_STOPPED;
    input.releaseFocus();
    refreshStatus();
  };
  const input: StaffCanvasInputBinding = bindStaffCanvasInput({
    canvas,
    canSendInput: mayControl,
    refusedKey: options.direct ? refusedKey : undefined,
    settleRelease: options.direct ? event => {
      // A replacement is not acknowledged yet. The previous painted ID
      // still owns the release, even during the two presentation frames.
      if (closed || !current || !shown || hostPaused || !live()) return true;
      const at = performance.now();
      const elapsedMs = Math.min(0xffff_ffff, Math.max(elapsed, Math.floor(at - began)));
      if (send({op:'input',generation:shown.generation,mapping:shown.mapping,frame:shown.id,
          sequence:sequence+1,elapsedMs,input:event}, at)) {
        sequence++; elapsed = elapsedMs; return true;
      }
      options.releaseFailed?.();
      return closed || hostPaused || !current || !live();
    } : undefined,
    sendInput: (event: RemoteInput, at = performance.now()): boolean => {
      if (!mayControl(at) || !shown || !current) return false;
      const secure = current.kind !== 'ordinary';
      const press = (event.type === 'key' || event.type === 'button') && event.down;
      if (event.type === 'key' && !keyboard) {
        keyboard = true;
        refreshStatus();
      }
      if (event.type === 'key' && secure && event.key === 'Shift') return false; // Characters arrive complete there.
      if (event.type === 'key' && event.down && (NO_KEY.includes(event.key) || (current.kind === 'locked' && !OPENS_LOCK.includes(event.key)))) {
        say(NO_KEY.includes(event.key) ? IMPOSSIBLE_KEY : OPEN_FIRST);
        return false;
      }
      if (!withinRate(event)) {
        if (press && secure) stopTyping(event); // Nobody may go on with a password that has a hole in it.
        return false;
      }
      // Letting go is never too late and never belongs to an earlier picture, so it counts from now. Otherwise a key could stay down.
      const now = performance.now();
      const done = event.type === 'release' || ('down' in event && !event.down) ? now : Math.min(at, now);
      // When it happened, counted from the start of this screen. It never goes back.
      if (options.direct && (done < began || Math.floor(done - began) < elapsed || at > now)) {
        say('Input was not sent. Select the screen and try again.');
        return false;
      }
      const elapsedMs = Math.min(0xffff_ffff, Math.max(elapsed, Math.floor(done - began)));
      if (!send({ op: 'input', generation: shown.generation, mapping: shown.mapping, frame: shown.id, sequence: sequence + 1, elapsedMs, input: event }, done)) {
        if (press && secure) stopTyping(event);
        else if (options.direct) say('Input was not sent. Select the screen and try again.');
        return false;
      }
      sequence++;
      elapsed = elapsedMs;
      if (press) {
        pressed = true;
        if (event.type === 'key') typed = true;
        if (note) say(null);
      }
      return true;
    },
    fillsStage: options.fillsStage,
    onlyNewKeys: true,
    waits: () => (!typing || pendingMove > 0) && shown !== null,
    // Pointing at something changes how a sign-in page looks, and then it counts as another page. A click brings its own place.
    followsPointer: () => current?.kind === 'ordinary',
    onImpossibleKey: (why) => say(why === 'escape' ? ESCAPED : why === 'shortcut' ? SHORTCUT : IMPOSSIBLE_KEY),
    onInteractionStateChange: refreshStatus,
    signal: options.signal,
  });

  const fits = ({ width, height }: PictureSize, of: PictureSize): boolean => {
    const [wide, high] = of.height > of.width ? [LEAST.short, LEAST.long] : [LEAST.long, LEAST.short];
    return [...SCALES, Math.min(1, wide / of.width, high / of.height)].some((scale) => width === scaled(of.width, scale) && height === scaled(of.height, scale));
  };

  const resize = (target: HTMLCanvasElement, { width, height }: PictureSize): void => {
    if (target.width !== width) target.width = width;
    if (target.height !== height) target.height = height;
  };
  const brush = (target: HTMLCanvasElement): CanvasRenderingContext2D | null => {
    const context = target.getContext('2d');
    return context && !context.isContextLost() ? context : null;
  };

  // Decodes one picture and hands it over only if it is still wanted and as large as it said.
  const withBitmap = async (data: Uint8Array, type: string, size: PictureSize, wanted: () => boolean, use: (bitmap: ImageBitmap) => boolean): Promise<boolean> => {
    const bitmap = await createImageBitmap(new Blob([new Uint8Array(data)], { type }), { colorSpaceConversion: 'none', premultiplyAlpha: 'none',
      ...(options.direct ? { imageOrientation: 'none' as const } : {}) });
    try {
      return wanted() && bitmap.width === size.width && bitmap.height === size.height && use(bitmap);
    } finally {
      bitmap.close();
    }
  };

  // A picture of the whole screen. A desktop that can come in parts is always kept at its own size, also under a smaller picture.
  const paintWhole = async (jpeg: Uint8Array, wanted: () => boolean): Promise<boolean> => {
    if (!current) return false;
    const full = { width: current.width, height: current.height };
    const tiles = current.kind === 'ordinary' ? tileCount(full.width, full.height) : 0;
    const size = readJpegSize(jpeg, MAX_SCREEN_DIMENSION);
    return size !== null && fits(size, full) && withBitmap(jpeg, 'image/jpeg', size, wanted, (bitmap) => {
      const staged = options.direct && current?.kind === 'ordinary';
      if (staged) halfway = true; // A resize must not expose an uncommitted bitmap.
      else if (options.direct) swapping = true;
      const offscreen = options.direct || tiles;
      const target = offscreen ? behind : canvas;
      resize(target, tiles ? full : size);
      const context = brush(target);
      if (!context) return false;
      context.imageSmoothingQuality = 'high';
      context.drawImage(bitmap, 0, 0, target.width, target.height);
      if (offscreen && !staged && (!wanted() || !present())) return false;
      blurred = size.width === full.width && size.height === full.height ? null : new Set(Array(tiles).keys());
      options.onSize(full, size);
      return true;
    });
  };

  // Parts of a desktop, each exactly where it belongs and pixel for pixel. All of them are looked at before the first one is decoded.
  const paintTiles = async (tiles: readonly Tile[], wanted: () => boolean): Promise<boolean> => {
    const full = current;
    if (!full || behind.width !== full.width || behind.height !== full.height) return false;
    const places = tiles.map((tile) => tileRect(full.width, full.height, tile.index));
    if (!tiles.every((tile, at) => places[at] && tilePictureFits(tile, places[at]))) return false;
    for (const [at, tile] of tiles.entries()) {
      const place = places[at]!;
      if (!await withBitmap(tile.data, `image/${tile.format}`, place, wanted, (bitmap) => {
        const context = brush(behind);
        if (!context) return false;
        halfway = true;
        context.imageSmoothingEnabled = false;
        context.drawImage(bitmap, place.left, place.top);
        return true;
      })) return false;
    }
    if (!wanted() || !present()) return false;
    for (const { index } of tiles) blurred?.delete(index);
    counts.tiles += tiles.length;
    if (blurred?.size === 0) {
      blurred = null;
      options.onSize(full, full);
    }
    return true;
  };

  // Everything at once, from the canvas behind to the one that the technician sees. That one never has more pixels than it takes on
  // the display. This makes a large screen smaller with more care than the browser does it by itself, and text stays even.
  const present = (): boolean => {
    const at = options.shownAt?.();
    const smaller = at && at.width <= behind.width && at.height <= behind.height && (at.width < behind.width || at.height < behind.height);
    resize(canvas, smaller ? at : behind);
    const context = brush(canvas);
    if (!context) return false;
    context.imageSmoothingEnabled = !!smaller;
    context.imageSmoothingQuality = 'high';
    context.drawImage(behind, 0, 0, canvas.width, canvas.height);
    halfway = false;
    return true;
  };
  const redraw = (): void => {
    if (shown && behind.width && !halfway) present(); // The parts that are still missing bring it with them.
  };

  const moveTab = (down: boolean): void => {
    if (!canMove || !shown || broken || current?.kind !== 'ordinary' || !mayControl()) return;
    input.releaseFocus();
    if (!send({ op: 'moveTab', generation: shown.generation, mapping: shown.mapping, frame: shown.id, down }))
      return say('Stop tab move could not be sent. Click the screen to resume control.');
    // A move interrupts proof and starts a new screen. A picture in flight can cross
    // the request. Wait for the capture after its receipt before reporting no change.
    pendingMove = 2;
    options.onMovement?.(false, MOVING);
    refreshStatus();
  };

  // Remember the choice across screens. Send it only on a live desktop, after its own painted receipt.
  const quality = (mode: PictureQuality): void => {
    choice = mode;
    if (closed || !canChoose || !shown || broken || current?.kind !== 'ordinary' || !live() || choice === sentChoice) return;
    if (send({ op: 'quality', generation: shown.generation, mapping: shown.mapping, frame: shown.id, quality: choice })) sentChoice = choice;
  };

  const show = async (ref: FrameRef, message: Extract<ConsoleMessage, { op: 'frame' | 'tiles' }>, valid = () => true): Promise<void> => {
    const own = work;
    const offer = !shown && current?.kind === 'ordinary' && message.op === 'frame' && (options.direct || offersQuality(message.jpeg));
    const wanted = (): boolean => !closed && own === work && screen.mayPaint(ref) && valid() && live();
    let done = false;
    let drawn = 0;
    try {
      done = await (message.op === 'frame' ? paintWhole(message.jpeg, wanted) : paintTiles(message.tiles, wanted));
      if (options.direct && done && current?.kind === 'ordinary' && message.op === 'frame') {
        done = wanted() && await presentDesktop(wanted);
      } else if (options.direct && done && wanted()) {
        canvas.hidden = false;
        // Expose this verified replacement before waiting for presentation.
        // Keep control frozen. Never credit a canvas underneath the cover.
        const overlay = canvas.closest('#ft-root')?.querySelector<HTMLElement>('#ft-cover');
        if (overlay) overlay.hidden = true;
        done = await opportunity() && wanted() && !canvas.hidden && !!canvas.getClientRects().length &&
          getComputedStyle(canvas).visibility === 'visible' && !!brush(canvas) &&
          (!overlay || getComputedStyle(overlay).display === 'none');
      }
      drawn = performance.now();
      if (!options.direct && done && input.isInputActive()) await new Promise((resolve) => setTimeout(resolve, EVENTS_ARRIVE_MS));
    } catch {
      // A picture that cannot be decoded is simply not painted.
    }
    if (closed || own !== work || !screen.mayPaint(ref) || !line) return; // A newer screen has already cleared everything.
    if (options.direct && (!done || !wanted())) {
      const overlay = canvas.closest('#ft-root')?.querySelector<HTMLElement>('#ft-cover');
      if (overlay) overlay.hidden = false;
      screen.cancelDecode();
      if (swapping) drop();
      counts.failed++;
      return;
    }
    const answer = screen.painted(ref, done);
    if (!answer || !send(answer, drawn)) {
      if (options.direct && own !== work) return;
      return lose();
    }
    if (options.direct) {
      const overlay = canvas.closest('#ft-root')?.querySelector<HTMLElement>('#ft-cover');
      if (overlay) overlay.hidden = false;
    }
    swapping = false;
    const answered = performance.now();
    line.painted(drawn, answered);
    if (pendingMove && --pendingMove === 0) {
      controlSince = answered;
      note = 'Stop tab did not move. The pointer may be too close. Click the screen to resume control. Move the pointer away from the tab and try again.';
    }
    if (!shown) {
      controlSince = drawn;
      canChoose = offer;
      canMove = offer && current?.control === true && message.op === 'frame' && !!(options.direct || offersTabMove(message.jpeg));
      options.onQuality?.(canChoose ? choice : null);
    }
    const seen = line.look(answered);
    if (seen === 'live' || seen === 'paused') stalled = false; // There is something new to see.
    broken = false;
    counts.pictures++;
    shown = ref;
    canvas.hidden = false;
    if (!painted) {
      painted = true;
      options.onFirstPaint();
    }
    followLine();
    refreshStatus();
    quality(choice);
  };

  // The browser can lose what is on a canvas, for example when the graphics driver starts again.
  for (const part of [canvas, behind]) part.addEventListener('contextlost', () => { if (!closed && (shown || part === behind) && part.width) lose(); }, { signal: options.signal });

  const receive = (message: ConsoleMessage): void => {
    if (closed) return;
    const { clear, decode, cleared } = screen.receive(message);
    const [old, stopped] = [look === 'slow' || look === 'covered', !typing];
    if (clear) drop();
    if (message.op === 'switch' && clear) {
      interrupted = stopped && current !== null && current.kind !== 'ordinary';
      stalled = old;
      line = null;
      options.onSize(null, null);
      before = current?.kind ?? before;
      current = null;
      switched = true;
      waitForScreen();
      if (cleared) send(cleared); // Only now: the canvas is empty and nothing from before can be painted.
    }
    if (message.op === 'screen' && clear) {
      pageChanged = message.kind === 'sign_in' && before === 'sign_in';
      // After a click alone a new sign-in page is no surprise, and there the account matters more.
      paused = interrupted && (message.kind === 'sign_in' || message.kind === 'locked') ? CHECK_SIGN_IN : message.kind !== before ? null :
        message.kind === 'sign_in' && typed ? CHANGED_WHILE_TYPING : message.kind === 'locked' && pressed ? CONTROL_STOPPED : null;
      pressed = typed = interrupted = false;
      note = null;
      current = { kind: message.kind, coverage: message.coverage, width: message.width, height: message.height, control: message.control };
      line = new ViewerLine(performance.now(), renewedAt);
      hostPaused = false;
      options.onSize(current, null);
      clearTimeout(explainTimer);
      if (!options.direct || generation !== message.generation) {
        sequence = elapsed = 0;
        began = performance.now();
      }
      generation = message.generation;
      sentChoice = 'automatic';
    }
    if (message.op === 'paused' && screen.shows(message)) {
      hostPaused = message.paused;
      line?.paused(hostPaused);
      followLine();
      refreshStatus();
    }
    if (clear) {
      followLine();
      refreshStatus();
    }
    if (decode && (message.op === 'frame' || message.op === 'tiles')) void show(decode, message);
  };

  // Four times a second, so nothing else is done as long as everything is well. The timer looks again in time.
  const renewed = (at: number): void => {
    renewedAt = at;
    line?.renewed(at);
    if (line && line.look(at) !== 'live') followLine();
  };

  const start = (): void => {
    if (closed || current || switched) return;
    waitForScreen();
    refreshStatus();
  };

  const close = (): void => {
    if (closed) return;
    clearTimeout(explainTimer);
    clearTimeout(lineTimer);
    options.onMovement?.(false);
    input.dispose(); // While it may still say that held keys are let go.
    closed = true;
    cancelPresentation?.();
    work++;
    cancelPresentation?.();
    const overlay = options.direct && canvas.closest('#ft-root')?.querySelector<HTMLElement>('#ft-cover');
    if (overlay) overlay.hidden = false;
    swapping = false;
    shown = null;
    current = null;
    line = null;
    screen.close();
    options.clearCanvas(canvas);
    behind.width = behind.height = 0;
    options.onLook('live');
    options.onSize(null, null);
  };

  const surface: DirectSurface = {
    visible,
    refused() {
      if (closed || !current) return;
      if (options.direct && current.kind === 'ordinary') {
        input.release();
        say('Some input did not arrive. Check the remote screen.');
        return;
      }
      note = current.kind === 'sign_in' ? TYPING_STOPPED : CONTROL_STOPPED;
      input.releaseFocus();
      refreshStatus();
    },
    screen(message, route) {
      options.onRoute?.(route);
      receive({op:'switch', generation:message.generation, mapping:0});
      receive(message);
    },
    display(picture, wanted) {
      const ref = screen.receive(picture).decode;
      if (!ref || closed) return Promise.resolve();
      const task = show(ref, picture, wanted);
      decoding.add(task);
      return task.finally(() => { decoding.delete(task); });
    },
    pause(value) {
      if (closed) return;
      hostPaused = value;
      if (value) {
        work++;
        cancelPresentation?.();
        screen.cancelDecode();
        if (swapping) drop();
        line?.paused(true);
      } else line?.resumed();
      followLine();
      refreshStatus();
    },
    async clear() {
      screen.retire();
      if (!closed) {
        interrupted = !typing && !!current && current.kind !== 'ordinary';
        before = current?.kind ?? before;
        current = null;
        line = null;
        drop();
        clearTimeout(lineTimer);
        options.onSize(null, null);
        refreshStatus();
      }
      await Promise.all([...decoding]);
    },
  };
  return Object.freeze({ input, start, receive, renewed, refreshStatus, redraw, quality, moveTab, counts, close, surface });
}
