// Where the computer's screen goes in the page, counted in pixels of the technician's own display. The browser counts in larger units
// as soon as Windows scales that display to 125 or 150 %, and a picture that does not end on whole pixels is blurred.

import type { PictureSize } from './staff-console-view';

export type ViewMode = 'fit' | 'actual' | 'fill';
export interface Placement extends PictureSize { readonly mode: ViewMode; readonly left: number; readonly top: number }

// Until the technician has chosen: one pixel there is one pixel here if all of it fits, and otherwise as large as possible.
export function placeScreen(screen: PictureSize, room: PictureSize, chosen: ViewMode | null): Placement {
  const mode = chosen ?? (screen.width <= room.width && screen.height <= room.height ? 'actual' : 'fit');
  const scale = mode === 'actual' ? 1 : Math.min(room.width / screen.width, room.height / screen.height);
  const width = mode === 'fill' ? room.width : Math.max(1, Math.round(screen.width * scale));
  const height = mode === 'fill' ? room.height : Math.max(1, Math.round(screen.height * scale));
  return { mode, width, height, left: Math.max(0, Math.floor((room.width - width) / 2)), top: Math.max(0, Math.floor((room.height - height) / 2)) };
}

export interface StageOptions {
  readonly canvas: HTMLCanvasElement;
  readonly onPlace: (mode: ViewMode) => void; // The canvas is in its new place now.
  readonly signal: AbortSignal;
}

export interface Stage {
  readonly element: HTMLElement;
  readonly show: (screen: PictureSize | null) => void; // Also after every picture that has another size than the one before.
  readonly placed: () => PictureSize | null;
  readonly choose: (mode: ViewMode) => void;
}

// Puts the canvas into a frame of its own that scrolls when the screen is larger, and keeps it in its place when the window, its
// zoom or the display changes.
export function createStage({ canvas, onPlace, signal }: StageOptions): Stage {
  const element = document.createElement('div');
  element.id = 'ft-stage';
  const scroller = document.createElement('div');
  scroller.id = 'ft-scroll';
  canvas.replaceWith(element);
  element.append(scroller);
  scroller.append(canvas);

  let screen: PictureSize | null = null;
  let chosen: ViewMode | null = null;
  let at: Placement | null = null;

  // The canvas can begin between two pixels of the display, and then the browser mixes them, even where none would have to change.
  // When it has as many pixels as it takes, each of them goes to exactly one.
  const settle = (): void => {
    canvas.style.imageRendering = at && canvas.width === at.width && canvas.height === at.height ? 'pixelated' : 'auto';
  };

  const place = (): void => {
    if (!screen || signal.aborted) return;
    const ratio = window.devicePixelRatio || 1;
    // The browser rounds a little, so a whole pixel can look as if a bit of it were missing.
    // Only whole display pixels between the edges fit. A fractional toolbar height
    // can otherwise cost the first row even when the stage height looks integral.
    const first = (edge: number): number => Math.ceil(edge * ratio - 0.05);
    const pixels = (from: number, to: number): number => Math.max(1, Math.floor(to * ratio + 0.05) - first(from));
    const around = element.getBoundingClientRect();
    at = placeScreen(screen, { width: pixels(around.left, around.right), height: pixels(around.top, around.bottom) }, chosen);
    element.dataset.mode = at.mode;
    canvas.style.width = `${at.width / ratio}px`;
    canvas.style.height = `${at.height / ratio}px`;
    canvas.style.left = `${(first(around.left) + at.left) / ratio - around.left}px`;
    canvas.style.top = `${(first(around.top) + at.top) / ratio - around.top}px`;
    onPlace(at.mode);
    settle();
  };

  const watchRatio = (): void => {
    if (signal.aborted) return;
    const query = matchMedia(`(resolution: ${window.devicePixelRatio}dppx)`);
    query.addEventListener('change', () => { watchRatio(); place(); }, { once: true, signal });
  };
  watchRatio();
  window.addEventListener('scroll', place, { passive: true, signal });
  const watched = new ResizeObserver(place);
  watched.observe(element);
  signal.addEventListener('abort', () => watched.disconnect(), { once: true });

  return Object.freeze({
    element,
    show: (next: PictureSize | null): void => {
      if (!next) return;
      if (screen && next.width === screen.width && next.height === screen.height) return settle();
      screen = { width: next.width, height: next.height };
      place();
    },
    placed: () => at,
    choose: (mode: ViewMode): void => {
      chosen = mode;
      place();
    },
  });
}
