import { expect, test } from '@playwright/test';
import { SyntheticSurface } from '../src/surfaces';

for (const managed of [false, true]) {
  test(`an idle ${managed ? 'managed' : 'attended'} test document supplies a fresh picture after a missed first grant`, async () => {
    let tick: (() => void) | undefined;
    let dirty = false, caret = false;
    const frames: boolean[] = [];
    const track = {
      enabled: false,
      requestFrame() {
        if (this.enabled && dirty) frames.push(caret);
        dirty = false;
      },
      stop() { this.enabled = false; },
    };
    const canvas = {
      captureStream: () => ({ getVideoTracks: () => [track] }),
      getContext: () => ({
        fillRect(_x: number, _y: number, w: number, h: number) {
          dirty = true;
          if (w === 960 && h === 600) caret = false;
          if (w === 2 && h === 22) caret = true;
        },
        fillText() {}, strokeRect() {}, measureText: () => ({ width: 120 }),
      }),
    };
    const original = Object.getOwnPropertyDescriptor(globalThis, 'window');
    Object.defineProperty(globalThis, 'window', { configurable: true, value: {
      setInterval(callback: () => void) { tick = callback; return 1; },
      clearInterval() { tick = undefined; },
    } });
    try {
      const host = new SyntheticSurface(canvas as unknown as HTMLCanvasElement, {} as HTMLElement, managed);
      await host.prepare();
      expect(track.enabled).toBe(false);
      host.grant(1, 5_000);
      frames.length = 0; // The sender only starts listening after the first grant.
      tick!();
      tick!();
      expect(frames).toEqual([false, true]);
      host.grant(2, 0);
      tick!();
      expect(frames).toHaveLength(2);
      host.stop();
      expect(tick).toBeUndefined();
      expect(track.enabled).toBe(false);
      host.grant(3, 5_000);
      expect(tick).toBeUndefined();
      expect(track.enabled).toBe(false);
      expect(frames).toHaveLength(2);
    } finally {
      if (original) Object.defineProperty(globalThis, 'window', original);
      else Reflect.deleteProperty(globalThis, 'window');
    }
  });
}
