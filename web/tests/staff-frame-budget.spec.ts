import { expect, test } from '@playwright/test';
import { build } from 'esbuild';
import { StaffFrameBudget } from '../src/staff-frame-budget';

test('starts small, grows only on timely substantial paint ACKs, and forgets speed after an idle gap', () => {
  const b = new StaffFrameBudget();
  expect(b.limit(0)).toBe(56 * 1024);
  b.painted(500, 50, 2_000);
  expect(b.limit(510)).toBe(56 * 1024);
  for (let i = 1; i <= 6; i++) b.painted(500 + i * 150, 100, 52 * 1024);
  expect(b.limit(1_500)).toBe(96 * 1024);
  expect(b.limit(2_400)).toBe(56 * 1024);
  b.painted(2_750, 200, 50 * 1024);
  expect(b.limit(2_751)).toBe(72 * 1024);
  b.painted(3_715, 815, 60 * 1024);
  expect(b.limit(3_716)).toBe(32 * 1024);
  expect(b.limit(5_000)).toBe(32 * 1024);
  b.painted(6_000, 0, 100_000);
  expect(b.limit(6_001)).toBe(32 * 1024);
});

test('production JPEG fits each delivery budget and keeps simple desktop text at full resolution', async ({ page }) => {
  const bundle = await build({
    entryPoints: ['src/staff-tunnel-host-production-encoder.ts'],
    bundle: true, write: false, format: 'iife', globalName: 'encoder',
  });
  await page.addScriptTag({ content: bundle.outputFiles[0]!.text });
  const images = await page.evaluate(async () => {
    const { encodeHostFrame } = (window as any).encoder as typeof import('../src/staff-tunnel-host-production-encoder');
    const results = [];
    for (const random of [false, true]) {
      const c = document.createElement('canvas');
      c.width = 1920;
      c.height = 1080;
      const ctx = c.getContext('2d')!;
      ctx.fillStyle = '#eaeaea';
      ctx.fillRect(0, 0, c.width, c.height);
      ctx.fillStyle = '#111111';
      ctx.font = '24px sans-serif';
      ctx.fillText('Screen sharing test', 48, 80);
      const pixels = ctx.getImageData(0, 0, c.width, c.height).data;
      if (random) {
        let seed = 11;
        for (let i = 0; i < pixels.length; i++) {
          seed = (Math.imul(1664525, seed) + 1013904223) >>> 0;
          pixels[i] = i % 4 === 3 ? 255 : seed >>> 24;
        }
      }
      for (const budget of [32, 56, 96]) {
        const bytes = await encodeHostFrame(pixels, c.width, c.height, () => true, budget * 1024);
        if (!bytes) throw Error('missing picture');
        const bitmap = await createImageBitmap(new Blob([new Uint8Array(bytes)], { type: 'image/jpeg' }));
        results.push({ random, budget, size: bytes.length, width: bitmap.width, height: bitmap.height });
        bitmap.close();
      }
      let checks = 0;
      const cancelled = await encodeHostFrame(pixels, c.width, c.height, () => ++checks < 3, 32 * 1024);
      if (cancelled) throw Error('picture returned after revocation');
    }
    return results;
  });
  for (const image of images) {
    expect(image.size).toBeLessThanOrEqual(image.budget * 1024);
    expect(image.width * 9).toBe(image.height * 16);
    expect(image.width).toBeGreaterThanOrEqual(image.random ? 480 : 1920);
  }
});
