import { expect, test } from '@playwright/test';
import { pairedOperatorOrigin, pairedViewerOrigin, pairingCode } from '../src/protocol';

const operatorOrigin = process.env.FRONTERA_PAIRED_OPERATOR;
const viewerOrigin = process.env.FRONTERA_PAIRED_VIEWER;

test.skip(!operatorOrigin && !viewerOrigin, 'Set both FRONTERA_PAIRED_OPERATOR and FRONTERA_PAIRED_VIEWER for the private lab check.');
test.use({ ignoreHTTPSErrors: false, screenshot: 'off', trace: 'off', video: 'off', viewport: { width: 1366, height: 768 } });

test('packaged private pairing shares the simulated document through the relay', async ({ page, context }) => {
  test.setTimeout(90_000);
  if (!pairedOperatorOrigin(operatorOrigin) || !pairedViewerOrigin(viewerOrigin)) {
    throw new Error('The private lab check needs an exact IPv4 loopback HTTP operator origin and a Tailscale HTTPS viewer origin.');
  }

  await page.goto(operatorOrigin);
  await page.getByRole('button', { name: 'Create private session' }).click();
  await expect(page.getByRole('heading', { name: 'Share the test document' })).toBeVisible();
  await expect(page.getByLabel('One-time code')).toBeInViewport();
  if (await page.getByLabel('Private laptop address').inputValue() !== viewerOrigin) {
    throw new Error('The operator supplied a different private viewer origin.');
  }

  const host = page;
  if (host.url() !== `${operatorOrigin}/` || context.pages().length !== 1) {
    throw new Error('The simulated host did not start in the original desktop tab.');
  }
  const code = pairingCode(await page.getByLabel('One-time code').inputValue());
  if (!code) throw new Error('The operator code was unavailable in the desktop tab.');

  const viewer = await context.newPage();
  await viewer.goto(viewerOrigin);
  await expect(viewer.getByRole('heading', { name: 'Join a private session' })).toBeVisible();
  await viewer.getByLabel('One-time code').evaluate((input: HTMLInputElement, value) => { input.value = value; }, code);
  await viewer.getByRole('button', { name: 'Join session' }).click();
  await expect(viewer.getByRole('heading', { name: 'Technician view' })).toBeVisible();
  if (viewer.url() !== `${viewerOrigin}/`) throw new Error('The technician view changed its public address after claiming the code.');
  await expect(host.locator('#pair-code')).toHaveValue('');
  await expect(host.locator('#laptop-address')).toHaveValue('');
  await expect(host.getByRole('button', { name: 'Accept access' })).toBeHidden();
  await expect(viewer.locator('#video-placeholder')).toContainText('Select Request access');
  const requestTime = performance.now();
  await viewer.getByRole('button', { name: 'Request access' }).click();
  await expect(host.getByRole('heading', { name: 'Incoming access request' })).toBeVisible();
  await expect(viewer.locator('#video-placeholder')).toContainText('Request sent. On the desktop');
  await expect(viewer.locator('#remote-video')).toBeHidden();
  const accept = host.getByRole('button', { name: 'Accept access' });
  await expect(accept).toBeInViewport({ ratio: 1 });
  await expect(accept).not.toBeFocused();
  await expect(host.getByRole('button', { name: 'Decline' })).toBeInViewport({ ratio: 1 });
  await accept.click();

  await viewer.bringToFront();
  await expect(host.locator('#connection-route')).toHaveText('Relay · verified');
  await expect(viewer.locator('#connection-route')).toHaveText('Relay · verified');
  const video = viewer.locator('#remote-video');
  await expect(video).toHaveAttribute('tabindex', '0');
  await expect(viewer.locator('#video-placeholder')).toBeHidden();
  await expect.poll(() => video.evaluate((element: HTMLVideoElement) => [element.videoWidth, element.videoHeight])).toEqual([960, 600]);
  const pictureMs = Math.round(performance.now() - requestTime);
  await expect(viewer.getByRole('button', { name: 'Stop session' })).toBeInViewport();
  const bounds = await video.boundingBox();
  if (!bounds || bounds.y < 0 || bounds.y + bounds.height > 768) throw new Error('The shared picture did not fit the laptop viewport.');
  const expand = viewer.getByRole('button', { name: 'Expand view' });
  const restore = viewer.getByRole('button', { name: 'Restore view' });
  await expand.click();
  await expect(restore).toHaveAttribute('aria-expanded', 'true');
  const expandedBounds = await video.boundingBox();
  if (!expandedBounds || expandedBounds.width <= bounds.width || expandedBounds.height <= bounds.height) {
    throw new Error('The expanded view did not enlarge the video.');
  }
  expect(await viewer.evaluate(() => document.fullscreenElement === null)).toBe(true);
  await viewer.setViewportSize({ width: 3840, height: 2160 });
  await expect(viewer.getByRole('button', { name: 'Stop session' })).toBeInViewport({ ratio: 1 });
  await expect(restore).toBeInViewport({ ratio: 1 });
  await expect(viewer.getByText('8 West Lab · DEMO-PC · Test names only')).toBeInViewport();
  const picturePoint = await video.evaluate((element: HTMLVideoElement) => {
    const rect = element.getBoundingClientRect();
    const scale = Math.min(rect.width / element.videoWidth, rect.height / element.videoHeight);
    const width = element.videoWidth * scale;
    const height = element.videoHeight * scale;
    element.addEventListener('pointerdown', event => { element.dataset.testPointer = String(event.pointerId); });
    return { x: Math.round((rect.width - width) / 2 + width * .47), y: Math.round((rect.height - height) / 2 + height * .34) };
  });
  await video.click({ position: picturePoint });
  await expect(host.locator('#document-activity')).toHaveText('Editing line 1');
  await viewer.keyboard.press('a');
  await expect(host.locator('#document-activity')).toHaveText('Line 1 · 25 characters');
  await viewer.mouse.down();
  const pointerCaptured = () => video.evaluate((element: HTMLVideoElement) => element.hasPointerCapture(Number(element.dataset.testPointer)));
  await expect.poll(pointerCaptured).toBe(true);
  await viewer.keyboard.down('Shift');
  await viewer.keyboard.press('Escape');
  await viewer.keyboard.up('Shift');
  await expect(video).not.toBeFocused();
  await expect.poll(pointerCaptured).toBe(false);
  await viewer.mouse.up();
  await expect(restore).toBeVisible();
  await viewer.setViewportSize({ width: 1366, height: 768 });
  await restore.click();
  await expect(expand).toHaveAttribute('aria-expanded', 'false');
  await expand.click();

  const stopTime = performance.now();
  await viewer.getByRole('button', { name: 'Stop session' }).click();
  await expect(video).toBeHidden();
  await expect(restore).toBeHidden();
  await expect(viewer.getByRole('heading', { name: 'Technician view' })).toBeVisible();
  await expect(viewer.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(host.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(host.getByRole('link', { name: 'Start another session' })).toBeVisible();
  await expect(viewer.locator('#status-detail')).toHaveText('You stopped the session. The shared device confirmed its shutdown.');
  await expect(host.locator('#status-detail')).toHaveText('The technician stopped the session. The shared device confirmed its shutdown.');
  console.log(`960×600 relay picture ready in ${pictureMs} ms. Stop confirmed in ${Math.round(performance.now() - stopTime)} ms.`);
});
