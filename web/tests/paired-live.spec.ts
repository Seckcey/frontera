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
  await expect(page.getByRole('heading', { name: 'Private session ready' })).toBeVisible();
  if (await page.getByLabel('Private laptop address').inputValue() !== viewerOrigin) {
    throw new Error('The operator supplied a different private viewer origin.');
  }

  const hostPage = page.waitForEvent('popup');
  await page.getByRole('link', { name: 'Open test host' }).evaluate((anchor: HTMLAnchorElement) => anchor.click());
  const host = await hostPage;
  await expect(host.getByRole('heading', { name: 'Share the test document' })).toBeVisible();
  await page.bringToFront();
  const code = pairingCode(await page.getByLabel('One-time code').inputValue());
  if (!code) throw new Error('The operator code was unavailable after opening the test host.');

  const viewer = await context.newPage();
  await viewer.goto(viewerOrigin);
  await expect(viewer.getByRole('heading', { name: 'Join a private session' })).toBeVisible();
  await viewer.getByLabel('One-time code').evaluate((input: HTMLInputElement, value) => { input.value = value; }, code);
  await viewer.getByRole('button', { name: 'Join session' }).click();
  await expect(viewer.getByRole('heading', { name: 'Technician view' })).toBeVisible();
  if (viewer.url() !== `${viewerOrigin}/`) throw new Error('The technician view changed its public address after claiming the code.');
  await expect(host.getByRole('button', { name: 'Accept access' })).toBeHidden();
  const requestTime = performance.now();
  await viewer.getByRole('button', { name: 'Request access' }).click();
  await expect(host.getByRole('heading', { name: 'Incoming access request' })).toBeVisible();
  await expect(viewer.locator('#remote-video')).toBeHidden();
  await host.getByRole('button', { name: 'Accept access' }).click();

  await viewer.bringToFront();
  await expect(host.locator('#connection-route')).toHaveText('Relay · verified');
  await expect(viewer.locator('#connection-route')).toHaveText('Relay · verified');
  const video = viewer.locator('#remote-video');
  await expect(video).toHaveAttribute('tabindex', '0');
  await expect.poll(() => video.evaluate((element: HTMLVideoElement) => [element.videoWidth, element.videoHeight])).toEqual([960, 600]);
  const pictureMs = Math.round(performance.now() - requestTime);
  await expect(viewer.getByRole('button', { name: 'Stop session' })).toBeInViewport();
  const bounds = await video.boundingBox();
  if (!bounds || bounds.y < 0 || bounds.y + bounds.height > 768) throw new Error('The shared picture did not fit the laptop viewport.');
  await video.click({ position: { x: Math.round(bounds.width * .47), y: Math.round(bounds.height * .34) } });
  await expect(host.locator('#document-activity')).toHaveText('Editing line 1');
  await viewer.keyboard.press('a');
  await expect(host.locator('#document-activity')).toHaveText('Line 1 · 25 characters');
  await viewer.keyboard.down('Shift');
  await viewer.keyboard.press('Escape');
  await viewer.keyboard.up('Shift');
  await expect(video).not.toBeFocused();

  const stopTime = performance.now();
  await viewer.getByRole('button', { name: 'Stop session' }).click();
  await expect(video).toBeHidden();
  await expect(viewer.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(host.locator('#status-label')).toHaveText('Session ended · confirmed');
  await expect(viewer.locator('#status-detail')).toHaveText('You stopped the session. The shared device confirmed its shutdown.');
  await expect(host.locator('#status-detail')).toHaveText('The technician stopped the session. The shared device confirmed its shutdown.');
  console.log(`960×600 relay picture ready in ${pictureMs} ms. Stop confirmed in ${Math.round(performance.now() - stopTime)} ms.`);
});
