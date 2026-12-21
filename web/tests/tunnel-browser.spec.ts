import {
  expect,
  test,
  type Browser,
  type BrowserContext,
  type Page,
  type WebSocket as PwWebSocket,
} from '@playwright/test';
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';
import sodium from 'libsodium-wrappers-sumo';
import { StaffLeaseClock } from '../src/staff-lease-clock';
import {
  prepareTunnel,
  type Role,
  type TunnelBootstrap,
  type TunnelCallbacks,
  type TunnelEndStatus,
  type TunnelFrame,
  type TunnelSession,
} from '../src/tunnel-client';
import {
  decodeCanonicalBase64Url,
  decodeFixedBase64Url,
  decodeUtf8Strict,
  decodeValidatedInput,
  encodeUtf8,
  hasExactKeys,
  isRecordKind,
  isSafePositiveInt,
  MAX_HOST_MEDIA_BYTES,
  MAX_LEASE_TTL_MS,
  MAX_STRICT_JSON_DEPTH,
  MAX_VIEWER_MEDIA_BYTES,
  parseServerControlFrame,
  parseUniqueJson,
  parseUniqueJsonObject,
  PATH_CONTROL,
  PATH_MEDIA,
  PURPOSE_STAFF,
  RECORD_VERSION,
  RecordKind,
  signJsonEnvelope,
  STOP_CONFIRM_BUDGET_MS,
  StreamDirection,
  toBase64Url,
  TYPE_CHALLENGE_RESPONSE,
  TYPE_ENDED,
  TYPE_LEASE,
  TYPE_MANIFEST,
  TYPE_STOP,
  TYPE_STOPPED,
  verifyEndedNoticePayload,
  verifySignedEnvelope,
} from '../src/tunnel-records';
import {
  StrictGrantConsumer,
  type GrantObservation,
  type SyntheticFixtureHandle,
  type SyntheticFixtureOptions,
  type SyntheticFixtureReport,
  type SyntheticFixtureToggles,
} from './tunnel-browser-fixture';

const CURRENT_DIR = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE_ENTRY_PATH = path.join(CURRENT_DIR, 'tunnel-browser-fixture.ts');
const LOOPBACK_HTTPS_ORIGIN_RE = /^https:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/;
const STARTUP_PREFIX = 'FRONTERA_FIXTURE=';

interface FixtureBrowserWindow extends Window {
  __fronteraFixture?: SyntheticFixtureHandle;
  __rtcCreatedCount?: number;
  __dropMediaSocket?: () => boolean;
}

interface ParsedFixtureCookie {
  readonly name: string;
  readonly value: string;
  readonly url: string;
  readonly httpOnly: boolean;
  readonly secure: boolean;
  readonly sameSite: 'Strict';
  readonly expires: number;
}

interface RunningGoFixture {
  readonly viewerOrigin: string;
  readonly hostOrigin: string;
  readonly viewerCookie: ParsedFixtureCookie;
  readonly hostCookie: ParsedFixtureCookie;
  readonly shutdown: (requireCleanExit: boolean) => Promise<void>;
}

interface ObservedLeaseMetadata {
  readonly role: Role;
  readonly digest: string;
  readonly seq: number;
  readonly ttlMs: number;
  readonly expiresMs: number;
}

interface ObservedStopNoticeMetadata {
  readonly digest: string;
  readonly deadlineMs: number;
}

interface ObservedEndedNoticeMetadata {
  readonly digest: string;
  readonly reason: string;
  readonly confirmed: boolean;
  readonly endedMs: number;
}

interface RoleTrafficObservation {
  readonly httpPaths: Set<string>;
  readonly nonHttpsUrls: string[];
  readonly cspHeaders: string[];
  readonly wsPaths: string[];
  readonly leasesReceived: ObservedLeaseMetadata[];
  readonly stopNoticesReceived: ObservedStopNoticeMetadata[];
  readonly endedNoticesReceived: ObservedEndedNoticeMetadata[];
  controlTextSent: number;
  controlTextReceived: number;
  controlBinaryFrames: number;
  stopRequestsSent: number;
  stopConfirmationsSent: number;
  mediaTextSent: number;
  mediaTextReceived: number;
  mediaBinarySent: number;
  mediaBinaryReceived: number;
  mediaFramesSent: number;
  mediaFramesReceived: number;
  mediaAcksSent: number;
  mediaAcksReceived: number;
  mediaHeaderSentSeen: boolean;
  mediaHeaderReceivedSeen: boolean;
  invalidBinaryShapeCount: number;
  plaintextLeakCount: number;
}

type FixtureChromeMode = 'baseline' | 'windows';

function resolveTunnelBinaryPath(): string | null {
  const candidate = process.env['FRONTERA_TUNNEL_BINARY'] ?? '';
  if (candidate.length === 0 || !path.isAbsolute(candidate)) {
    return null;
  }
  try {
    return fs.statSync(candidate).isFile() ? candidate : null;
  } catch {
    return null;
  }
}

function containsSubsequence(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.byteLength === 0 || haystack.byteLength < needle.byteLength) return false;
  const limit = haystack.byteLength - needle.byteLength;
  outer: for (let i = 0; i <= limit; i++) {
    for (let j = 0; j < needle.byteLength; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

const JPEG_JFIF_MAGIC = new Uint8Array([0x4a, 0x46, 0x49, 0x46, 0x00]); // "JFIF\0"
const JPEG_EXIF_MAGIC = new Uint8Array([0x45, 0x78, 0x69, 0x66, 0x00, 0x00]); // "Exif\0\0"
const TEXT_JPEG_MARKER_RE =
  /(?:\xff\xd8\xff\xe0|\ufffd{3,4})[\s\S]{2}JFIF\0|(?:\xff\xd8\xff\xe1|\ufffd{3,4})[\s\S]{2}Exif\0\0|data:image\/jpeg|\/9j\/4AAQSkZJRg|_9j_4AAQSkZJRg/;
const PLAINTEXT_MOVE_BYTES = encodeUtf8('"type":"move"');
const PLAINTEXT_BUTTON_BYTES = encodeUtf8('"type":"button"');

function containsStructuredJpegMarker(bytes: Uint8Array): boolean {
  const limit = bytes.byteLength - 11;
  for (let i = 0; i <= limit; i++) {
    if (bytes[i] !== 0xff || bytes[i + 1] !== 0xd8 || bytes[i + 2] !== 0xff) {
      continue;
    }
    const marker = bytes[i + 3];
    const segLen = ((bytes[i + 4] ?? 0) << 8) | (bytes[i + 5] ?? 0);
    if (marker === 0xe0 && segLen >= 16) {
      let match = true;
      for (let j = 0; j < JPEG_JFIF_MAGIC.byteLength; j++) {
        if (bytes[i + 6 + j] !== JPEG_JFIF_MAGIC[j]) {
          match = false;
          break;
        }
      }
      if (match) return true;
    } else if (marker === 0xe1 && segLen >= 14 && i + 11 < bytes.byteLength) {
      let match = true;
      for (let j = 0; j < JPEG_EXIF_MAGIC.byteLength; j++) {
        if (bytes[i + 6 + j] !== JPEG_EXIF_MAGIC[j]) {
          match = false;
          break;
        }
      }
      if (match) return true;
    }
  }
  return false;
}

function isExactStopControlRequest(rawText: string): boolean {
  const parsed = parseUniqueJsonObject(rawText);
  return parsed !== null && hasExactKeys(parsed, ['type']) && parsed['type'] === 'stop';
}

function parseSignedControlEnvelopeBody(rawText: string): Record<string, unknown> | null {
  const outer = parseUniqueJsonObject(rawText);
  if (
    !outer ||
    !hasExactKeys(outer, ['body', 'signature']) ||
    typeof outer['body'] !== 'string' ||
    typeof outer['signature'] !== 'string'
  ) {
    return null;
  }
  const sigBytes = decodeFixedBase64Url(outer['signature'], 64, true);
  if (!sigBytes) return null;
  sodium.memzero(sigBytes);
  const bodyBytes = decodeCanonicalBase64Url(outer['body'], 4_096);
  if (!bodyBytes) return null;
  const bodyText = decodeUtf8Strict(bodyBytes);
  sodium.memzero(bodyBytes);
  if (bodyText === null) return null;
  return parseUniqueJsonObject(bodyText, 4_096);
}

function isSignedStoppedControlEnvelope(rawText: string): boolean {
  const parsed = parseSignedControlEnvelopeBody(rawText);
  return (
    parsed !== null &&
    hasExactKeys(parsed, ['type', 'digest', 'challenge']) &&
    parsed['type'] === TYPE_STOPPED &&
    typeof parsed['digest'] === 'string' &&
    typeof parsed['challenge'] === 'string'
  );
}

type InboundAuthorityControlMetadata =
  | { readonly kind: 'lease'; readonly lease: ObservedLeaseMetadata }
  | { readonly kind: 'stop'; readonly stop: ObservedStopNoticeMetadata }
  | { readonly kind: 'ended'; readonly ended: ObservedEndedNoticeMetadata };

function extractInboundAuthorityControlMetadata(
  rawText: string,
): InboundAuthorityControlMetadata | null {
  const parsed = parseSignedControlEnvelopeBody(rawText);
  if (!parsed) return null;
  const msgType = parsed['type'];
  const digest = parsed['digest'];
  if (typeof digest !== 'string' || digest.length === 0) return null;
  const digestBytes = decodeFixedBase64Url(digest, 32, false);
  if (!digestBytes) return null;
  sodium.memzero(digestBytes);

  if (msgType === TYPE_LEASE) {
    const role = parsed['role'];
    const seq = parsed['seq'];
    const nonce = parsed['nonce'];
    const ttlMs = parsed['ttlMs'];
    const expiresMs = parsed['expiresMs'];
    if (
      !hasExactKeys(parsed, ['type', 'digest', 'role', 'seq', 'nonce', 'ttlMs', 'expiresMs']) ||
      (role !== 'viewer' && role !== 'host') ||
      !isSafePositiveInt(seq) ||
      typeof nonce !== 'string' ||
      !isSafePositiveInt(ttlMs) ||
      ttlMs > MAX_LEASE_TTL_MS ||
      !isSafePositiveInt(expiresMs)
    ) {
      return null;
    }
    const nonceBytes = decodeFixedBase64Url(nonce, 32, false);
    if (!nonceBytes) return null;
    sodium.memzero(nonceBytes);
    return {
      kind: 'lease',
      lease: Object.freeze({ role, digest, seq, ttlMs, expiresMs }),
    };
  }

  if (msgType === TYPE_STOP) {
    const challenge = parsed['challenge'];
    const deadlineMs = parsed['deadlineMs'];
    if (
      !hasExactKeys(parsed, ['type', 'digest', 'challenge', 'deadlineMs']) ||
      typeof challenge !== 'string' ||
      !isSafePositiveInt(deadlineMs)
    ) {
      return null;
    }
    const challengeBytes = decodeFixedBase64Url(challenge, 32, false);
    if (!challengeBytes) return null;
    sodium.memzero(challengeBytes);
    return {
      kind: 'stop',
      stop: Object.freeze({ digest, deadlineMs }),
    };
  }

  if (msgType === TYPE_ENDED) {
    const verifiedEnded = verifyEndedNoticePayload(parsed, digest);
    if (!verifiedEnded) return null;
    return {
      kind: 'ended',
      ended: Object.freeze({
        digest,
        reason: verifiedEnded.reason,
        confirmed: verifiedEnded.confirmed,
        endedMs: verifiedEnded.endedMs,
      }),
    };
  }

  return null;
}

function observeRoleTraffic(
  page: Page,
  expectedOrigin: string,
  role: Role,
  onStopRequest?: (role: Role) => void,
): RoleTrafficObservation {
  const outboundDir = role === 'viewer' ? StreamDirection.ViewerToHost : StreamDirection.HostToViewer;
  const inboundDir = role === 'viewer' ? StreamDirection.HostToViewer : StreamDirection.ViewerToHost;
  const outboundMax = role === 'host' ? MAX_HOST_MEDIA_BYTES : MAX_VIEWER_MEDIA_BYTES;
  const inboundMax = role === 'host' ? MAX_VIEWER_MEDIA_BYTES : MAX_HOST_MEDIA_BYTES;

  const obs: RoleTrafficObservation = {
    httpPaths: new Set<string>(),
    nonHttpsUrls: [],
    cspHeaders: [],
    wsPaths: [],
    leasesReceived: [],
    stopNoticesReceived: [],
    endedNoticesReceived: [],
    controlTextSent: 0,
    controlTextReceived: 0,
    controlBinaryFrames: 0,
    stopRequestsSent: 0,
    stopConfirmationsSent: 0,
    mediaTextSent: 0,
    mediaTextReceived: 0,
    mediaBinarySent: 0,
    mediaBinaryReceived: 0,
    mediaFramesSent: 0,
    mediaFramesReceived: 0,
    mediaAcksSent: 0,
    mediaAcksReceived: 0,
    mediaHeaderSentSeen: false,
    mediaHeaderReceivedSeen: false,
    invalidBinaryShapeCount: 0,
    plaintextLeakCount: 0,
  };

  const inspectTextForPlaintextMedia = (text: string): void => {
    if (
      text.includes('"type":"move"') ||
      text.includes('"type":"button"') ||
      TEXT_JPEG_MARKER_RE.test(text)
    ) {
      obs.plaintextLeakCount++;
    }
  };

  const inspectMediaBinary = (
    bytes: Uint8Array,
    isOutbound: boolean,
  ): void => {
    const maxBytes = isOutbound ? outboundMax : inboundMax;
    const expectedDirection = isOutbound ? outboundDir : inboundDir;
    if (bytes.byteLength === 0 || bytes.byteLength > maxBytes) {
      obs.invalidBinaryShapeCount++;
      return;
    }
    if (
      containsStructuredJpegMarker(bytes) ||
      containsSubsequence(bytes, PLAINTEXT_MOVE_BYTES) ||
      containsSubsequence(bytes, PLAINTEXT_BUTTON_BYTES)
    ) {
      obs.plaintextLeakCount++;
    }
    const headerSeen = isOutbound ? obs.mediaHeaderSentSeen : obs.mediaHeaderReceivedSeen;
    if (!headerSeen) {
      if (bytes.byteLength !== 24) {
        obs.invalidBinaryShapeCount++;
      }
      if (isOutbound) {
        obs.mediaHeaderSentSeen = true;
      } else {
        obs.mediaHeaderReceivedSeen = true;
      }
      return;
    }
    const ver = bytes[0];
    const dir = bytes[1];
    const kind = bytes[2];
    if (
      bytes.byteLength < 36 ||
      ver !== RECORD_VERSION ||
      dir !== expectedDirection ||
      kind === undefined ||
      !isRecordKind(kind)
    ) {
      obs.invalidBinaryShapeCount++;
      return;
    }
    if (kind === RecordKind.Frame) {
      if (isOutbound) {
        obs.mediaFramesSent++;
      } else {
        obs.mediaFramesReceived++;
      }
    } else if (kind === RecordKind.FrameAck) {
      if (isOutbound) {
        obs.mediaAcksSent++;
      } else {
        obs.mediaAcksReceived++;
      }
    }
  };

  page.on('request', (req) => {
    const rawUrl = req.url();
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      obs.nonHttpsUrls.push('invalid_url');
      return;
    }
    if (parsed.origin !== expectedOrigin || parsed.protocol !== 'https:' || parsed.search !== '') {
      obs.nonHttpsUrls.push(`${parsed.protocol}//${parsed.host}${parsed.pathname}`);
      return;
    }
    obs.httpPaths.add(parsed.pathname);
  });

  page.on('response', (resp) => {
    try {
      const parsed = new URL(resp.url());
      if (parsed.origin === expectedOrigin && parsed.pathname === '/') {
        const csp = resp.headers()['content-security-policy'];
        if (typeof csp === 'string') {
          obs.cspHeaders.push(csp);
        }
      }
    } catch {
      // Ignore malformed URLs.
    }
  });

  const expectedWsOrigin = expectedOrigin.replace(/^https:/, 'wss:');
  page.on('websocket', (ws: PwWebSocket) => {
    let parsed: URL;
    try {
      parsed = new URL(ws.url());
    } catch {
      obs.invalidBinaryShapeCount++;
      return;
    }
    if (parsed.origin !== expectedWsOrigin || parsed.protocol !== 'wss:' || parsed.search !== '') {
      obs.invalidBinaryShapeCount++;
      return;
    }
    obs.wsPaths.push(parsed.pathname);

    if (parsed.pathname === PATH_CONTROL) {
      ws.on('framesent', ({ payload }) => {
        if (typeof payload === 'string') {
          obs.controlTextSent++;
          inspectTextForPlaintextMedia(payload);
          if (isExactStopControlRequest(payload)) {
            obs.stopRequestsSent++;
            onStopRequest?.(role);
          } else if (isSignedStoppedControlEnvelope(payload)) {
            obs.stopConfirmationsSent++;
          }
        } else {
          obs.controlBinaryFrames++;
        }
      });
      ws.on('framereceived', ({ payload }) => {
        if (typeof payload === 'string') {
          obs.controlTextReceived++;
          inspectTextForPlaintextMedia(payload);
          const meta = extractInboundAuthorityControlMetadata(payload);
          if (meta?.kind === 'lease') {
            obs.leasesReceived.push(meta.lease);
          } else if (meta?.kind === 'stop') {
            obs.stopNoticesReceived.push(meta.stop);
          } else if (meta?.kind === 'ended') {
            obs.endedNoticesReceived.push(meta.ended);
          }
        } else {
          obs.controlBinaryFrames++;
        }
      });
    } else if (parsed.pathname === PATH_MEDIA) {
      ws.on('framesent', ({ payload }) => {
        if (typeof payload === 'string') {
          obs.mediaTextSent++;
          inspectTextForPlaintextMedia(payload);
        } else {
          obs.mediaBinarySent++;
          inspectMediaBinary(new Uint8Array(payload), true);
        }
      });
      ws.on('framereceived', ({ payload }) => {
        if (typeof payload === 'string') {
          obs.mediaTextReceived++;
          inspectTextForPlaintextMedia(payload);
        } else {
          obs.mediaBinaryReceived++;
          inspectMediaBinary(new Uint8Array(payload), false);
        }
      });
    } else {
      obs.invalidBinaryShapeCount++;
    }
  });

  return obs;
}

function parseFixtureCookie(raw: unknown, expectedUrl: string, expectedName: string): ParsedFixtureCookie {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid fixture startup cookie record');
  }
  const obj = raw as Record<string, unknown>;
  if (
    obj['name'] !== expectedName ||
    typeof obj['value'] !== 'string' ||
    obj['value'].length < 16 ||
    obj['url'] !== expectedUrl ||
    obj['httpOnly'] !== true ||
    obj['secure'] !== true ||
    obj['sameSite'] !== 'Strict' ||
    typeof obj['expires'] !== 'number' ||
    !Number.isSafeInteger(obj['expires'])
  ) {
    throw new Error(`Invalid fixture cookie metadata for ${expectedName}`);
  }
  return {
    name: expectedName,
    value: obj['value'],
    url: expectedUrl,
    httpOnly: true,
    secure: true,
    sameSite: 'Strict',
    expires: obj['expires'],
  };
}

async function startGoFixture(binaryPath: string, assetPath: string): Promise<RunningGoFixture> {
  const proc = spawn(binaryPath, ['-test.run=^TestTunnelBrowserFixture$'], {
    env: {
      ...process.env,
      FRONTERA_TUNNEL_FIXTURE: '1',
      FRONTERA_TUNNEL_ASSET: assetPath,
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const stderrSanitizedLines: string[] = [];
  const stderrRl = readline.createInterface({ input: proc.stderr, crlfDelay: Infinity });
  stderrRl.on('line', (line) => {
    if (stderrSanitizedLines.length < 12 && !line.includes(STARTUP_PREFIX)) {
      stderrSanitizedLines.push(line.slice(0, 160));
    }
  });

  const exitPromise = new Promise<{ readonly code: number | null; readonly signal: NodeJS.Signals | null }>(
    (resolve) => {
      proc.once('close', (code, signal) => {
        resolve({ code, signal });
      });
    },
  );

  const stdoutRl = readline.createInterface({ input: proc.stdout, crlfDelay: Infinity });

  let startupParsed: Omit<RunningGoFixture, 'shutdown'> | null = null;

  try {
    startupParsed = await new Promise<Omit<RunningGoFixture, 'shutdown'>>((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error('Timed out waiting for Go tunnel fixture startup'));
      }, 12_000);

      const onLine = (line: string): void => {
        if (!line.startsWith(STARTUP_PREFIX)) {
          return;
        }
        stdoutRl.off('line', onLine);
        clearTimeout(timer);
        try {
          const parsed = parseUniqueJsonObject(line.slice(STARTUP_PREFIX.length), 4_096);
          if (!parsed) {
            reject(new Error('Malformed Go fixture startup payload'));
            return;
          }
          const viewerOrigin = parsed['viewerOrigin'];
          const hostOrigin = parsed['hostOrigin'];
          if (
            typeof viewerOrigin !== 'string' ||
            typeof hostOrigin !== 'string' ||
            !LOOPBACK_HTTPS_ORIGIN_RE.test(viewerOrigin) ||
            !LOOPBACK_HTTPS_ORIGIN_RE.test(hostOrigin) ||
            viewerOrigin === hostOrigin
          ) {
            reject(new Error('Go fixture startup origins must be distinct HTTPS loopback addresses'));
            return;
          }
          const viewerCookie = parseFixtureCookie(
            parsed['viewerCookie'],
            viewerOrigin,
            'frontera_fixture_viewer',
          );
          const hostCookie = parseFixtureCookie(
            parsed['hostCookie'],
            hostOrigin,
            'frontera_fixture_host',
          );
          resolve({ viewerOrigin, hostOrigin, viewerCookie, hostCookie });
        } catch (err) {
          reject(err instanceof Error ? err : new Error('Failed to parse Go fixture startup'));
        }
      };

      stdoutRl.on('line', onLine);
      proc.once('error', () => {
        clearTimeout(timer);
        reject(new Error('Failed to spawn Go tunnel fixture executable'));
      });
      void exitPromise.then(({ code, signal }) => {
        clearTimeout(timer);
        if (!startupParsed) {
          const hint = stderrSanitizedLines.join(' | ');
          reject(
            new Error(
              `Go fixture exited before startup (code=${String(code)}, signal=${String(signal)}${hint ? `, info=${hint}` : ''})`,
            ),
          );
        }
      });
    });
  } catch (err) {
    stdoutRl.close();
    stderrRl.close();
    try {
      proc.kill('SIGKILL');
    } catch {
      // Ignore kill error.
    }
    throw err;
  }

  const shutdown = async (requireCleanExit: boolean): Promise<void> => {
    if (proc.exitCode === null && proc.signalCode === null) {
      try {
        if (!proc.stdin.destroyed && proc.stdin.writable) {
          proc.stdin.write('quit\n');
          proc.stdin.end();
        }
      } catch {
        // Ignore stdin write error if already closing.
      }
    }
    const outcome = await Promise.race([
      exitPromise,
      new Promise<'timeout'>((resolve) => setTimeout(() => resolve('timeout'), 8_000)),
    ]);
    stdoutRl.close();
    stderrRl.close();
    if (outcome === 'timeout') {
      try {
        proc.kill('SIGKILL');
      } catch {
        // Ignore kill error.
      }
      throw new Error('Go tunnel fixture process timed out during stdin shutdown');
    }
    if (requireCleanExit && (outcome.code !== 0 || outcome.signal !== null)) {
      const hint = stderrSanitizedLines.join(' | ');
      throw new Error(
        `Go tunnel fixture exited uncleanly (code=${String(outcome.code)}, signal=${String(outcome.signal)}${hint ? `, info=${hint}` : ''})`,
      );
    }
  };

  return {
    viewerOrigin: startupParsed.viewerOrigin,
    hostOrigin: startupParsed.hostOrigin,
    viewerCookie: startupParsed.viewerCookie,
    hostCookie: startupParsed.hostCookie,
    shutdown,
  };
}

async function getFixtureReport(page: Page): Promise<SyntheticFixtureReport> {
  return page.evaluate(() => {
    const handle = (window as FixtureBrowserWindow).__fronteraFixture;
    if (!handle) {
      throw new Error('Fixture instrumentation not initialized');
    }
    return handle.getReport();
  });
}

async function chromeRoleTrace(page: Page, traffic: RoleTrafficObservation) {
  const report = await getFixtureReport(page).catch(() => null);
  return {
    state: report?.tunnelState,
    endReason: report?.end?.reason,
    counters: report?.counters,
    browser: report?.chromeTrace,
    wire: {
      framesSent: traffic.mediaFramesSent,
      framesReceived: traffic.mediaFramesReceived,
      acksSent: traffic.mediaAcksSent,
      acksReceived: traffic.mediaAcksReceived,
      stopRequestsSent: traffic.stopRequestsSent,
    },
  };
}

async function positionFixtureChromeWindows(viewerPage: Page, hostPage: Page) {
  const viewport = viewerPage.viewportSize();
  expect(viewport).not.toBeNull();
  expect(hostPage.viewportSize()).toEqual(viewport);
  const width = viewport!.width + 64;
  const height = viewport!.height + 128;
  // The disposable 3200x1400 display leaves its initial pointer in the gap between windows.
  const centerX = 1600;
  const margin = 32;
  const hostLeft = margin;
  const viewerLeft = 2 * centerX - margin - width;
  expect(hostLeft + width).toBeLessThan(centerX);
  expect(viewerLeft).toBeGreaterThan(centerX);

  async function position(page: Page, left: number) {
    const cdp = await page.context().newCDPSession(page);
    try {
      const { windowId, bounds } = await cdp.send('Browser.getWindowForTarget');
      if (bounds.windowState !== 'normal') {
        await cdp.send('Browser.setWindowBounds', { windowId, bounds: { windowState: 'normal' } });
      }
      await cdp.send('Browser.setWindowBounds', { windowId, bounds: { left, top: margin, width, height } });
      const positioned = await cdp.send('Browser.getWindowBounds', { windowId });
      expect(positioned.bounds).toMatchObject({ left, top: margin, width, height, windowState: 'normal' });
      return { id: windowId, bounds: positioned.bounds };
    } finally {
      await cdp.detach();
    }
  }

  const host = await position(hostPage, hostLeft);
  const viewer = await position(viewerPage, viewerLeft);
  expect(host.id).not.toBe(viewer.id);
  await viewerPage.bringToFront();
  return { host: host.bounds, viewer: viewer.bounds, viewport };
}

async function assertFixtureChromeForeground(viewerPage: Page, hostPage: Page): Promise<void> {
  const [viewer, hostVisibility] = await Promise.all([
    viewerPage.evaluate(() => ({ visibility: document.visibilityState, focused: document.hasFocus() })),
    hostPage.evaluate(() => document.visibilityState),
  ]);
  expect(viewer).toEqual({ visibility: 'visible', focused: true });
  expect(hostVisibility).toBe('visible');
}

async function waitForReport(
  page: Page,
  predicate: (report: SyntheticFixtureReport) => boolean,
  description: string,
  timeoutMs = 15_000,
): Promise<SyntheticFixtureReport> {
  const deadline = Date.now() + timeoutMs;
  let last: SyntheticFixtureReport | null = null;
  while (Date.now() < deadline) {
    try {
      last = await getFixtureReport(page);
      if (predicate(last)) {
        return last;
      }
    } catch {
      // Page may still be evaluating module script.
    }
    await page.waitForTimeout(60);
  }
  throw new Error(
    `Timed out waiting for ${description} (state=${last?.tunnelState ?? 'none'}, err=${last?.error ?? 'none'}, painted=${String(last?.counters.framesPainted ?? 0)}, end=${last?.end?.reason ?? 'none'})`,
  );
}

async function setFixtureToggles(
  page: Page,
  patch: Partial<SyntheticFixtureToggles>,
): Promise<SyntheticFixtureReport> {
  return page.evaluate((p) => {
    const handle = (window as FixtureBrowserWindow).__fronteraFixture;
    if (!handle) {
      throw new Error('Fixture instrumentation not initialized');
    }
    handle.setToggles(p);
    return handle.getReport();
  }, patch);
}

async function callFixtureStop(page: Page): Promise<void> {
  await page.evaluate(() => {
    (window as FixtureBrowserWindow).__fronteraFixture?.stop();
  });
}

async function callAttemptInput(
  page: Page,
  kind: 'move' | 'click',
  normX = 0.5,
  normY = 1 / 3,
): Promise<boolean> {
  return page.evaluate(
    ([k, nx, ny]) => {
      return (window as FixtureBrowserWindow).__fronteraFixture?.attemptInput(k, nx, ny) ?? false;
    },
    [kind, normX, normY] as const,
  );
}

async function readCanvasPixel(
  page: Page,
  x: number,
  y: number,
): Promise<readonly [number, number, number, number]> {
  return page.evaluate(
    ([px, py]) => {
      const el = document.getElementById('screen');
      if (!(el instanceof HTMLCanvasElement)) return [0, 0, 0, 0] as const;
      const ctx = el.getContext('2d');
      if (!ctx) return [0, 0, 0, 0] as const;
      const d = ctx.getImageData(px, py, 1, 1).data;
      return [d[0] ?? 0, d[1] ?? 0, d[2] ?? 0, d[3] ?? 0] as const;
    },
    [x, y] as const,
  );
}

async function isCanvasCompletelyBlank(page: Page): Promise<boolean> {
  return page.evaluate(() => {
    const el = document.getElementById('screen');
    if (!(el instanceof HTMLCanvasElement) || el.width <= 0 || el.height <= 0) return false;
    const ctx = el.getContext('2d');
    if (!ctx) return false;
    const data = ctx.getImageData(0, 0, el.width, el.height).data;
    if (data.length === 0) return false;
    for (let i = 3; i < data.length; i += 4) {
      if ((data[i] ?? 1) !== 0) return false;
    }
    return true;
  });
}

type UnconfirmedStopOutcomeKind =
  | 'signed_stop_unconfirmed'
  | 'signed_loss'
  | 'unsigned_local_fallback';

const ACTIVE_STOP_LOSS_REASONS = new Set(['lane_dropped', 'lease_expired', 'progress_timeout']);

function classifyUnconfirmedStopOutcome(
  role: Role,
  tunnelState: SyntheticFixtureReport['tunnelState'],
  end: TunnelEndStatus | null,
  expectedDigest: string,
): UnconfirmedStopOutcomeKind | null {
  if (!end || expectedDigest.length === 0) return null;
  if (tunnelState !== 'stopped' && tunnelState !== 'expired') return null;
  if (
    end.state !== tunnelState ||
    end.confirmed !== false ||
    end.digest !== expectedDigest ||
    end.reason === 'stop_confirmed'
  ) {
    return null;
  }
  if (end.signedEnded) {
    if (!isSafePositiveInt(end.endedMs)) return null;
    if (end.reason === 'stop_unconfirmed') {
      return end.state === 'stopped' ? 'signed_stop_unconfirmed' : null;
    }
    if (ACTIVE_STOP_LOSS_REASONS.has(end.reason)) {
      return end.state === 'expired' ? 'signed_loss' : null;
    }
    return null;
  }
  if (end.endedMs !== null) return null;
  if (end.state === 'stopped') {
    const expectedFallbackReason = role === 'viewer' ? 'local_stop' : 'remote_stop';
    return end.reason === expectedFallbackReason ? 'unsigned_local_fallback' : null;
  }
  if (end.state === 'expired') {
    return ACTIVE_STOP_LOSS_REASONS.has(end.reason) ? 'unsigned_local_fallback' : null;
  }
  return null;
}

function assertStrictConfirmedStopEnd(
  report: SyntheticFixtureReport,
  expectedDigest: string,
): void {
  expect(report.tunnelState).toBe('stopped');
  expect(report.end).not.toBeNull();
  expect(report.end?.state).toBe('stopped');
  expect(report.end?.reason).toBe('stop_confirmed');
  expect(report.end?.confirmed).toBe(true);
  expect(report.end?.signedEnded).toBe(true);
  expect(report.end?.digest).toBe(expectedDigest);
  expect(isSafePositiveInt(report.end?.endedMs)).toBe(true);
  expect(report.counters.cleanupCalls).toBe(1);
  expect(report.counters.cleanupFailures).toBe(0);
}

function hasBothLocalAndPeerRenewalGrants(history: readonly GrantObservation[]): {
  readonly sawLocalRenewal: boolean;
  readonly sawPeerRenewalWithSameLocalSeq: boolean;
  readonly strictlyIncreasingPositive: boolean;
} {
  let sawLocalRenewal = false;
  let sawPeerRenewalWithSameLocalSeq = false;
  let strictlyIncreasingPositive = history.length > 0;
  let prevSeq = 0;

  for (let i = 0; i < history.length; i++) {
    const cur = history[i];
    if (
      !cur ||
      cur.sequence <= prevSeq ||
      cur.sequence < 1 ||
      cur.ttlRemainingMs < 1 ||
      cur.ttlRemainingMs > MAX_LEASE_TTL_MS
    ) {
      strictlyIncreasingPositive = false;
      break;
    }
    prevSeq = cur.sequence;
    if (i > 0) {
      const prev = history[i - 1];
      if (prev) {
        if (cur.localLeaseSeq > prev.localLeaseSeq && cur.peerLeaseSeq === prev.peerLeaseSeq) {
          sawLocalRenewal = true;
        }
        if (cur.peerLeaseSeq > prev.peerLeaseSeq && cur.localLeaseSeq === prev.localLeaseSeq) {
          sawPeerRenewalWithSameLocalSeq = true;
        }
      }
    }
  }
  return { sawLocalRenewal, sawPeerRenewalWithSameLocalSeq, strictlyIncreasingPositive };
}

function assertProgressClippedLeaseSchedule(
  leases: readonly ObservedLeaseMetadata[],
  expectedRole: Role,
  expectedDigest: string,
): { readonly firstIssuedMs: number; readonly finalExpiresMs: number } {
  expect(leases.length).toBeGreaterThanOrEqual(4);
  for (let i = 0; i < leases.length; i++) {
    const cur = leases[i];
    expect(cur).toBeDefined();
    if (!cur) {
      throw new Error('Missing lease metadata entry');
    }
    expect(cur.role).toBe(expectedRole);
    expect(cur.digest).toBe(expectedDigest);
    expect(cur.seq).toBe(i + 1);
    expect(cur.ttlMs).toBeGreaterThanOrEqual(1);
    expect(cur.ttlMs).toBeLessThanOrEqual(MAX_LEASE_TTL_MS);
    if (i > 0) {
      const prev = leases[i - 1];
      expect(prev).toBeDefined();
      if (prev) {
        expect(cur.expiresMs).toBeGreaterThanOrEqual(prev.expiresMs);
      }
    }
  }

  const first = leases[0];
  const secondLast = leases[leases.length - 2];
  const last = leases[leases.length - 1];
  if (!first || !secondLast || !last) {
    throw new Error('Expected at least four sequential lease entries');
  }

  const finalExpiresMs = last.expiresMs;
  expect(first.expiresMs).toBeLessThan(finalExpiresMs);

  const unclipped = leases.filter((l) => l.expiresMs < finalExpiresMs);
  const clipped = leases.filter((l) => l.expiresMs === finalExpiresMs);
  expect(unclipped.length + clipped.length).toBe(leases.length);
  expect(unclipped.length).toBeGreaterThanOrEqual(2);
  expect(clipped.length).toBeGreaterThanOrEqual(2);

  expect(secondLast.expiresMs).toBe(finalExpiresMs);
  expect(last.expiresMs).toBe(finalExpiresMs);
  expect(last.seq).toBe(secondLast.seq + 1);
  expect(secondLast.ttlMs).toBeLessThan(MAX_LEASE_TTL_MS);
  expect(last.ttlMs).toBeLessThan(secondLast.ttlMs);
  for (let i = 1; i < clipped.length; i++) {
    const prevClipped = clipped[i - 1];
    const curClipped = clipped[i];
    if (prevClipped && curClipped) {
      expect(curClipped.ttlMs).toBeLessThan(prevClipped.ttlMs);
    }
  }

  const firstIssuedMs = first.expiresMs - first.ttlMs;
  const gatewayCutoffSpanMs = finalExpiresMs - firstIssuedMs;
  expect(gatewayCutoffSpanMs).toBeGreaterThanOrEqual(6_800);
  expect(gatewayCutoffSpanMs).toBeLessThanOrEqual(8_000);

  return { firstIssuedMs, finalExpiresMs };
}

async function createIsolatedRoleContext(
  browser: Browser,
  origin: string,
  cookie: ParsedFixtureCookie,
  options: SyntheticFixtureOptions,
  installMediaDisconnectHook = false,
): Promise<{ readonly context: BrowserContext; readonly page: Page }> {
  if (!LOOPBACK_HTTPS_ORIGIN_RE.test(origin)) {
    throw new Error('Refusing ignoreHTTPSErrors on non-loopback origin');
  }
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  await context.addCookies([cookie]);
  await context.addInitScript(
    ([opts, withDisconnectHook]) => {
      const w = window as FixtureBrowserWindow & {
        __FRONTERA_FIXTURE_OPTIONS__?: SyntheticFixtureOptions;
        RTCPeerConnection?: typeof RTCPeerConnection;
      };
      w.__FRONTERA_FIXTURE_OPTIONS__ = opts;
      w.__rtcCreatedCount = 0;
      const OrigRtc = w.RTCPeerConnection;
      if (typeof OrigRtc === 'function') {
        const WrappedRtc = function (this: unknown, ...args: ConstructorParameters<typeof RTCPeerConnection>) {
          w.__rtcCreatedCount = (w.__rtcCreatedCount ?? 0) + 1;
          return new OrigRtc(...args);
        } as unknown as typeof RTCPeerConnection;
        WrappedRtc.prototype = OrigRtc.prototype;
        Object.setPrototypeOf(WrappedRtc, OrigRtc);
        w.RTCPeerConnection = WrappedRtc;
      }
      if (withDisconnectHook) {
        const OrigWs = window.WebSocket;
        let trackedMediaSocket: WebSocket | null = null;
        const WrappedWs = function (this: unknown, url: string | URL, protocols?: string | string[]) {
          const sock = protocols !== undefined ? new OrigWs(url, protocols) : new OrigWs(url);
          if (String(url).endsWith('/frontera/v2/media')) {
            trackedMediaSocket = sock;
          }
          return sock;
        } as unknown as typeof WebSocket;
        WrappedWs.prototype = OrigWs.prototype;
        Object.setPrototypeOf(WrappedWs, OrigWs);
        Object.defineProperties(WrappedWs, {
          CONNECTING: { value: OrigWs.CONNECTING },
          OPEN: { value: OrigWs.OPEN },
          CLOSING: { value: OrigWs.CLOSING },
          CLOSED: { value: OrigWs.CLOSED },
        });
        window.WebSocket = WrappedWs;
        w.__dropMediaSocket = (): boolean => {
          if (!trackedMediaSocket || trackedMediaSocket.readyState !== OrigWs.OPEN) {
            return false;
          }
          trackedMediaSocket.close();
          return true;
        };
      }
    },
    [options, installMediaDisconnectHook] as const,
  );
  const page = await context.newPage();
  return { context, page };
}

test.describe('Tunnel transport unit contracts', () => {
  test('rejects duplicate and escaped-alias JSON keys across control, envelope, signed body, nested structures, and encrypted input', async () => {
    await sodium.ready;

    // Valid baseline payloads including sibling keys and distinct nesting depths.
    const validNested = parseUniqueJson('{"outer":{"id":1},"items":[{"id":1},{"id":2}],"id":0}');
    expect(validNested).not.toBeNull();
    expect(validNested?.value).toEqual({
      outer: { id: 1 },
      items: [{ id: 1 }, { id: 2 }],
      id: 0,
    });

    // Direct, escaped-Unicode, nested object, array-nested object, and __proto__ duplicate keys.
    expect(parseUniqueJson('{"a":1,"a":2}')).toBeNull();
    expect(parseUniqueJson('{"type":"ready","\\u0074ype":"challenge"}')).toBeNull();
    expect(parseUniqueJson('{"nested":{"key":1,"\\u006b\\u0065\\u0079":2}}')).toBeNull();
    expect(parseUniqueJson('{"arr":[{"dup":true,"\\u0064up":false}]}')).toBeNull();
    expect(parseUniqueJson('{"__proto__":1,"\\u005f_proto__":2}')).toBeNull();
    expect(parseUniqueJson('{"slash":"ok","\\/" : 1, "/" : 2}')).toBeNull();

    // Bounded size and bounded depth.
    expect(parseUniqueJson('{"a":"123456"}', 8)).toBeNull();
    const tooDeep =
      '['.repeat(MAX_STRICT_JSON_DEPTH + 1) + '0' + ']'.repeat(MAX_STRICT_JSON_DEPTH + 1);
    expect(parseUniqueJson(tooDeep)).toBeNull();
    const atLimit = '['.repeat(MAX_STRICT_JSON_DEPTH) + '0' + ']'.repeat(MAX_STRICT_JSON_DEPTH);
    expect(parseUniqueJson(atLimit)?.value).toBeTruthy();

    // 1. Server control frames.
    expect(parseServerControlFrame('{"type":"ready"}')).toEqual({ kind: 'ready' });
    expect(parseServerControlFrame('{"type":"ready","type":"ready"}')).toEqual({ kind: 'invalid' });
    expect(parseServerControlFrame('{"type":"ready","\\u0074ype":"ready"}')).toEqual({
      kind: 'invalid',
    });
    const validNonce = toBase64Url(sodium.randombytes_buf(32));
    expect(parseServerControlFrame(`{"type":"challenge","nonce":"${validNonce}"}`)).toEqual({
      kind: 'challenge',
      nonce: validNonce,
    });
    expect(
      parseServerControlFrame(
        `{"type":"challenge","nonce":"${validNonce}","\\u006eonce":"${validNonce}"}`,
      ),
    ).toEqual({ kind: 'invalid' });

    // 2 & 3. Signed outer envelope and signed inner body (even with a valid Ed25519 signature over duplicate-key bytes).
    const authKeys = sodium.crypto_sign_keypair();
    const digestB64 = toBase64Url(sodium.randombytes_buf(32));
    const validSigned = signJsonEnvelope(
      {
        type: TYPE_ENDED,
        digest: digestB64,
        reason: 'stop_confirmed',
        confirmed: true,
        endedMs: Date.now(),
      },
      authKeys.privateKey,
    );
    const verifiedValid = verifySignedEnvelope(validSigned, authKeys.publicKey);
    expect(verifiedValid).not.toBeNull();

    const parsedOuter = JSON.parse(validSigned) as { body: string; signature: string };
    const dupOuterDirect = `{"body":"${parsedOuter.body}","signature":"${parsedOuter.signature}","body":"${parsedOuter.body}"}`;
    const dupOuterEscaped = `{"body":"${parsedOuter.body}","signature":"${parsedOuter.signature}","\\u0062ody":"${parsedOuter.body}"}`;
    expect(parseServerControlFrame(dupOuterDirect)).toEqual({ kind: 'invalid' });
    expect(verifySignedEnvelope(dupOuterDirect, authKeys.publicKey)).toBeNull();
    expect(verifySignedEnvelope(dupOuterEscaped, authKeys.publicKey)).toBeNull();

    const forgedDuplicateBodyBytes = encodeUtf8(
      `{"type":"${TYPE_ENDED}","digest":"${digestB64}","reason":"hard_expiry","\\u0072eason":"stop_confirmed","confirmed":true,"endedMs":1700000000000}`,
    );
    const validSigOverDupBody = sodium.crypto_sign_detached(
      forgedDuplicateBodyBytes,
      authKeys.privateKey,
    );
    const dupBodyEnvelope = JSON.stringify({
      body: toBase64Url(forgedDuplicateBodyBytes),
      signature: toBase64Url(validSigOverDupBody),
    });
    expect(verifySignedEnvelope(dupBodyEnvelope, authKeys.publicKey)).toBeNull();

    const nestedDupBodyBytes = encodeUtf8('{"type":"custom","nested":{"x":1,"\\u0078":2}}');
    const validSigOverNestedDup = sodium.crypto_sign_detached(
      nestedDupBodyBytes,
      authKeys.privateKey,
    );
    const nestedDupEnvelope = JSON.stringify({
      body: toBase64Url(nestedDupBodyBytes),
      signature: toBase64Url(validSigOverNestedDup),
    });
    expect(verifySignedEnvelope(nestedDupEnvelope, authKeys.publicKey)).toBeNull();

    // 4. Encrypted input payload decoding.
    expect(decodeValidatedInput(encodeUtf8('{"type":"move","x":120,"y":340}'))).toEqual({
      type: 'move',
      x: 120,
      y: 340,
    });
    expect(decodeValidatedInput(encodeUtf8('{"type":"move","x":1,"y":2,"x":999}'))).toBeNull();
    expect(
      decodeValidatedInput(encodeUtf8('{"type":"move","x":1,"y":2,"\\u0078":999}')),
    ).toBeNull();
    expect(
      decodeValidatedInput(
        encodeUtf8('{"type":"button","button":0,"down":true,"\\u0064own":false}'),
      ),
    ).toBeNull();

    // Signed terminal outcomes allow only the 7 Go authority reasons (rejecting first_frame_timeout).
    const allowedReasons = [
      'join_timeout',
      'progress_timeout',
      'lease_expired',
      'hard_expiry',
      'lane_dropped',
      'stop_confirmed',
      'stop_unconfirmed',
    ] as const;
    for (const reason of allowedReasons) {
      const confirmed = reason === 'stop_confirmed';
      const verifiedReason = verifyEndedNoticePayload(
        {
          type: TYPE_ENDED,
          digest: digestB64,
          reason,
          confirmed,
          endedMs: 1_700_000_000_000,
        },
        digestB64,
      );
      expect(verifiedReason?.reason).toBe(reason);
    }
    expect(
      verifyEndedNoticePayload(
        {
          type: TYPE_ENDED,
          digest: digestB64,
          reason: 'first_frame_timeout',
          confirmed: false,
          endedMs: 1_700_000_000_000,
        },
        digestB64,
      ),
    ).toBeNull();

    // Unconfirmed-stop contract classification distinguishes signed stop_unconfirmed, signed loss, and unsigned local fallback.
    expect(
      classifyUnconfirmedStopOutcome(
        'viewer',
        'stopped',
        {
          state: 'stopped',
          reason: 'stop_unconfirmed',
          confirmed: false,
          signedEnded: true,
          digest: digestB64,
          endedMs: 1_700_000_000_000,
        },
        digestB64,
      ),
    ).toBe('signed_stop_unconfirmed');
    for (const lossReason of ['lane_dropped', 'lease_expired', 'progress_timeout'] as const) {
      expect(
        classifyUnconfirmedStopOutcome(
          'host',
          'expired',
          {
            state: 'expired',
            reason: lossReason,
            confirmed: false,
            signedEnded: true,
            digest: digestB64,
            endedMs: 1_700_000_000_000,
          },
          digestB64,
        ),
      ).toBe('signed_loss');
      expect(
        classifyUnconfirmedStopOutcome(
          'host',
          'expired',
          {
            state: 'expired',
            reason: lossReason,
            confirmed: false,
            signedEnded: false,
            digest: digestB64,
            endedMs: null,
          },
          digestB64,
        ),
      ).toBe('unsigned_local_fallback');
    }
    expect(
      classifyUnconfirmedStopOutcome(
        'viewer',
        'stopped',
        {
          state: 'stopped',
          reason: 'local_stop',
          confirmed: false,
          signedEnded: false,
          digest: digestB64,
          endedMs: null,
        },
        digestB64,
      ),
    ).toBe('unsigned_local_fallback');
    expect(
      classifyUnconfirmedStopOutcome(
        'host',
        'stopped',
        {
          state: 'stopped',
          reason: 'remote_stop',
          confirmed: false,
          signedEnded: false,
          digest: digestB64,
          endedMs: null,
        },
        digestB64,
      ),
    ).toBe('unsigned_local_fallback');

    // Reject confirmed, mismatched state/reason/flags, wrong digest, and unrelated errors/timeouts.
    expect(
      classifyUnconfirmedStopOutcome(
        'viewer',
        'stopped',
        {
          state: 'stopped',
          reason: 'stop_confirmed',
          confirmed: true,
          signedEnded: true,
          digest: digestB64,
          endedMs: 1_700_000_000_000,
        },
        digestB64,
      ),
    ).toBeNull();
    expect(
      classifyUnconfirmedStopOutcome(
        'host',
        'stopped',
        {
          state: 'stopped',
          reason: 'lane_dropped',
          confirmed: false,
          signedEnded: false,
          digest: digestB64,
          endedMs: null,
        },
        digestB64,
      ),
    ).toBeNull();
    expect(
      classifyUnconfirmedStopOutcome(
        'viewer',
        'expired',
        {
          state: 'expired',
          reason: 'stop_unconfirmed',
          confirmed: false,
          signedEnded: true,
          digest: digestB64,
          endedMs: 1_700_000_000_000,
        },
        digestB64,
      ),
    ).toBeNull();
    expect(
      classifyUnconfirmedStopOutcome(
        'viewer',
        'stopped',
        {
          state: 'stopped',
          reason: 'stop_unconfirmed',
          confirmed: false,
          signedEnded: false,
          digest: digestB64,
          endedMs: null,
        },
        digestB64,
      ),
    ).toBeNull();
    expect(
      classifyUnconfirmedStopOutcome(
        'viewer',
        'stopped',
        {
          state: 'stopped',
          reason: 'local_stop',
          confirmed: false,
          signedEnded: false,
          digest: digestB64,
          endedMs: 1_700_000_000_000,
        },
        digestB64,
      ),
    ).toBeNull();
    expect(
      classifyUnconfirmedStopOutcome(
        'viewer',
        'stopped',
        {
          state: 'stopped',
          reason: 'stop_unconfirmed',
          confirmed: false,
          signedEnded: true,
          digest: digestB64,
          endedMs: null,
        },
        digestB64,
      ),
    ).toBeNull();
    expect(
      classifyUnconfirmedStopOutcome(
        'viewer',
        'stopped',
        {
          state: 'stopped',
          reason: 'remote_stop',
          confirmed: false,
          signedEnded: false,
          digest: digestB64,
          endedMs: null,
        },
        digestB64,
      ),
    ).toBeNull();
    for (const unrelated of [
      'join_timeout',
      'first_frame_timeout',
      'hard_expiry',
      'cleanup_failed',
      'callback_error',
      'crypto_error',
      'unsolicited_lease',
    ] as const) {
      expect(
        classifyUnconfirmedStopOutcome(
          'host',
          'expired',
          {
            state: 'expired',
            reason: unrelated,
            confirmed: false,
            signedEnded: true,
            digest: digestB64,
            endedMs: 1_700_000_000_000,
          },
          digestB64,
        ),
      ).toBeNull();
      expect(
        classifyUnconfirmedStopOutcome(
          'host',
          'stopped',
          {
            state: 'stopped',
            reason: unrelated,
            confirmed: false,
            signedEnded: false,
            digest: digestB64,
            endedMs: null,
          },
          digestB64,
        ),
      ).toBeNull();
    }
  });

  test('emits strictly increasing positive grants across local and peer lease renewals for native-style consumers', async () => {
    await sodium.ready;

    // Direct StrictGrantConsumer invariants.
    const consumer = new StrictGrantConsumer();
    expect(consumer.accept(0, 1_000, 100)).toBe(false);
    expect(consumer.accept(1, 0, 100)).toBe(false);
    expect(consumer.accept(1, MAX_LEASE_TTL_MS + 1, 100)).toBe(false);
    expect(consumer.accept(1, 2_000, 100, 1, 1)).toBe(true);
    expect(consumer.accept(1, 2_000, 200, 1, 2)).toBe(false); // Rejects repeated localLeaseSeq on peer renewal.
    expect(consumer.accept(2, 1_800, 200, 1, 2)).toBe(true);
    expect(consumer.snapshot(300).rejectedCount).toBe(4);
    expect(consumer.snapshot(300).acceptedCount).toBe(2);

    // Exact-deadline expiry via isActive latches permanently and blocks all later grants.
    expect(consumer.isActive(1_999)).toBe(true);
    expect(consumer.remainingMs(1_999)).toBe(1);
    expect(consumer.isActive(2_000)).toBe(false);
    expect(consumer.remainingMs(2_000)).toBe(0);
    expect(consumer.accept(3, 1_500, 2_000, 2, 2)).toBe(false);
    expect(consumer.accept(4, 1_500, 1_500, 2, 3)).toBe(false);
    expect(consumer.isActive(1_500)).toBe(false);

    // Late renewal at exact deadline and past deadline without intermediate isActive latches permanently.
    const exactLateConsumer = new StrictGrantConsumer();
    expect(exactLateConsumer.accept(1, 1_000, 500, 1, 1)).toBe(true);
    expect(exactLateConsumer.accept(2, 1_000, 1_500, 2, 1)).toBe(false); // Exact deadline 1500 without isActive.
    expect(exactLateConsumer.accept(3, 1_000, 1_200, 2, 2)).toBe(false);
    expect(exactLateConsumer.accept(4, 1_000, 1_501, 3, 2)).toBe(false);
    expect(exactLateConsumer.isActive(1_200)).toBe(false);

    const pastLateConsumer = new StrictGrantConsumer();
    expect(pastLateConsumer.accept(1, 1_000, 500, 1, 1)).toBe(true);
    expect(pastLateConsumer.accept(2, 1_000, 1_750, 2, 1)).toBe(false); // Past deadline without isActive.
    expect(pastLateConsumer.accept(3, 1_000, 1_751, 3, 1)).toBe(false);
    expect(pastLateConsumer.isActive(1_751)).toBe(false);

    // Revocation latches permanently (both while active and before first grant) and blocks all later grants.
    const revokedActiveConsumer = new StrictGrantConsumer();
    expect(revokedActiveConsumer.accept(1, 2_000, 100, 1, 1)).toBe(true);
    expect(revokedActiveConsumer.isActive(250)).toBe(true);
    revokedActiveConsumer.revoke();
    expect(revokedActiveConsumer.isActive(250)).toBe(false);
    expect(revokedActiveConsumer.remainingMs(250)).toBe(0);
    expect(revokedActiveConsumer.accept(2, 2_000, 250, 2, 1)).toBe(false);
    expect(revokedActiveConsumer.accept(3, 2_000, 300, 2, 2)).toBe(false);
    expect(revokedActiveConsumer.isActive(300)).toBe(false);

    const revokedInitialConsumer = new StrictGrantConsumer();
    revokedInitialConsumer.revoke();
    expect(revokedInitialConsumer.accept(1, 1_000, 100, 1, 1)).toBe(false);
    expect(revokedInitialConsumer.isActive(100)).toBe(false);

    // Exercise tunnel-client.ts emitGrantIfLive across interleaved peer and local renewals signed by a real Ed25519 authority key.
    const viewerNativeConsumer = new StrictGrantConsumer();
    const hostNativeConsumer = new StrictGrantConsumer();

    await withPairedLoopbackHarness(
      {
        initialViewerTtlMs: 2_400,
        initialHostTtlMs: 2_400,
        makeCallbacks: (getViewerSession, getHostSession, recordError) => ({
          viewer: {
            onGrant: (seq, rem) => {
              const snap = getViewerSession()?.getSnapshot();
              if (
                !viewerNativeConsumer.accept(
                  seq,
                  rem,
                  performance.now(),
                  snap?.localLeaseSeq ?? 0,
                  snap?.peerLeaseSeq ?? 0,
                )
              ) {
                throw recordError('Viewer native grant consumer rejected grant');
              }
            },
          },
          host: {
            onGrant: (seq, rem) => {
              const snap = getHostSession()?.getSnapshot();
              if (
                !hostNativeConsumer.accept(
                  seq,
                  rem,
                  performance.now(),
                  snap?.localLeaseSeq ?? 0,
                  snap?.peerLeaseSeq ?? 0,
                )
              ) {
                throw recordError('Host native grant consumer rejected grant');
              }
            },
          },
        }),
      },
      async (harness) => {
        expect(harness.viewerSession.state).toBe('active');
        expect(harness.hostSession.state).toBe('active');
        expect(viewerNativeConsumer.snapshot().history).toHaveLength(1);
        expect(viewerNativeConsumer.snapshot().lastSequence).toBe(1);
        expect(hostNativeConsumer.snapshot().history).toHaveLength(1);
        expect(hostNativeConsumer.snapshot().lastSequence).toBe(1);

        // Advance past CHALLENGE_PACE_MS (800ms) and renew ONLY the host lease first (peer renewal for viewer!).
        await new Promise((resolve) => setTimeout(resolve, 830));
        harness.setLeaseTtlMs(1_500);
        harness.sendChallenge('host');
        harness.drainInboundQueue();

        const vAfterPeerRenew = viewerNativeConsumer.snapshot();
        expect(vAfterPeerRenew.rejectedCount).toBe(0);
        expect(vAfterPeerRenew.acceptedCount).toBe(2);
        expect(vAfterPeerRenew.lastSequence).toBe(2);
        expect(vAfterPeerRenew.history[1]?.localLeaseSeq).toBe(1);
        expect(vAfterPeerRenew.history[1]?.peerLeaseSeq).toBe(2);
        expect(vAfterPeerRenew.history[1]?.ttlRemainingMs).toBeLessThanOrEqual(1_500);
        expect(vAfterPeerRenew.history[1]?.ttlRemainingMs).toBeGreaterThanOrEqual(1);

        // Now renew the viewer lease with a tighter TTL (900ms) and verify min-of-both TTL and sequence 3.
        harness.setLeaseTtlMs(900);
        harness.sendChallenge('viewer');
        harness.drainInboundQueue();

        const vAfterLocalRenew = viewerNativeConsumer.snapshot();
        const hAfterPeerRenew = hostNativeConsumer.snapshot();
        expect(vAfterLocalRenew.rejectedCount).toBe(0);
        expect(vAfterLocalRenew.lastSequence).toBe(3);
        expect(vAfterLocalRenew.history[2]?.localLeaseSeq).toBe(2);
        expect(vAfterLocalRenew.history[2]?.peerLeaseSeq).toBe(2);
        expect(vAfterLocalRenew.history[2]?.ttlRemainingMs).toBeLessThanOrEqual(900);
        expect(vAfterLocalRenew.history[2]?.ttlRemainingMs).toBeGreaterThanOrEqual(1);

        expect(hAfterPeerRenew.rejectedCount).toBe(0);
        expect(hAfterPeerRenew.lastSequence).toBe(3);
        expect(hAfterPeerRenew.history[2]?.ttlRemainingMs).toBeLessThanOrEqual(900);
      },
    );
  });

  test('skips a screen update during a short upload backlog and resumes with the next frame after renewal', async () => {
    await sodium.ready;
    const frames: TunnelFrame[] = [];
    const sent: number[] = [];
    const painted: number[] = [];
    const jpeg = new Uint8Array(31_000);
    jpeg.set([0xff, 0xd8, 0xff, 0xe0]);
    jpeg.set([0xff, 0xd9], jpeg.length - 2);
    await withPairedLoopbackHarness({
      initialViewerTtlMs: 2_400,
      initialHostTtlMs: 2_400,
      allowClientStop: true,
      makeCallbacks: () => ({
        viewer: { onFrame: (frame) => { frames.push(frame); } },
        host: { hostProof: {
          onEvidence: () => true,
          onFrameSent: (sequence) => { sent.push(sequence); return true; },
          onFrameAcknowledged: (sequence) => { painted.push(sequence); return true; },
        } },
      }),
    }, async (harness) => {
      const { hostSession, viewerSession } = harness;
      const paint = (seq: number): void => {
        expect(hostSession.sendFrame(jpeg)).toBe(true);
        harness.drainInboundQueue();
        expect(frames).toHaveLength(seq);
        expect(frames.at(-1)?.sequence).toBe(seq);
        expect(frames.at(-1)?.present(() => true)).toBe(true);
        harness.drainInboundQueue();
      };
      paint(1);
      harness.setHostBufferedBytes(900_000);
      const available = hostSession.getSnapshot().canSendFrame;
      expect(hostSession.sendFrame(jpeg)).toBe(false);
      expect(hostSession.state).toBe('active');
      expect(available).toBe(false);
      expect(harness.stopRequests).toHaveLength(0);
      await new Promise((resolve) => setTimeout(resolve, 830));
      harness.sendChallenge('host');
      harness.drainInboundQueue();
      harness.sendChallenge('viewer');
      harness.drainInboundQueue();
      expect(viewerSession.getSnapshot().peerLeaseSeq).toBe(2);
      expect(hostSession.getSnapshot().peerLeaseSeq).toBe(2);
      expect(hostSession.getSnapshot().canSendFrame).toBe(false);
      harness.setHostBufferedBytes(0);
      expect(hostSession.getSnapshot().canSendFrame).toBe(true);
      paint(2);
      expect(sent).toEqual([1, 2]);
      expect(painted).toEqual([1, 2]);
      expect(viewerSession.getSnapshot().canSendInput).toBe(true);
      hostSession.stop();
      expect(hostSession.getSnapshot().canSendFrame).toBe(false);
      expect(hostSession.sendFrame(jpeg)).toBe(false);
    });
  });

  test('renews before the native cutoff when the two signed leases drift apart on a fast Windows clock', async () => {
    await sodium.ready;
    const epoch = Date.now();
    const clock = Object.getOwnPropertyDescriptor(globalThis.performance, 'now');
    const wall = Object.getOwnPropertyDescriptor(Date, 'now')!;
    const originalSchedule = globalThis.setTimeout;
    const originalCancel = globalThis.clearTimeout;
    const timers = new Map<number, { due: number; callback: () => void }>();
    let now = 0;
    let serial = 0;
    let cutoff = 0;
    let smallestMargin = Infinity;
    const grants: number[] = [];
    const jpeg = Uint8Array.of(0xff, 0xd8, 0xff, 0xd9);
    try {
      Object.defineProperty(Date, 'now', { configurable: true, value: () => epoch + now });
      Object.defineProperty(globalThis.performance, 'now', { configurable: true, value: () => 10_000 + now });
      globalThis.setTimeout = ((callback: () => void, delay = 0) => {
        timers.set(++serial, { due: now + Math.max(1, delay), callback });
        return serial;
      }) as unknown as typeof setTimeout;
      globalThis.clearTimeout = ((id: number) => { timers.delete(id); }) as typeof clearTimeout;
      await withPairedLoopbackHarness({
        initialHostTtlMs: 3_000,
        initialViewerTtlMs: 3_000,
        authorityBehindMs: 1_565,
        allowClientStop: true,
        makeCallbacks: () => ({
          viewer: { onFrame: (frame) => { frame.present(() => true); } },
          host: {
            hostProof: {
              onEvidence: () => true,
              onFrameSent: () => true,
              onFrameAcknowledged: () => true,
            },
            onGrant: (seq, ttl) => {
              if (cutoff) smallestMargin = Math.min(smallestMargin, cutoff - now);
              cutoff = now + ttl;
              grants.push(seq);
            },
          },
        }),
      }, (h) => {
        let requested = 0;
        // A challenge is available shortly after each host response. Viewer
        // work adds 102 ms per cycle, enough to drift through a whole period.
        for (now = 0; now <= 18_040; now += 2) {
          for (const [id, timer] of timers) {
            if (timer.due > now) continue;
            timers.delete(id);
            timer.callback();
            h.drainInboundQueue();
          }
          const seq = h.hostSession.getSnapshot().localLeaseSeq;
          if (seq > requested) {
            requested = seq;
            h.sendChallenge('host');
          }
          if (now && now % 902 === 0) h.sendChallenge('viewer');
          h.drainInboundQueue();
          if (now % 400 === 0) {
            expect(h.hostSession.sendFrame(jpeg)).toBe(true);
            h.drainInboundQueue();
          }
          if (cutoff <= now || cutoff > now + 1_435) {
            throw new Error(`Invalid native deadline ${cutoff} at ${now} ms`);
          }
        }
        expect(grants).toEqual(Array.from({ length: 21 }, (_, i) => i + 1));
        expect(smallestMargin).toBeGreaterThan(100);
        expect(h.stopRequests).toHaveLength(0);
        h.hostSession.stop();
      });
    } finally {
      globalThis.setTimeout = originalSchedule;
      globalThis.clearTimeout = originalCancel;
      Object.defineProperty(Date, 'now', wall);
      if (clock) Object.defineProperty(globalThis.performance, 'now', clock);
      else delete (globalThis.performance as unknown as Record<string, unknown>)['now'];
    }
  });

  test('viewer time uses the signed issue bound and charges the entire trip, sleep and clock changes', () => {
    const server = 1_900_000_000_000;
    const first = { seq: 1, nonce: 'verified', expiresMs: server + 2_999, ttlMs: 2_999 };
    expect(StaffLeaseClock.fromFirstReply(first, 500, server - 500)).toBeNull();
    expect(StaffLeaseClock.fromFirstReply(first, 500, server + 100)).toBeNull();
    const fast = server + 1_477;
    const clock = StaffLeaseClock.fromFirstReply(first, 500, fast)!;
    // A later signed lease is clipped by policy to 710 ms after the sample.
    // Receipt 200 ms after send leaves at most 410 ms, never another full TTL.
    const expires = server + 710;
    const budget = (mono: number, wall: number) =>
      clock.wallDeadline(expires, 500 + mono, fast + wall) - (fast + wall);
    expect(budget(200, 200)).toBe(410);
    expect(budget(200, -1_277)).toBe(410);
    expect(budget(200, 610)).toBe(0);
    expect(budget(610, 200)).toBe(0);
    expect(budget(611, 611)).toBeLessThan(0);
    const capped = StaffLeaseClock.fromFirstReply(first, 500, server + 2_500)!;
    expect(capped.wallDeadline(expires, 500, server + 2_500)).toBe(expires + 2_000);
    // Extra transit before issuance can only reduce the observed clock lead.
    const delayed = StaffLeaseClock.fromFirstReply({ ...first, expiresMs: first.expiresMs + 250 }, 500, fast)!;
    expect(delayed.wallDeadline(expires, 700, fast + 200)).toBe(fast + 360);
  });

  async function withFastViewer(
    fn: (h: PairedLoopbackHarness, at: (ms: number) => void, release: () => void,
         onHost: <T>(read: () => T) => T, nativeUntil: () => number) => void,
    pairedDelivery?: PairedLoopbackOptions['pairedDelivery'],
    pc?: { offset: number },
  ) {
    await sodium.ready;
    const epoch = Date.now();
    const wall = Object.getOwnPropertyDescriptor(Date, 'now')!;
    const mono = Object.getOwnPropertyDescriptor(globalThis.performance, 'now');
    let now = 0;
    let hostClock = false;
    const onHost = <T>(read: () => T): T => {
      hostClock = true;
      try { return read(); } finally { hostClock = false; }
    };
    let delayed: (() => void) | undefined;
    let until = 0;
    try {
      Object.defineProperty(Date, 'now', { configurable: true, value: () => epoch + now + (hostClock ? 0 : (pc?.offset ?? 1_477)) });
      Object.defineProperty(globalThis.performance, 'now', { configurable: true, value: () => 10_000 + now });
      await withPairedLoopbackHarness({
        initialHostTtlMs: 3_000, initialViewerTtlMs: 3_000, allowClientStop: true,
        authorityNow: () => epoch + now,
        deliverOnHostClock: onHost,
        pairedDelivery,
        forwardViewerLease: (seq, deliver) => {
          if (seq === 3) delayed = deliver;
          else deliver();
        },
        makeCallbacks: () => ({
          viewer: { staffViewer: true, ...(pc && { relayTime: { sentMono: 9_990, unixMs: epoch } }),
            onFrame: (frame) => { frame.present(() => true); } },
          host: { onGrant: (_, ttl) => { until = now + ttl; }, hostProof: { onEvidence: () => true, onFrameSent: () => true, onFrameAcknowledged: () => true } },
        }),
      }, (h) => fn(h, (ms) => { now = ms; }, () => {
        expect(delayed).toBeDefined();
        delayed!();
        delayed = undefined;
        h.drainInboundQueue();
      }, onHost, () => until));
    } finally {
      Object.defineProperty(Date, 'now', wall);
      if (mono) Object.defineProperty(globalThis.performance, 'now', mono);
      else delete (globalThis.performance as unknown as Record<string, unknown>)['now'];
    }
  }

  test('relay time bounds viewer leases despite PC offsets and wall changes', async () => {
    for (const seconds of [-900, -2, 2, 350, 900]) {
      const pc = { offset: seconds * 1000 };
      await withFastViewer((h, at) => {
        const snapshot = () => h.viewerSession.getSnapshot();
        expect(snapshot().state).toBe('active');
        expect(snapshot().localLeaseRemainingMs).toBeLessThanOrEqual(2_990);
        pc.offset = 1_800_000;
        at(400);
        h.sendChallenge('viewer');
        h.sendChallenge('host');
        h.drainInboundQueue();
        expect(snapshot().localLeaseSeq).toBe(2);
        pc.offset = -1_800_000;
        at(1_000);
        expect(snapshot().state).toBe('active');
        expect(snapshot().localLeaseRemainingMs).toBeLessThanOrEqual(2_390);
        at(3_390);
        expect(snapshot().state).toBe('stopping');
      }, undefined, pc);
    }
  });

  test('a host wake services one due nonce, never early or after the peer lease expires', async () => {
    await withFastViewer((h, at, _release, onHost) => {
      const service = () => onHost(() => h.hostSession.serviceHostTimers!());
      const snapshot = () => onHost(() => h.hostSession.getSnapshot());
      at(40);
      h.sendChallenge('host');
      h.drainInboundQueue();
      at(259);
      expect(service()?.pending).toBe(1);
      expect(snapshot().localLeaseSeq).toBe(1);
      at(450);
      expect(service()?.lateMs).toBe(190);
      h.drainInboundQueue();
      expect(service()?.pending).toBe(0);
      expect(snapshot().localLeaseSeq).toBe(2);
      expect(h.viewerSession.getSnapshot().peerLeaseSeq).toBe(2);
      at(470);
      h.sendChallenge('host');
      h.drainInboundQueue();
      at(3_000);
      expect(service()).toBeNull();
      expect(snapshot().state).toBe('stopping');
      expect(h.stopRequests).toEqual(['host']);
    });
  });

  test('a short grant after a 2400 ms return delay can be replaced before the next 500 ms wake', async () => {
    await withFastViewer((h, at, release, onHost, nativeUntil) => {
      const service = () => onHost(() => h.hostSession.serviceHostTimers!());
      at(400);
      h.sendChallenge('host');
      h.sendChallenge('viewer');
      h.drainInboundQueue();
      at(660);
      h.setLeaseTtlMs(2_875);
      h.sendChallenge('viewer');
      h.drainInboundQueue();
      at(3_050);
      h.setLeaseTtlMs(3_000);
      h.sendChallenge('host');
      h.drainInboundQueue();
      at(3_060);
      release();
      expect(nativeUntil()).toBe(3_535);
      at(3_070);
      h.sendChallenge('viewer');
      h.sendChallenge('host');
      h.drainInboundQueue();
      expect(nativeUntil()).toBe(3_535);
      // A coalesced timer may not run. Only bridge wakes are available.
      for (const time of [3_149, 3_249, 3_349, 3_449]) {
        at(time);
        service();
        h.drainInboundQueue();
      }
      expect(nativeUntil()).toBe(6_070);
      expect(h.stopRequests).toEqual([]);
    });
  });

  test('a verified viewer renewal can wake a delayed host response without a native pulse', async () => {
    await withFastViewer((h, at, _release, onHost) => {
      at(50);
      h.sendChallenge('host');
      h.drainInboundQueue();
      at(600);
      h.sendChallenge('viewer');
      h.drainInboundQueue();
      const host = onHost(() => h.hostSession.getSnapshot());
      expect([host.localLeaseSeq, host.peerLeaseSeq]).toEqual([2, 2]);
      expect(h.viewerSession.getSnapshot().peerLeaseSeq).toBe(2);
      expect(h.stopRequests).toEqual([]);
    });
  });

  test('a 1523 ms viewer window survives one delayed reply without granting a fresh TTL on arrival', async () => {
    await withFastViewer((h, at, release, onHost) => {
      expect(h.viewerSession.getSnapshot().localLeaseRemainingMs).toBe(1_523);
      at(400);
      h.sendChallenge('viewer');
      h.drainInboundQueue();
      expect(h.viewerSession.getSnapshot().localLeaseRemainingMs).toBe(2_900);
      at(800);
      h.sendChallenge('viewer');
      h.sendChallenge('host');
      h.drainInboundQueue();
      expect(h.viewerSession.getSnapshot().localLeaseSeq).toBe(2);
      at(2_150);
      release();
      const v = h.viewerSession.getSnapshot();
      expect(v.state).toBe('active');
      expect(v.localLeaseSeq).toBe(3);
      expect(v.localLeaseRemainingMs).toBe(1_550);
      expect(v.peerLeaseRemainingMs).toBe(1_550);
      expect(onHost(() => h.hostSession.getSnapshot().peerLeaseRemainingMs)).toBe(1_650);
      expect(h.stopRequests).toEqual([]);
      // A shorter signed grant is still binding.
      at(2_200);
      h.setLeaseTtlMs(610);
      h.sendChallenge('viewer');
      h.drainInboundQueue();
      expect(h.viewerSession.getSnapshot().localLeaseRemainingMs).toBe(510);
      at(2_710);
      expect(h.viewerSession.getSnapshot().state).toBe('stopping');
      expect(h.stopRequests).toEqual(['viewer']);
    });
  });

  test('a delayed renewal cannot revive an expired viewer or use the remaining peer budget', async () => {
    await withFastViewer((h, at, release) => {
      at(400);
      h.sendChallenge('viewer');
      h.drainInboundQueue();
      at(800);
      h.sendChallenge('viewer');
      h.sendChallenge('host');
      h.drainInboundQueue();
      at(3_300);
      release();
      const v = h.viewerSession.getSnapshot();
      expect(v.state).toBe('stopping');
      expect(v.localLeaseSeq).toBe(2);
      expect(v.localLeaseRemainingMs).toBe(0);
      expect(v.canSendInput).toBe(false);
      expect(h.stopRequests).toEqual(['viewer']);
    });
  });

  test('the viewer renews early enough for a 2500 ms reply gap and charges the full gap', async () => {
    await withFastViewer((h, at, release) => {
      at(260);
      h.sendChallenge('viewer');
      h.drainInboundQueue();
      expect(h.viewerSession.getSnapshot().localLeaseSeq).toBe(2);
      at(520);
      h.sendChallenge('viewer');
      h.sendChallenge('host');
      h.drainInboundQueue();
      expect(h.viewerSession.getSnapshot().localLeaseSeq).toBe(2);
      at(3_020);
      release();
      const v = h.viewerSession.getSnapshot();
      expect(v.state).toBe('active');
      expect(v.localLeaseSeq).toBe(3);
      expect(v.localLeaseRemainingMs).toBe(400);
      expect(h.stopRequests).toEqual([]);
    });
  });

  test('a visible viewer can wake a deferred timer exactly once and cannot outlive Stop', async () => {
    const originals = ['document', 'requestAnimationFrame', 'cancelAnimationFrame'].map(
      (name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)] as const);
    const ticks = new Map<number, FrameRequestCallback>();
    let id = 0;
    try {
      Object.defineProperties(globalThis, {
        document: { configurable: true, value: { hidden: false } },
        requestAnimationFrame: { configurable: true, value: (cb: FrameRequestCallback) => {
          ticks.set(++id, cb);
          return id;
        } },
        cancelAnimationFrame: { configurable: true, value: (key: number) => ticks.delete(key) },
      });
      await withFastViewer((h, at) => {
        const paint = (ms: number) => {
          at(ms);
          expect(ticks.size).toBe(1);
          const callback = ticks.get(id)!;
          ticks.delete(id);
          callback(ms);
          h.drainInboundQueue();
        };
        at(40);
        h.sendChallenge('viewer');
        h.drainInboundQueue();
        paint(259);
        expect(h.viewerSession.getSnapshot().localLeaseSeq).toBe(1);
        paint(260);
        paint(530);
        expect(h.viewerSession.getSnapshot().localLeaseSeq).toBe(2);
        const stale = ticks.get(id)!;
        h.viewerSession.stop();
        expect(ticks.size).toBe(0);
        stale(560);
        expect(ticks.size).toBe(0);
        expect(h.stopRequests).toEqual(['viewer']);
      });
    } finally {
      for (const [name, original] of originals) {
        if (original) Object.defineProperty(globalThis, name, original);
        else Reflect.deleteProperty(globalThis, name);
      }
    }
  });

  test('two delayed originals cannot repeat a copied renewal or reset its cutoff', async () => {
    const responses: Array<(lane: 'control' | 'media') => void> = [];
    await withFastViewer((h, at) => {
      at(300);
      h.sendChallenge('viewer');
      h.drainInboundQueue();
      expect(responses).toHaveLength(1);
      for (const [i, now] of [750, 1200, 1650, 2100].entries()) {
        at(now);
        responses[i]!('media');
        h.drainInboundQueue();
        expect(h.viewerSession.getSnapshot().localLeaseSeq).toBe(i + 2);
        expect(responses).toHaveLength(i + 2);
      }
      at(2200);
      const before = h.viewerSession.getSnapshot();
      for (const deliver of responses.slice(0, 4)) deliver('control');
      h.drainInboundQueue();
      const after = h.viewerSession.getSnapshot();
      expect(after.localLeaseSeq).toBe(5);
      expect(after.localLeaseRemainingMs).toBe(before.localLeaseRemainingMs);
      expect(responses).toHaveLength(5);
      expect(h.stopRequests).toEqual([]);
      h.viewerSession.stop();
      // Stop closes media immediately. The last in-flight control reply
      // may still arrive and must drain without responding to its nonce.
      responses[4]!('control');
      h.drainInboundQueue();
      expect(h.viewerSession.state).toBe('stopping');
      expect(h.stopRequests).toEqual(['viewer']);
      expect(responses).toHaveLength(5);
    }, (_, wire, send) => responses.push(lane => send(lane, wire)));
  });

  for (const fault of ['same socket', 'third copy', 'different challenge', 'bad signature', 'ready', 'expired'] as const) {
    test(`paired viewer rejects ${fault}`, async () => {
      let deliver!: (lane: 'control' | 'media', change?: (wire: string) => string) => void;
      await withFastViewer((h, at) => {
        at(310);
        h.sendChallenge('viewer');
        h.drainInboundQueue();
        if (fault === 'bad signature') deliver('media', s => s.replace(/"signature":"[^"]+"/, '"signature":"bad"'));
        else if (fault === 'ready') deliver('media', s => s.replace(/\n[^\n]+\n/, '\n{"type":"ready"}\n'));
        else if (fault === 'expired') {
          at(3100);
          deliver('media');
        } else {
          deliver('control');
          h.drainInboundQueue();
          expect(h.viewerSession.getSnapshot().localLeaseSeq).toBe(2);
          expect(h.stopRequests).toEqual([]);
          if (fault === 'different challenge') {
            deliver('media', s => s.slice(0, s.lastIndexOf('\n') + 1) +
              JSON.stringify({ type: 'challenge', nonce: toBase64Url(sodium.randombytes_buf(32)) }));
          } else {
            if (fault === 'third copy') deliver('media');
            deliver('control');
          }
        }
        h.drainInboundQueue();
        expect(h.viewerSession.state).toBe('stopping');
        expect(h.stopRequests).toContain('viewer');
      }, (_, wire, send) => { deliver = (lane, change) => send(lane, change ? change(wire) : wire); });
    });
  }

  test('an authenticated peer renewal services a deferred viewer timer once at the normal pace', async () => {
    await withFastViewer((h, at) => {
      // No timers run during this synchronous test.
      at(40);
      h.sendChallenge('viewer');
      h.drainInboundQueue();
      expect(h.viewerSession.getSnapshot().localLeaseSeq).toBe(1);
      at(450);
      h.sendChallenge('host');
      h.drainInboundQueue();
      expect(h.viewerSession.getSnapshot().localLeaseSeq).toBe(2);
      at(900);
      h.sendChallenge('host');
      h.drainInboundQueue();
      expect(h.viewerSession.getSnapshot().localLeaseSeq).toBe(2);
      expect(h.stopRequests).toEqual([]);
    });
  });

  test('staff viewer renews in time for a fast host across a short delay and stops on a longer outage',
    () => checkStaffRenewal('viewer'));
  test('staff host renews across a 2400 ms one-way delay but the viewer still expires on a longer outage',
    () => checkStaffRenewal('host'));

  async function checkStaffRenewal(sender: 'viewer' | 'host') {
    const downstream = sender === 'host';
    const skew = downstream ? 50 : 1_610;
    const holdAt = downstream ? 3_950 : 3_760;
    const releaseAt = downstream ? 6_350 : 4_660;
    const outageAt = downstream ? 7_900 : 6_100;
    // The last replies before the outages were issued at 7800 and 5980.
    // Their original budgets of 2950 and 1390 ms still apply exactly.
    const expectedStopAt = downstream ? 10_750 : 7_370;
    const observations: unknown[] = [];
    await sodium.ready;
    const epoch = Date.now();
    const clock = Object.getOwnPropertyDescriptor(globalThis.performance, 'now');
    const wall = Object.getOwnPropertyDescriptor(Date, 'now')!;
    const originalSchedule = globalThis.setTimeout;
    const originalCancel = globalThis.clearTimeout;
    const timers = new Map<number, { due: number; callback: () => void }>();
    const held: Array<() => void> = [];
    const challenges: number[] = [];
    let now = 0;
    const forward = (deliver: () => void) => {
      if ((now >= holdAt && now < releaseAt) || now >= outageAt) held.push(deliver);
      else deliver();
    };
    let serial = 0;
    let cutoff = 0;
    try {
      Object.defineProperty(Date, 'now', { configurable: true, value: () => epoch + now });
      Object.defineProperty(globalThis.performance, 'now', { configurable: true, value: () => 10_000 + now });
      globalThis.setTimeout = ((callback: () => void, delay = 0) => {
        timers.set(++serial, { due: now + Math.max(1, delay), callback });
        return serial;
      }) as unknown as typeof setTimeout;
      globalThis.clearTimeout = ((id: number) => { timers.delete(id); }) as typeof clearTimeout;
      await withPairedLoopbackHarness({
        initialHostTtlMs: 3_000, initialViewerTtlMs: 3_000, authorityBehindMs: skew,
        allowClientStop: true,
        forwardViewerMedia: (deliver) => downstream ? deliver() : forward(deliver),
        forwardHostMedia: (_, deliver) => downstream ? forward(deliver) : deliver(),
        makeCallbacks: () => ({
          viewer: {
            staffViewer: true,
            onCleanup: (reason, observation) => { observations.push({ reason, observation }); },
            onFrame: (frame) => { frame.present(() => true); },
          },
          host: {
            hostProof: { onEvidence: () => true, onFrameSent: () => true, onFrameAcknowledged: () => true },
            onGrant: (_, ttl) => { cutoff = now + ttl; },
          },
        }),
      }, (h) => {
        const requested = { host: 0, viewer: 0 };
        const receiver = downstream ? h.viewerSession : h.hostSession;
        for (now = 0; now <= expectedStopAt + 200; now += 10) {
          if (now === releaseAt) {
            expect(held.length).toBeGreaterThan(0);
            for (const deliver of held.splice(0)) deliver();
            h.drainInboundQueue();
          }
          for (const [id, timer] of timers) {
            if (timer.due > now) continue;
            timers.delete(id);
            timer.callback();
            h.drainInboundQueue();
          }
          if (receiver.state !== 'active') break;
          for (const s of [h.hostSession, h.viewerSession]) {
            const seq = s.getSnapshot().localLeaseSeq;
            if (seq <= requested[s.role]) continue;
            requested[s.role] = seq;
            if (s.role === sender) challenges.push(now);
            h.sendChallenge(s.role);
            h.drainInboundQueue();
          }
          // The downstream case holds the picture along with the renewal.
          // A stalled receiver cannot acknowledge additional pictures.
          if (now % 500 === 0 && (!downstream || h.hostSession.getSnapshot().canSendFrame)) {
            expect(h.hostSession.sendFrame(Uint8Array.of(0xff, 0xd8, 0xff, 0xd9))).toBe(true);
            h.drainInboundQueue();
          }
          if (now < outageAt && (cutoff <= now || cutoff > now + 3_000 - skew)) {
            throw new Error(`Native deadline ${cutoff} at ${now} ms`);
          }
        }
        expect(now).toBe(expectedStopAt);
        expect(h.stopRequests).toEqual([receiver.role]);
        if (downstream) expect(observations).toEqual([{
          reason: 'lease_expired',
          observation: { source: 'computer', elapsedMs: 2_950, windowMs: 2_950 },
        }]);
        const pace = 260;
        expect(challenges.every((t, i) => !i || t - challenges[i - 1]! >= pace)).toBe(true);
        expect(challenges.every((t, i) => i < 4 || t - challenges[i - 4]! > 1000)).toBe(true);
        // The receiver is stopped. Drop the backlog and check that it cannot
        // send a frame or an input after its cutoff.
        expect(held.length).toBeGreaterThan(0);
        if (downstream) expect(receiver.getSnapshot().canSendInput).toBe(false);
        else {
          expect(receiver.sendFrame(Uint8Array.of(0xff, 0xd8, 0xff, 0xd9))).toBe(false);
          expect(receiver.getSnapshot().canSendFrame).toBe(false);
        }
      });
    } finally {
      globalThis.setTimeout = originalSchedule;
      globalThis.clearTimeout = originalCancel;
      Object.defineProperty(Date, 'now', wall);
      if (clock) Object.defineProperty(globalThis.performance, 'now', clock);
      else delete (globalThis.performance as unknown as Record<string, unknown>)['now'];
    }
  }

  test('keeps signed renewals moving through a slow relay even with an empty local socket queue', async () => {
    await sodium.ready;
    const clock = Object.getOwnPropertyDescriptor(globalThis.performance, 'now');
    const wall = Object.getOwnPropertyDescriptor(Date, 'now')!;
    const epoch = Date.now();
    const queue: Array<{ arrival: number; deliver: () => void }> = [];
    const picture = (size: number) => {
      const jpeg = new Uint8Array(size);
      jpeg.set([0xff, 0xd8, 0xff, 0xe0]);
      jpeg.set([0xff, 0xd9], jpeg.length - 2);
      return jpeg;
    };
    let now = 0;
    let slow = false;
    let sent = 0;
    let painted = 0;
    let acknowledged = 0;
    let peak = 0;
    try {
      Object.defineProperty(Date, 'now', { configurable: true, value: () => epoch + now });
      Object.defineProperty(globalThis.performance, 'now', { configurable: true, value: () => 10_000 + now });
      await withPairedLoopbackHarness({
        initialViewerTtlMs: 2_400,
        initialHostTtlMs: 2_400,
        allowClientStop: true,
        // Model a drop to 240 kbit/s. The relay accepts the whole packet
        // immediately. It forwards the encrypted lease and picture records in order.
        forwardHostMedia: (bytes, deliver) => {
          if (!slow) return deliver();
          const start = Math.max(now, queue.at(-1)?.arrival ?? 0);
          queue.push({ arrival: start + Math.ceil(bytes / 30), deliver });
        },
        makeCallbacks: () => ({
          viewer: { onFrame: (frame) => { frame.present(() => { painted = frame.sequence; return true; }); } },
          host: { hostProof: {
            onEvidence: () => true,
            onFrameSent: (seq) => { sent = seq; return true; },
            onFrameAcknowledged: (seq) => { acknowledged = seq; return true; },
          } },
        }),
      }, (h) => {
        const host = h.hostSession;
        const viewer = h.viewerSession;
        expect(host.sendFrame(picture(220_000))).toBe(false);
        expect(host.sendFrame(picture(host.getSnapshot().frameBudgetBytes!))).toBe(true);
        h.drainInboundQueue();
        expect(acknowledged).toBe(1);
        slow = true;
        for (now = 20; now <= 19_800; now += 20) {
          while (queue.length && queue[0]!.arrival <= now) {
            queue.shift()!.deliver();
            h.drainInboundQueue();
          }
          if (now % 900 === 0) {
            h.sendChallenge('host');
            h.sendChallenge('viewer');
            h.drainInboundQueue();
          }
          // A menu animation produces fresh full-screen updates at each capture tick.
          if (now % 120 === 0 && now <= 18_000) {
            const { canSendFrame, frameBudgetBytes } = host.getSnapshot();
            expect(host.sendFrame(picture(93 * 1024))).toBe(false);
            expect(host.sendFrame(picture(canSendFrame ? frameBudgetBytes! : 4))).toBe(canSendFrame);
            peak = Math.max(peak, sent - acknowledged);
          }
          if (viewer.state !== 'active' || host.state !== 'active') break;
        }
        expect(viewer.state).toBe('active');
        expect(host.state).toBe('active');
        expect(viewer.getSnapshot().peerLeaseSeq).toBeGreaterThanOrEqual(12);
        expect(host.getSnapshot().peerLeaseSeq).toBeGreaterThanOrEqual(12);
        expect(peak).toBe(1);
        expect(acknowledged).toBeGreaterThan(10);
        expect(acknowledged).toBe(sent);
        expect(painted).toBe(sent);
        expect(viewer.getSnapshot().canSendInput).toBe(true);
        expect(h.stopRequests).toHaveLength(0);
        const small = Uint8Array.of(0xff, 0xd8, 0xff, 0xd9);
        expect(host.sendFrame(small)).toBe(true);
        expect(host.sendFrame(small)).toBe(true);
        expect(host.getSnapshot().canSendFrame).toBe(false);
        expect(host.sendFrame(small)).toBe(false);
        host.stop();
        expect(host.sendFrame(small)).toBe(false);
      });
    } finally {
      Object.defineProperty(Date, 'now', wall);
      if (clock) Object.defineProperty(globalThis.performance, 'now', clock);
      else delete (globalThis.performance as unknown as Record<string, unknown>)['now'];
    }
  });

  test('rejects peer and local lease renewals whose validation pauses across the previous lease cutoff', async () => {
    await sodium.ready;

    const origDateNowDesc = Object.getOwnPropertyDescriptor(Date, 'now');
    const origPerfNowDesc = Object.getOwnPropertyDescriptor(globalThis.performance, 'now');
    const origVerifyDesc = Object.getOwnPropertyDescriptor(sodium, 'crypto_sign_verify_detached');
    const origFromBase64Desc = Object.getOwnPropertyDescriptor(sodium, 'from_base64');
    const origVerify = sodium.crypto_sign_verify_detached.bind(sodium) as (
      ...args: unknown[]
    ) => boolean;
    const origFromBase64 = sodium.from_base64.bind(sodium) as (...args: unknown[]) => Uint8Array;

    let fakeWallMs = 1_710_000_000_000;
    let fakeMonoMs = 10_000;
    let onVerifyDetached: ((bodyBytes: Uint8Array) => void) | null = null;
    let onFromBase64: ((input: string) => void) | null = null;

    const sampleJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0xff, 0xd9]);

    try {
      Object.defineProperty(Date, 'now', {
        value: () => fakeWallMs,
        configurable: true,
        writable: true,
      });
      Object.defineProperty(globalThis.performance, 'now', {
        value: () => fakeMonoMs,
        configurable: true,
        writable: true,
      });
      Object.defineProperty(sodium, 'crypto_sign_verify_detached', {
        value: (...args: unknown[]): boolean => {
          const msg = args[1];
          if (msg instanceof Uint8Array) {
            onVerifyDetached?.(msg);
          }
          return origVerify(...args);
        },
        configurable: true,
        writable: true,
      });
      Object.defineProperty(sodium, 'from_base64', {
        value: (...args: unknown[]): Uint8Array => {
          const input = args[0];
          if (typeof input === 'string') {
            onFromBase64?.(input);
          }
          return origFromBase64(...args);
        },
        configurable: true,
        writable: true,
      });

      const runPauseCase = async (pauseKind: 'peer' | 'local'): Promise<void> => {
        onVerifyDetached = null;
        onFromBase64 = null;

        let viewerRawGrants = 0;
        let hostRawGrants = 0;
        let viewerCleanups = 0;
        let hostCleanups = 0;
        let hostInputs = 0;
        const viewerEnds: TunnelEndStatus[] = [];
        const hostEnds: TunnelEndStatus[] = [];
        const viewerFrames: TunnelFrame[] = [];
        const viewerConsumer = new StrictGrantConsumer();

        await withPairedLoopbackHarness(
          {
            initialViewerTtlMs: pauseKind === 'peer' ? 3_000 : 1_500,
            initialHostTtlMs: pauseKind === 'peer' ? 1_500 : 3_000,
            allowClientStop: true,
            makeCallbacks: (getViewerSession) => ({
              viewer: {
                onGrant: (seq, rem) => {
                  viewerRawGrants++;
                  const snap = getViewerSession()?.getSnapshot();
                  viewerConsumer.accept(
                    seq,
                    rem,
                    performance.now(),
                    snap?.localLeaseSeq ?? 0,
                    snap?.peerLeaseSeq ?? 0,
                  );
                },
                onFrame: (frame) => {
                  viewerFrames.push(frame);
                },
                onCleanup: () => {
                  viewerCleanups++;
                },
                onEnd: (status) => {
                  viewerEnds.push(status);
                },
              },
              host: {
                onGrant: () => {
                  hostRawGrants++;
                },
                onInput: () => {
                  hostInputs++;
                },
                onCleanup: () => {
                  hostCleanups++;
                  return true;
                },
                onEnd: (status) => {
                  hostEnds.push(status);
                },
              },
            }),
          },
          (harness) => {
            expect(harness.viewerSession.state).toBe('active');
            expect(harness.hostSession.state).toBe('active');
            expect(viewerRawGrants).toBe(1);
            expect(hostRawGrants).toBe(1);

            // Paint frame #1 so viewer input is unlocked, then hold frame #2 in-flight across the renewal pause.
            fakeMonoMs += 100;
            fakeWallMs += 100;
            expect(harness.hostSession.sendFrame(sampleJpeg)).toBe(true);
            harness.drainInboundQueue();
            expect(viewerFrames).toHaveLength(1);
            expect(viewerFrames[0]?.present(() => true)).toBe(true);
            harness.drainInboundQueue();
            expect(harness.viewerSession.getSnapshot().canSendInput).toBe(true);

            expect(harness.hostSession.sendFrame(sampleJpeg)).toBe(true);
            harness.drainInboundQueue();
            expect(viewerFrames).toHaveLength(2);
            const heldFrame = viewerFrames[1]!;
            expect(heldFrame.canPaint()).toBe(true);

            // Reach T+1200ms (300ms before the 1500ms old lease cutoff; past 800ms challenge pace).
            fakeMonoMs += 1_100;
            fakeWallMs += 1_100;
            harness.setLeaseTtlMs(2_400, 2_400);

            let pauseTriggered = false;
            if (pauseKind === 'peer') {
              let hostRenewalVerifies = 0;
              onVerifyDetached = (bodyBytes) => {
                const bodyText = decodeUtf8Strict(bodyBytes);
                if (
                  bodyText !== null &&
                  bodyText.includes(`"type":"${TYPE_LEASE}"`) &&
                  bodyText.includes('"role":"host"') &&
                  bodyText.includes('"seq":2')
                ) {
                  hostRenewalVerifies++;
                  if (!pauseTriggered && hostRenewalVerifies === 2) {
                    pauseTriggered = true;
                    fakeMonoMs += 400;
                    fakeWallMs += 400;
                  }
                }
              };
              harness.sendChallenge('host');
              harness.drainInboundQueue();
            } else {
              const renewalNonce = toBase64Url(sodium.randombytes_buf(32));
              let nonceDecodes = 0;
              onFromBase64 = (input) => {
                if (input === renewalNonce) {
                  nonceDecodes++;
                  if (!pauseTriggered && nonceDecodes === 2) {
                    pauseTriggered = true;
                    fakeMonoMs += 400;
                    fakeWallMs += 400;
                  }
                }
              };
              harness.sendChallenge('viewer', renewalNonce);
              harness.drainInboundQueue();
            }

            expect(pauseTriggered).toBe(true);
            expect(viewerRawGrants).toBe(1);
            expect(viewerConsumer.snapshot().acceptedCount).toBe(1);
            expect(viewerConsumer.snapshot().rejectedCount).toBe(0);
            if (pauseKind === 'peer') {
              expect(harness.viewerSession.getSnapshot().peerLeaseSeq).toBe(1);
            } else {
              expect(harness.viewerSession.getSnapshot().localLeaseSeq).toBe(1);
              expect(hostRawGrants).toBe(1);
            }

            expect(harness.viewerSession.state).toBe('stopping');
            expect(harness.stopRequests).toEqual(['viewer']);
            expect(viewerCleanups).toBe(1);

            let latePaints = 0;
            expect(heldFrame.canPaint()).toBe(false);
            expect(
              heldFrame.present(() => {
                latePaints++;
                return true;
              }),
            ).toBe(false);
            expect(
              harness.viewerSession.present(heldFrame.frameId, () => {
                latePaints++;
                return true;
              }),
            ).toBe(false);
            expect(latePaints).toBe(0);

            expect(harness.viewerSession.getSnapshot().canSendInput).toBe(false);
            expect(harness.viewerSession.sendInput({ type: 'move', x: 12_000, y: 12_000 })).toBe(false);
            expect(harness.viewerSession.sendInput({ type: 'button', button: 0, down: true })).toBe(false);
            harness.drainInboundQueue();
            expect(hostInputs).toBe(0);

            // Finalize both roles cleanly and verify lease_expired reason was preserved without fallthrough.
            harness.vControl.closeFromServer();
            harness.sendAuthorityEnded('host', 'lease_expired', false);
            harness.drainInboundQueue();

            expect(harness.viewerSession.state).toBe('expired');
            expect(harness.hostSession.state).toBe('expired');
            expect(viewerEnds).toHaveLength(1);
            expect(viewerEnds[0]?.state).toBe('expired');
            expect(viewerEnds[0]?.reason).toBe('lease_expired');
            expect(hostEnds).toHaveLength(1);
            expect(hostEnds[0]?.state).toBe('expired');
            expect(hostEnds[0]?.reason).toBe('lease_expired');
            expect(viewerCleanups).toBe(1);
            expect(hostCleanups).toBe(1);
            expect(harness.hostSession.getSnapshot().canSendFrame).toBe(false);
            expect(harness.hostSession.sendFrame(sampleJpeg)).toBe(false);
            expect(viewerRawGrants).toBe(1);
          },
        );
      };

      await runPauseCase('peer');
      fakeMonoMs += 5_000;
      fakeWallMs += 5_000;
      await runPauseCase('local');
    } finally {
      onVerifyDetached = null;
      onFromBase64 = null;
      if (origVerifyDesc) {
        Object.defineProperty(sodium, 'crypto_sign_verify_detached', origVerifyDesc);
      } else {
        delete (sodium as unknown as Record<string, unknown>)['crypto_sign_verify_detached'];
      }
      if (origFromBase64Desc) {
        Object.defineProperty(sodium, 'from_base64', origFromBase64Desc);
      } else {
        delete (sodium as unknown as Record<string, unknown>)['from_base64'];
      }
      if (origDateNowDesc) {
        Object.defineProperty(Date, 'now', origDateNowDesc);
      } else {
        delete (Date as unknown as Record<string, unknown>)['now'];
      }
      if (origPerfNowDesc) {
        Object.defineProperty(globalThis.performance, 'now', origPerfNowDesc);
      } else {
        delete (globalThis.performance as unknown as Record<string, unknown>)['now'];
      }
    }
  });
});

interface PairedLoopbackHarness {
  readonly setHostBufferedBytes: (size: number) => void;
  readonly viewerSession: TunnelSession;
  readonly hostSession: TunnelSession;
  readonly vControl: { readonly closeFromServer: () => void };
  readonly hControl: { readonly closeFromServer: () => void };
  readonly stopRequests: readonly Role[];
  readonly manifestDigest: string;
  readonly recordError: (message: string) => Error;
  readonly setLeaseTtlMs: (viewerTtlMs: number, hostTtlMs?: number) => void;
  readonly sendChallenge: (role: Role, explicitNonce?: string) => string;
  readonly sendAuthorityEnded: (role: Role, reason: string, confirmed: boolean) => void;
  readonly drainInboundQueue: () => void;
}

interface PairedLoopbackOptions {
  readonly pairedDelivery?: (seq: number, wire: string, send: (lane: 'control' | 'media', wire: string) => void) => void;
  readonly authorityBehindMs?: number;
  readonly authorityNow?: () => number;
  readonly deliverOnHostClock?: <T>(deliver: () => T) => T;
  readonly forwardViewerLease?: (seq: number, deliver: () => void) => void;
  readonly forwardViewerMedia?: (deliver: () => void) => void;
  readonly forwardHostMedia?: (bytes: number, deliver: () => void) => void;
  readonly initialViewerTtlMs?: number;
  readonly initialHostTtlMs?: number;
  readonly allowClientStop?: boolean;
  readonly makeCallbacks?: (
    getViewerSession: () => TunnelSession | null,
    getHostSession: () => TunnelSession | null,
    recordError: (message: string) => Error,
  ) => {
    readonly viewer?: TunnelCallbacks;
    readonly host?: TunnelCallbacks;
  };
}

async function withPairedLoopbackHarness(
  opts: PairedLoopbackOptions,
  fn: (harness: PairedLoopbackHarness) => Promise<void> | void,
): Promise<void> {
  const origWebSocket = globalThis.WebSocket;
  const origLocationDesc = Object.getOwnPropertyDescriptor(globalThis, 'location');

  interface QueuedInboundFrame {
    readonly socket: PairedLoopbackSocket;
    readonly data: string | ArrayBuffer;
  }

  const inboundQueue: QueuedInboundFrame[] = [];
  const stopRequests: Role[] = [];
  let callbackOrWireError: Error | null = null;
  let drainingInbound = false;
  let teardownStarted = false;

  const recordError = (message: string): Error => {
    const err = new Error(message);
    callbackOrWireError ??= err;
    return err;
  };

  class PairedLoopbackSocket {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSING = 2;
    static readonly CLOSED = 3;
    static readonly instances: PairedLoopbackSocket[] = [];

    readonly url: string;
    readyState = PairedLoopbackSocket.CONNECTING;
    binaryType: BinaryType = 'blob';
    bufferedAmount = 0;
    onopen: ((ev: Event) => unknown) | null = null;
    onmessage: ((ev: MessageEvent) => unknown) | null = null;
    onerror: ((ev: Event) => unknown) | null = null;
    onclose: ((ev: CloseEvent) => unknown) | null = null;
    readonly sent: (string | ArrayBuffer)[] = [];
    onClientSend: ((data: string | ArrayBuffer) => void) | null = null;

    constructor(url: string | URL) {
      this.url = String(url);
      PairedLoopbackSocket.instances.push(this);
    }

    send(data: string | ArrayBuffer): void {
      if (this.readyState !== PairedLoopbackSocket.OPEN) {
        throw recordError(`Socket not open (${this.url})`);
      }
      const cloned = typeof data === 'string' ? data : data.slice(0);
      this.sent.push(cloned);
      this.onClientSend?.(cloned);
    }

    close(): void {
      if (this.readyState === PairedLoopbackSocket.CLOSED) return;
      this.readyState = PairedLoopbackSocket.CLOSED;
    }

    openFromServer(): void {
      this.readyState = PairedLoopbackSocket.OPEN;
      this.onopen?.(new Event('open'));
    }

    enqueueFromServer(data: string | ArrayBuffer): void {
      const cloned = typeof data === 'string' ? data : data.slice(0);
      inboundQueue.push({ socket: this, data: cloned });
    }

    deliverQueuedNow(data: string | ArrayBuffer): void {
      if (this.readyState !== PairedLoopbackSocket.OPEN) {
        throw recordError(`Cannot deliver inbound frame to closed socket (${this.url})`);
      }
      if (!this.onmessage) {
        throw recordError(`Missing onmessage handler on open socket (${this.url})`);
      }
      this.onmessage({ data } as MessageEvent);
    }

    closeFromServer(): void {
      if (this.readyState === PairedLoopbackSocket.CLOSED) return;
      this.readyState = PairedLoopbackSocket.CLOSED;
      const handler = this.onclose;
      this.onclose = null;
      handler?.({ code: 1000, reason: '', wasClean: true } as CloseEvent);
    }
  }

  const MAX_INBOUND_DRAIN_STEPS = 64;
  const drainInboundQueue = (): void => {
    if (drainingInbound) {
      throw recordError('Synchronous drainInboundQueue reentry');
    }
    if (callbackOrWireError) {
      throw callbackOrWireError;
    }
    drainingInbound = true;
    let steps = 0;
    try {
      while (inboundQueue.length > 0) {
        if (steps >= MAX_INBOUND_DRAIN_STEPS) {
          throw recordError(`Inbound queue exceeded deterministic bound (${MAX_INBOUND_DRAIN_STEPS})`);
        }
        steps++;
        const next = inboundQueue.shift();
        if (!next) break;
        if (opts.deliverOnHostClock && PairedLoopbackSocket.instances.indexOf(next.socket) >= 2) {
          opts.deliverOnHostClock(() => next.socket.deliverQueuedNow(next.data));
        } else {
          next.socket.deliverQueuedNow(next.data);
        }
        if (callbackOrWireError) {
          throw callbackOrWireError;
        }
      }
    } finally {
      drainingInbound = false;
    }
    if (callbackOrWireError) {
      throw callbackOrWireError;
    }
  };

  const setLocationOrigin = (origin: string): void => {
    Object.defineProperty(globalThis, 'location', {
      value: { origin },
      configurable: true,
      writable: true,
    });
  };

  let viewerSession: TunnelSession | null = null;
  let hostSession: TunnelSession | null = null;

  try {
    globalThis.WebSocket = PairedLoopbackSocket as unknown as typeof WebSocket;

    const viewerOrigin = 'https://127.0.0.1:44101';
    const hostOrigin = 'https://127.0.0.1:44102';
    const authorityKeys = sodium.crypto_sign_keypair();
    const authorityPubB64 = toBase64Url(authorityKeys.publicKey);
    const sidB64 = toBase64Url(sodium.randombytes_buf(16));
    const bindingB64 = toBase64Url(sodium.randombytes_buf(32));
    const hardExpiryMs = (opts.authorityNow?.() ?? Date.now()) + 30_000;

    const viewerPrep = await prepareTunnel('viewer');
    const hostPrep = await prepareTunnel('host');

    const makeBootstrap = (role: Role, origin: string): TunnelBootstrap => ({
      role,
      sid: sidB64,
      binding: bindingB64,
      purpose: PURPOSE_STAFF,
      viewerOrigin,
      hostOrigin,
      sourceOrigin: origin,
      socketTarget: origin.replace(/^https:/, 'wss:'),
      authorityPublicKey: authorityPubB64,
      hardExpiryMs,
      tickets: {
        control: toBase64Url(sodium.randombytes_buf(32)),
        media: toBase64Url(sodium.randombytes_buf(32)),
      },
    });

    const roleCallbacks = opts.makeCallbacks?.(
      () => viewerSession,
      () => hostSession,
      recordError,
    );

    setLocationOrigin(viewerOrigin);
    viewerSession = viewerPrep.start(makeBootstrap('viewer', viewerOrigin), roleCallbacks?.viewer);

    setLocationOrigin(hostOrigin);
    const atHost = opts.deliverOnHostClock ?? (<T>(act: () => T) => act());
    hostSession = atHost(() => hostPrep.start(makeBootstrap('host', hostOrigin), roleCallbacks?.host));

    const [vControl, vMedia, hControl, hMedia] = PairedLoopbackSocket.instances;
    if (!vControl || !vMedia || !hControl || !hMedia) {
      throw new Error('Expected four paired WebSocket lanes');
    }

    let vMediaAdmitted = false;
    let hMediaAdmitted = false;
    vMedia.onClientSend = (data) => {
      if (typeof data === 'string') {
        if (vMediaAdmitted) {
          throw recordError('Duplicate viewer media admission frame');
        }
        const adm = parseUniqueJsonObject(data);
        if (!adm || adm['sid'] !== sidB64 || typeof adm['ticket'] !== 'string') {
          throw recordError('Invalid viewer media admission payload');
        }
        vMediaAdmitted = true;
        return;
      }
      if (!vMediaAdmitted || !hMediaAdmitted) {
        throw recordError('Viewer sent media binary before both media lanes were admitted');
      }
      if (opts.forwardViewerMedia) opts.forwardViewerMedia(() => hMedia.enqueueFromServer(data));
      else hMedia.enqueueFromServer(data);
    };
    hMedia.onClientSend = (data) => {
      if (typeof data === 'string') {
        if (hMediaAdmitted) {
          throw recordError('Duplicate host media admission frame');
        }
        const adm = parseUniqueJsonObject(data);
        if (!adm || adm['sid'] !== sidB64 || typeof adm['ticket'] !== 'string') {
          throw recordError('Invalid host media admission payload');
        }
        hMediaAdmitted = true;
        return;
      }
      if (!vMediaAdmitted || !hMediaAdmitted) {
        throw recordError('Host sent media binary before both media lanes were admitted');
      }
      if (opts.forwardHostMedia) opts.forwardHostMedia(data.byteLength, () => vMedia.enqueueFromServer(data));
      else vMedia.enqueueFromServer(data);
    };

    let nextViewerTtlMs = opts.initialViewerTtlMs ?? 2_400;
    let nextHostTtlMs = opts.initialHostTtlMs ?? nextViewerTtlMs;
    const attachControlAuthority = (sock: PairedLoopbackSocket, expectedRole: Role): void => {
      let admitted = false;
      const clientKey =
        expectedRole === 'viewer'
          ? sodium.from_base64(viewerPrep.sign, sodium.base64_variants.URLSAFE_NO_PADDING)
          : sodium.from_base64(hostPrep.sign, sodium.base64_variants.URLSAFE_NO_PADDING);
      sock.onClientSend = (data) => {
        if (typeof data !== 'string') {
          throw recordError(`Unexpected binary control frame from ${expectedRole}`);
        }
        if (!admitted) {
          const adm = parseUniqueJsonObject(data);
          if (!adm || adm['sid'] !== sidB64 || typeof adm['ticket'] !== 'string') {
            throw recordError(`Invalid control admission payload from ${expectedRole}`);
          }
          admitted = true;
          return;
        }
        const parsed = parseUniqueJsonObject(data);
        if (!parsed) {
          throw recordError(`Malformed JSON on control lane from ${expectedRole}`);
        }
        if (parsed['type'] === 'stop' && Object.keys(parsed).length === 1) {
          if (!teardownStarted) {
            stopRequests.push(expectedRole);
          }
          if (teardownStarted || opts.allowClientStop) {
            return;
          }
          throw recordError(`Unexpected stop request from ${expectedRole}`);
        }
        if (typeof parsed['body'] !== 'string') {
          throw recordError(`Unexpected unsigned control message from ${expectedRole}: ${data}`);
        }
        const verified = verifySignedEnvelope(data, clientKey);
        if (!verified || verified.parsed['type'] !== TYPE_CHALLENGE_RESPONSE) {
          throw recordError(`Invalid signed challenge response from ${expectedRole}`);
        }
        const seq = verified.parsed['seq'];
        const nonce = verified.parsed['nonce'];
        const digest = verified.parsed['digest'];
        if (!isSafePositiveInt(seq) || typeof nonce !== 'string' || typeof digest !== 'string') {
          throw recordError(`Malformed challenge response fields from ${expectedRole}`);
        }
        const ttlMs = expectedRole === 'viewer' ? nextViewerTtlMs : nextHostTtlMs;
        const signedLease = signJsonEnvelope(
          {
            type: TYPE_LEASE,
            digest,
            role: expectedRole,
            seq,
            nonce,
            ttlMs,
            expiresMs: Math.min(hardExpiryMs, (opts.authorityNow?.() ?? Date.now()) + ttlMs - (opts.authorityBehindMs ?? 0)),
          },
          authorityKeys.privateKey,
        );
        if (expectedRole === 'viewer' && seq > 1 && opts.pairedDelivery) {
          const next = JSON.stringify({ type: 'challenge', nonce: toBase64Url(sodium.randombytes_buf(32)) });
          opts.pairedDelivery(seq, 'FR1\n' + signedLease + '\n' + next,
            (lane, wire) => (lane === 'control' ? vControl : vMedia).enqueueFromServer(wire));
        } else if (expectedRole === 'viewer' && opts.forwardViewerLease) {
          opts.forwardViewerLease(seq, () => sock.enqueueFromServer(signedLease));
        } else {
          sock.enqueueFromServer(signedLease);
        }
      };
    };

    attachControlAuthority(vControl, 'viewer');
    attachControlAuthority(hControl, 'host');

    vControl.openFromServer();
    vMedia.openFromServer();
    atHost(() => {
      hControl.openFromServer();
      hMedia.openFromServer();
    });
    drainInboundQueue();

    const signedManifest = signJsonEnvelope(
      {
        type: TYPE_MANIFEST,
        sid: sidB64,
        binding: bindingB64,
        purpose: PURPOSE_STAFF,
        viewerOrigin,
        hostOrigin,
        viewerKx: viewerPrep.kx,
        hostKx: hostPrep.kx,
        viewerSign: viewerPrep.sign,
        hostSign: hostPrep.sign,
        hardExpiryMs,
      },
      authorityKeys.privateKey,
    );

    vControl.enqueueFromServer(signedManifest);
    hControl.enqueueFromServer(signedManifest);

    const sendChallenge = (role: Role, explicitNonce?: string): string => {
      const nonce = explicitNonce ?? toBase64Url(sodium.randombytes_buf(32));
      const sock = role === 'viewer' ? vControl : hControl;
      sock.enqueueFromServer(JSON.stringify({ type: 'challenge', nonce }));
      return nonce;
    };

    sendChallenge('viewer');
    sendChallenge('host');
    drainInboundQueue();

    vControl.enqueueFromServer('{"type":"ready"}');
    hControl.enqueueFromServer('{"type":"ready"}');
    drainInboundQueue();

    const manifestDigest = viewerSession.getSnapshot().manifestDigest;
    if (!manifestDigest) {
      throw new Error('Expected active session manifest digest');
    }

    const sendAuthorityEnded = (role: Role, reason: string, confirmed: boolean): void => {
      const sock = role === 'viewer' ? vControl : hControl;
      sock.enqueueFromServer(
        signJsonEnvelope(
          {
            type: TYPE_ENDED,
            digest: manifestDigest,
            reason,
            confirmed,
            endedMs: opts.authorityNow?.() ?? Date.now(),
          },
          authorityKeys.privateKey,
        ),
      );
    };

    await fn({
      viewerSession,
      hostSession,
      setHostBufferedBytes: (size) => { hMedia.bufferedAmount = size; },
      vControl,
      hControl,
      stopRequests,
      manifestDigest,
      recordError,
      setLeaseTtlMs: (viewerTtlMs, hostTtlMs = viewerTtlMs) => {
        nextViewerTtlMs = viewerTtlMs;
        nextHostTtlMs = hostTtlMs;
      },
      sendChallenge,
      sendAuthorityEnded,
      drainInboundQueue,
    });
    if (callbackOrWireError) {
      throw callbackOrWireError;
    }
  } finally {
    teardownStarted = true;
    inboundQueue.length = 0;
    viewerSession?.stop();
    hostSession?.stop();
    for (const sock of PairedLoopbackSocket.instances) {
      sock.closeFromServer();
    }
    PairedLoopbackSocket.instances.length = 0;
    globalThis.WebSocket = origWebSocket;
    if (origLocationDesc) {
      Object.defineProperty(globalThis, 'location', origLocationDesc);
    } else {
      delete (globalThis as { location?: unknown }).location;
    }
  }
}

test.describe('Tunnel synthetic browser fixture E2E', () => {
  test.setTimeout(45_000);

  const binaryPath = resolveTunnelBinaryPath();
  let tempDir: string | null = null;
  let bundledAssetPath: string | null = null;

  test.beforeAll(async () => {
    await sodium.ready;
    if (!binaryPath) return;
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'frontera-tunnel-fixture-'));
    bundledAssetPath = path.join(tempDir, 'fixture.js');
    await esbuild.build({
      entryPoints: [FIXTURE_ENTRY_PATH],
      outfile: bundledAssetPath,
      bundle: true,
      format: 'esm',
      platform: 'browser',
      target: 'es2022',
      sourcemap: false,
      logLevel: 'silent',
    });
  });

  test.afterAll(() => {
    if (tempDir) {
      fs.rmSync(tempDir, { recursive: true, force: true });
      tempDir = null;
      bundledAssetPath = null;
    }
  });

  async function runWithLiveFixture(
    browser: Browser,
    viewerOpts: SyntheticFixtureOptions,
    hostOpts: SyntheticFixtureOptions,
    fn: (ctx: {
      readonly fixture: RunningGoFixture;
      readonly viewerPage: Page;
      readonly hostPage: Page;
      readonly viewerTraffic: RoleTrafficObservation;
      readonly hostTraffic: RoleTrafficObservation;
      readonly traceChrome?: (at: string) => Promise<void>;
    }) => Promise<void>,
    installViewerMediaDisconnectHook = false,
    chromeMode?: FixtureChromeMode,
  ): Promise<void> {
    if (!binaryPath || !bundledAssetPath) {
      throw new Error('Fixture binary or bundled asset missing');
    }
    const fixture = await startGoFixture(binaryPath, bundledAssetPath);
    let viewerContext: BrowserContext | null = null;
    let hostContext: BrowserContext | null = null;
    let succeeded = false;
    const traceStarted = performance.now();
    const checkpoints: unknown[] = [];
    let firstStop: { role: Role; elapsedMs: number } | null = null;
    let windowLayout: Awaited<ReturnType<typeof positionFixtureChromeWindows>> | undefined;
    let traceChrome: ((at: string) => Promise<void>) | undefined;
    try {
      const vSetup = await createIsolatedRoleContext(
        browser,
        fixture.viewerOrigin,
        fixture.viewerCookie,
        viewerOpts,
        installViewerMediaDisconnectHook,
      );
      viewerContext = vSetup.context;

      const hSetup = await createIsolatedRoleContext(
        browser,
        fixture.hostOrigin,
        fixture.hostCookie,
        hostOpts,
        false,
      );
      hostContext = hSetup.context;

      const onStopRequest = chromeMode ? (role: Role): void => {
        firstStop ??= { role, elapsedMs: Math.round(performance.now() - traceStarted) };
      } : undefined;
      const viewerTraffic = observeRoleTraffic(vSetup.page, fixture.viewerOrigin, 'viewer', onStopRequest);
      const hostTraffic = observeRoleTraffic(hSetup.page, fixture.hostOrigin, 'host', onStopRequest);
      if (chromeMode) {
        traceChrome = async (at) => {
          const elapsedMs = Math.round(performance.now() - traceStarted);
          const [viewer, host] = await Promise.all([
            chromeRoleTrace(vSetup.page, viewerTraffic),
            chromeRoleTrace(hSetup.page, hostTraffic),
          ]);
          checkpoints.push({ at, elapsedMs, viewer, host });
        };
      }
      if (chromeMode === 'windows') {
        windowLayout = await positionFixtureChromeWindows(vSetup.page, hSetup.page);
        await assertFixtureChromeForeground(vSetup.page, hSetup.page);
      }

      await Promise.all([
        vSetup.page.goto(`${fixture.viewerOrigin}/`),
        hSetup.page.goto(`${fixture.hostOrigin}/`),
      ]);
      if (chromeMode === 'windows') {
        await assertFixtureChromeForeground(vSetup.page, hSetup.page);
      }

      await fn({
        fixture,
        viewerPage: vSetup.page,
        hostPage: hSetup.page,
        viewerTraffic,
        hostTraffic,
        traceChrome,
      });
      succeeded = true;
    } finally {
      if (chromeMode) {
        await traceChrome?.('before-teardown');
        console.log(`Frontera fixture Chrome trace ${JSON.stringify({ chromeMode, windowLayout, firstStop, checkpoints })}`);
      }
      await Promise.allSettled([viewerContext?.close(), hostContext?.close()]);
      await fixture.shutdown(succeeded);
    }
  }

  async function assertCleanPostEndSilence(viewerPage: Page, hostPage: Page): Promise<void> {
    expect(await isCanvasCompletelyBlank(viewerPage)).toBe(true);
    expect(await isCanvasCompletelyBlank(hostPage)).toBe(true);

    const vSnap1 = await getFixtureReport(viewerPage);
    const hSnap1 = await getFixtureReport(hostPage);
    expect(['stopped', 'expired']).toContain(vSnap1.tunnelState);
    expect(['stopped', 'expired']).toContain(hSnap1.tunnelState);
    expect(vSnap1.end).not.toBeNull();
    expect(hSnap1.end).not.toBeNull();
    expect(vSnap1.tunnelState).toBe(vSnap1.end?.state);
    expect(hSnap1.tunnelState).toBe(hSnap1.end?.state);
    expect(vSnap1.canSendInput).toBe(false);
    expect(vSnap1.canSendFrame).toBe(false);
    expect(hSnap1.canSendInput).toBe(false);
    expect(hSnap1.canSendFrame).toBe(false);
    expect(vSnap1.grants.active).toBe(false);
    expect(vSnap1.grants.remainingMs).toBe(0);
    expect(hSnap1.grants.active).toBe(false);
    expect(hSnap1.grants.remainingMs).toBe(0);
    expect(vSnap1.cleanedUp).toBe(true);
    expect(hSnap1.cleanedUp).toBe(true);
    expect(vSnap1.canvasCleared).toBe(true);
    expect(hSnap1.canvasCleared).toBe(true);
    expect(vSnap1.counters.cleanupCalls).toBe(1);
    expect(hSnap1.counters.cleanupCalls).toBe(1);
    expect(vSnap1.counters.endCalls).toBe(1);
    expect(hSnap1.counters.endCalls).toBe(1);
    expect(vSnap1.counters.drawsAfterCleanup).toBe(0);
    expect(hSnap1.counters.drawsAfterCleanup).toBe(0);
    expect(vSnap1.counters.callbacksAfterCleanup).toBe(0);
    expect(hSnap1.counters.callbacksAfterCleanup).toBe(0);
    expect(vSnap1.counters.bitmapsClosed).toBe(vSnap1.counters.bitmapsCreated);

    expect(await callAttemptInput(viewerPage, 'move', 0.3, 0.3)).toBe(false);
    expect(await callAttemptInput(viewerPage, 'click', 0.4, 0.4)).toBe(false);
    await viewerPage.waitForTimeout(350);

    const vSnap2 = await getFixtureReport(viewerPage);
    const hSnap2 = await getFixtureReport(hostPage);
    expect(vSnap2.canSendInput).toBe(false);
    expect(vSnap2.canSendFrame).toBe(false);
    expect(hSnap2.canSendInput).toBe(false);
    expect(hSnap2.canSendFrame).toBe(false);
    expect(vSnap2.counters.inputAttempts).toBe(vSnap1.counters.inputAttempts + 2);
    expect(vSnap2.counters.inputsRejected).toBe(vSnap1.counters.inputsRejected + 2);
    expect(vSnap2.counters.inputsSent).toBe(vSnap1.counters.inputsSent);
    expect(hSnap2.counters.inputsReceived).toBe(hSnap1.counters.inputsReceived);
    expect(hSnap2.counters.movesReceived).toBe(hSnap1.counters.movesReceived);
    expect(hSnap2.counters.clicksReceived).toBe(hSnap1.counters.clicksReceived);
    expect(hSnap2.counters.hostDraws).toBe(hSnap1.counters.hostDraws);
    expect(hSnap2.counters.framesSent).toBe(hSnap1.counters.framesSent);
    expect(vSnap2.counters.framesReceived).toBe(vSnap1.counters.framesReceived);
    expect(vSnap2.counters.framesPainted).toBe(vSnap1.counters.framesPainted);
    expect(vSnap2.counters.drawsAfterCleanup).toBe(0);
    expect(hSnap2.counters.drawsAfterCleanup).toBe(0);
    expect(vSnap2.counters.callbacksAfterCleanup).toBe(0);
    expect(hSnap2.counters.callbacksAfterCleanup).toBe(0);
    expect(await isCanvasCompletelyBlank(viewerPage)).toBe(true);
    expect(await isCanvasCompletelyBlank(hostPage)).toBe(true);
  }

  test('proves TLS proxy + encrypted WSS traffic, pre-first-frame input block, painted motion/input pixel change, local & peer renewals, and viewer-initiated confirmed stop', async ({
    browser,
  }, testInfo) => {
    test.skip(!binaryPath, 'Set FRONTERA_TUNNEL_BINARY to an absolute precompiled Go test executable');
    const selectedMode = process.env['FRONTERA_FIXTURE_CHROME_MODE'];
    if (selectedMode !== undefined && selectedMode !== 'baseline' && selectedMode !== 'windows') {
      throw new Error('FRONTERA_FIXTURE_CHROME_MODE must be baseline or windows');
    }
    const chromeMode = selectedMode ?? (testInfo.project.use.headless === false ? 'windows' : undefined);
    const enableChromeTrace = chromeMode !== undefined;

    await runWithLiveFixture(
      browser,
      { role: 'viewer', traceChrome: enableChromeTrace },
      { role: 'host', traceChrome: enableChromeTrace },
      async ({ fixture, viewerPage, hostPage, viewerTraffic, hostTraffic, traceChrome }) => {
        const vInitial = await waitForReport(
          viewerPage,
          (r) => r.firstFrameReady && r.counters.framesPainted >= 1,
          'viewer first painted frame',
        );
        const hInitial = await waitForReport(
          hostPage,
          (r) => r.firstFrameReady && r.counters.framesSent >= 1,
          'host first frame acked',
        );

        expect(vInitial.preFirstFrameInputBlocked).toBe(true);
        expect(typeof vInitial.vp8Supported).toBe('boolean');
        expect(typeof hInitial.vp8Supported).toBe('boolean');
        expect(vInitial.manifestDigest).toBeTruthy();
        expect(vInitial.manifestDigest).toBe(hInitial.manifestDigest);

        // Verify no ticket secrets or HttpOnly cookies leaked to globals, storage, or URLs.
        for (const [page, cookieSecret] of [
          [viewerPage, fixture.viewerCookie.value],
          [hostPage, fixture.hostCookie.value],
        ] as const) {
          const hygiene = await page.evaluate((secret) => {
            const reportJson = JSON.stringify(
              (window as FixtureBrowserWindow).__fronteraFixture?.getReport() ?? null,
            );
            return {
              docCookie: document.cookie,
              localLen: localStorage.length,
              sessionLen: sessionStorage.length,
              search: location.search,
              hash: location.hash,
              rtcCount: (window as FixtureBrowserWindow).__rtcCreatedCount ?? 0,
              hasCookieSecret: reportJson.includes(secret),
              hasTicketsKey: reportJson.includes('"tickets"'),
            };
          }, cookieSecret);
          expect(hygiene.docCookie).toBe('');
          expect(hygiene.localLen).toBe(0);
          expect(hygiene.sessionLen).toBe(0);
          expect(hygiene.search).toBe('');
          expect(hygiene.hash).toBe('');
          expect(hygiene.rtcCount).toBe(0);
          expect(hygiene.hasCookieSecret).toBe(false);
          expect(hygiene.hasTicketsKey).toBe(false);
        }

        // First painted synthetic picture is royal blue in upper sampling region.
        const beforePixel = await readCanvasPixel(viewerPage, 120, 120);
        expect(beforePixel[3]).toBe(255);
        expect(beforePixel[2]).toBeGreaterThan(140);
        expect(beforePixel[0]).toBeLessThan(80);

        // Real DOM click on viewer canvas sends synthetic move+click -> host shifts scene to crimson + yellow target.
        await traceChrome?.('before-click');
        if (chromeMode === 'windows') {
          await assertFixtureChromeForeground(viewerPage, hostPage);
        }
        await viewerPage.locator('#screen').click({ position: { x: 480, y: 200 } });

        const afterHostInput = await waitForReport(
          hostPage,
          (r) => r.counters.clicksReceived >= 1 && r.counters.movesReceived >= 1,
          'host received synthetic move and click',
        );
        await traceChrome?.('after-host-button');
        if (chromeMode === 'windows') {
          const button = afterHostInput.chromeTrace?.lastButtonDown;
          expect(button).not.toBeNull();
          expect(Math.abs(button!.x - 65_535 / 2)).toBeLessThan(65_535 / 960);
          expect(Math.abs(button!.y - 65_535 / 3)).toBeLessThan(65_535 / 600);
        }
        const paintedBeforeWait = (await getFixtureReport(viewerPage)).counters.framesPainted;
        await waitForReport(
          viewerPage,
          (r) => r.counters.framesPainted >= paintedBeforeWait + 2,
          'viewer painted post-input frame',
        );

        const afterBgPixel = await readCanvasPixel(viewerPage, 120, 120);
        const afterCursorPixel = await readCanvasPixel(viewerPage, 480, 200);
        await traceChrome?.('after-post-input-paints');
        expect(afterBgPixel[3]).toBe(255);
        expect(afterBgPixel[0]).toBeGreaterThan(150);
        expect(afterBgPixel[2]).toBeLessThan(80);
        expect(afterCursorPixel[0]).toBeGreaterThan(180);
        expect(afterCursorPixel[1]).toBeGreaterThan(170);
        expect(afterCursorPixel[2]).toBeLessThan(95);

        // Wait for several lease renewals including both local and peer grant changes on both roles.
        const vRenewed = await waitForReport(
          viewerPage,
          (r) =>
            r.localLeaseSeq >= 3 &&
            r.peerLeaseSeq >= 3 &&
            r.grants.acceptedCount >= 5 &&
            r.counters.progressOk >= 2,
          'viewer multiple local & peer renewals',
          18_000,
        );
        const hRenewed = await waitForReport(
          hostPage,
          (r) => r.localLeaseSeq >= 3 && r.peerLeaseSeq >= 3 && r.grants.acceptedCount >= 5,
          'host multiple local & peer renewals',
          18_000,
        );

        expect(vRenewed.grants.rejectedCount).toBe(0);
        expect(hRenewed.grants.rejectedCount).toBe(0);
        const vGrantCheck = hasBothLocalAndPeerRenewalGrants(vRenewed.grants.history);
        const hGrantCheck = hasBothLocalAndPeerRenewalGrants(hRenewed.grants.history);
        expect(vGrantCheck.strictlyIncreasingPositive).toBe(true);
        expect(vGrantCheck.sawLocalRenewal).toBe(true);
        expect(vGrantCheck.sawPeerRenewalWithSameLocalSeq).toBe(true);
        expect(hGrantCheck.strictlyIncreasingPositive).toBe(true);
        expect(hGrantCheck.sawLocalRenewal).toBe(true);
        expect(hGrantCheck.sawPeerRenewalWithSameLocalSeq).toBe(true);

        // Viewer initiates stop -> host runs actual cleanup -> both receive signed stop_confirmed.
        await callFixtureStop(viewerPage);

        const vEnd = await waitForReport(
          viewerPage,
          (r) => r.tunnelState === 'stopped' && r.end !== null,
          'viewer confirmed stop',
        );
        const hEnd = await waitForReport(
          hostPage,
          (r) => r.tunnelState === 'stopped' && r.end !== null,
          'host confirmed stop',
        );

        assertStrictConfirmedStopEnd(vEnd, vInitial.manifestDigest!);
        assertStrictConfirmedStopEnd(hEnd, hInitial.manifestDigest!);
        expect(viewerTraffic.stopConfirmationsSent).toBe(0);
        expect(hostTraffic.stopConfirmationsSent).toBe(1);
        expect(vEnd.counters.callbackOrderValid).toBe(true);
        expect(hEnd.counters.callbackOrderValid).toBe(true);
        expect(vEnd.callbackSequence[0]).toBe('active');
        expect(vEnd.callbackSequence[1]).toBe('grant');
        expect(vEnd.callbackSequence.slice(-2)).toEqual(['cleanup', 'end']);
        expect(hEnd.callbackSequence[0]).toBe('active');
        expect(hEnd.callbackSequence[1]).toBe('grant');
        expect(hEnd.callbackSequence.slice(-2)).toEqual(['cleanup', 'end']);

        const progressBeforeSilence = vEnd.counters.progressOk;
        await assertCleanPostEndSilence(viewerPage, hostPage);
        expect((await getFixtureReport(viewerPage)).counters.progressOk).toBe(progressBeforeSilence);

        // Confirm TLS proxy headers, exact HTTPS paths, real WSS lanes, and encrypted binary media shape both directions.
        expect(viewerTraffic.nonHttpsUrls).toEqual([]);
        expect(hostTraffic.nonHttpsUrls).toEqual([]);
        expect([...viewerTraffic.httpPaths].sort()).toEqual(
          ['/', '/fixture.js', '/progress', '/register'].sort(),
        );
        expect([...hostTraffic.httpPaths].sort()).toEqual(['/', '/fixture.js', '/register'].sort());
        expect(viewerTraffic.cspHeaders[0]).toContain("connect-src 'self' wss://127.0.0.1:");
        expect(hostTraffic.cspHeaders[0]).toContain("connect-src 'self' wss://127.0.0.1:");

        expect([...viewerTraffic.wsPaths].sort()).toEqual([PATH_CONTROL, PATH_MEDIA].sort());
        expect([...hostTraffic.wsPaths].sort()).toEqual([PATH_CONTROL, PATH_MEDIA].sort());
        expect(viewerTraffic.controlBinaryFrames).toBe(0);
        expect(hostTraffic.controlBinaryFrames).toBe(0);
        expect(viewerTraffic.mediaTextSent).toBe(1);
        expect(hostTraffic.mediaTextSent).toBe(1);
        expect(viewerTraffic.mediaTextReceived).toBe(0);
        expect(hostTraffic.mediaTextReceived).toBe(0);
        expect(viewerTraffic.mediaHeaderSentSeen).toBe(true);
        expect(viewerTraffic.mediaHeaderReceivedSeen).toBe(true);
        expect(hostTraffic.mediaHeaderSentSeen).toBe(true);
        expect(hostTraffic.mediaHeaderReceivedSeen).toBe(true);
        expect(viewerTraffic.mediaBinarySent).toBeGreaterThanOrEqual(4);
        expect(viewerTraffic.mediaBinaryReceived).toBeGreaterThanOrEqual(4);
        expect(hostTraffic.mediaBinarySent).toBeGreaterThanOrEqual(4);
        expect(hostTraffic.mediaBinaryReceived).toBeGreaterThanOrEqual(4);
        expect(viewerTraffic.invalidBinaryShapeCount).toBe(0);
        expect(hostTraffic.invalidBinaryShapeCount).toBe(0);
        expect(viewerTraffic.plaintextLeakCount).toBe(0);
        expect(hostTraffic.plaintextLeakCount).toBe(0);
      },
      false,
      chromeMode,
    );
  });

  test('supports host-side Stop with confirmed cleanup on both roles', async ({ browser }) => {
    test.skip(!binaryPath, 'Set FRONTERA_TUNNEL_BINARY to an absolute precompiled Go test executable');

    await runWithLiveFixture(
      browser,
      { role: 'viewer' },
      { role: 'host' },
      async ({ viewerPage, hostPage, viewerTraffic, hostTraffic }) => {
        const vReady = await waitForReport(
          viewerPage,
          (r) => r.tunnelState === 'active' && r.firstFrameReady && r.counters.framesPainted >= 1,
          'viewer first painted frame',
        );
        const hReady = await waitForReport(
          hostPage,
          (r) => r.tunnelState === 'active' && r.firstFrameReady,
          'host first frame acked',
        );
        expect(vReady.manifestDigest).toBeTruthy();
        expect(vReady.manifestDigest).toBe(hReady.manifestDigest);

        await callFixtureStop(hostPage);

        const hEnd = await waitForReport(
          hostPage,
          (r) => r.tunnelState === 'stopped' && r.end !== null,
          'host-initiated confirmed stop on host',
        );
        const vEnd = await waitForReport(
          viewerPage,
          (r) => r.tunnelState === 'stopped' && r.end !== null,
          'host-initiated confirmed stop on viewer',
        );

        assertStrictConfirmedStopEnd(hEnd, hReady.manifestDigest!);
        assertStrictConfirmedStopEnd(vEnd, vReady.manifestDigest!);
        expect(viewerTraffic.stopConfirmationsSent).toBe(0);
        expect(hostTraffic.stopConfirmationsSent).toBe(1);

        await assertCleanPostEndSilence(viewerPage, hostPage);
      },
    );
  });

  test('reports unconfirmed stop when host cleanup returns false', async ({ browser }) => {
    test.skip(!binaryPath, 'Set FRONTERA_TUNNEL_BINARY to an absolute precompiled Go test executable');

    await runWithLiveFixture(
      browser,
      { role: 'viewer' },
      { role: 'host', failCleanup: true },
      async ({ viewerPage, hostPage, viewerTraffic, hostTraffic }) => {
        const vActive = await waitForReport(
          viewerPage,
          (r) => r.tunnelState === 'active' && r.firstFrameReady && r.counters.framesPainted >= 1,
          'viewer active with first painted frame',
        );
        const hActive = await waitForReport(
          hostPage,
          (r) => r.tunnelState === 'active' && r.firstFrameReady && r.counters.framesSent >= 1,
          'host active with first frame acked',
        );
        expect(vActive.tunnelState).toBe('active');
        expect(hActive.tunnelState).toBe('active');
        expect(vActive.manifestDigest).toBeTruthy();
        expect(vActive.manifestDigest).toBe(hActive.manifestDigest);
        const activeDigest = vActive.manifestDigest!;

        await callFixtureStop(viewerPage);

        const vEnd = await waitForReport(
          viewerPage,
          (r) => (r.tunnelState === 'stopped' || r.tunnelState === 'expired') && r.end !== null,
          'viewer unconfirmed terminal outcome',
        );
        const hEnd = await waitForReport(
          hostPage,
          (r) => (r.tunnelState === 'stopped' || r.tunnelState === 'expired') && r.end !== null,
          'host unconfirmed terminal outcome',
        );

        // Exactly one attempted and failed host cleanup, one clean viewer cleanup, and zero stop confirmation sent.
        expect(hEnd.counters.cleanupCalls).toBe(1);
        expect(hEnd.counters.cleanupFailures).toBe(1);
        expect(vEnd.counters.cleanupCalls).toBe(1);
        expect(vEnd.counters.cleanupFailures).toBe(0);
        expect(hostTraffic.stopConfirmationsSent).toBe(0);
        expect(viewerTraffic.stopConfirmationsSent).toBe(0);
        expect(vEnd.end?.confirmed).toBe(false);
        expect(hEnd.end?.confirmed).toBe(false);

        const vOutcome = classifyUnconfirmedStopOutcome('viewer', vEnd.tunnelState, vEnd.end, activeDigest);
        const hOutcome = classifyUnconfirmedStopOutcome('host', hEnd.tunnelState, hEnd.end, activeDigest);
        expect(vOutcome).not.toBeNull();
        expect(hOutcome).not.toBeNull();

        await assertCleanPostEndSilence(viewerPage, hostPage);
      },
    );
  });

  test('terminates stalled draw with blank pictures and no residual input or frame', async ({
    browser,
  }) => {
    test.skip(!binaryPath, 'Set FRONTERA_TUNNEL_BINARY to an absolute precompiled Go test executable');

    await runWithLiveFixture(
      browser,
      { role: 'viewer' },
      { role: 'host' },
      async ({ viewerPage, hostPage, viewerTraffic, hostTraffic }) => {
        await waitForReport(
          viewerPage,
          (r) => r.tunnelState === 'active' && r.firstFrameReady && r.counters.framesPainted >= 1 && !r.canvasCleared,
          'viewer first painted frame',
        );
        await waitForReport(
          hostPage,
          (r) => r.tunnelState === 'active' && r.firstFrameReady && r.counters.framesSent >= 1,
          'host first frame acked',
        );

        // Prove visible picture on viewer canvas and working input before stalling viewer draw.
        const livePixel = await readCanvasPixel(viewerPage, 120, 120);
        expect(livePixel[3]).toBe(255);
        expect(livePixel[2]).toBeGreaterThan(140);
        expect(await isCanvasCompletelyBlank(viewerPage)).toBe(false);
        expect(await callAttemptInput(viewerPage, 'move', 0.25, 0.25)).toBe(true);

        // Stall viewer ONLY while keeping host producing frames.
        const stallStartedMs = Date.now();
        const vAtStall = await setFixtureToggles(viewerPage, { stallDraw: true });
        expect(vAtStall.toggles.stallDraw).toBe(true);
        const paintedAtStall = vAtStall.counters.framesPainted;

        // Settle any <=40ms pre-stall paced ack so post-stall ack count is locked.
        await viewerPage.waitForTimeout(60);
        const hBaseline = await getFixtureReport(hostPage);
        const vBaseline = await getFixtureReport(viewerPage);
        expect(hBaseline.toggles.stallDraw).toBe(false);
        expect(vBaseline.counters.framesPainted).toBe(paintedAtStall);
        const acksBaseline = viewerTraffic.mediaAcksSent;
        const hostFramesWireBaseline = hostTraffic.mediaFramesSent;
        const viewerFramesWireBaseline = viewerTraffic.mediaFramesReceived;

        // Explicitly prove at least one new post-stall frame is sent by host and received by viewer, but not painted or acked.
        const targetPostStallSeq =
          Math.max(hBaseline.counters.framesSent, vBaseline.counters.framesReceived) + 1;
        const hAfterExtraSend = await waitForReport(
          hostPage,
          (r) => r.counters.framesSent >= targetPostStallSeq,
          'host sends post-stall frame while producing',
          4_000,
        );
        const vAfterExtraRecv = await waitForReport(
          viewerPage,
          (r) => r.counters.framesReceived >= targetPostStallSeq,
          'viewer receives post-stall frame without painting',
          4_000,
        );
        expect(hAfterExtraSend.toggles.stallDraw).toBe(false);
        expect(hAfterExtraSend.counters.framesSent).toBeGreaterThan(hBaseline.counters.framesSent);
        expect(hostTraffic.mediaFramesSent).toBeGreaterThan(hostFramesWireBaseline);
        expect(vAfterExtraRecv.counters.framesReceived).toBeGreaterThan(vBaseline.counters.framesReceived);
        expect(viewerTraffic.mediaFramesReceived).toBeGreaterThan(viewerFramesWireBaseline);
        expect(vAfterExtraRecv.counters.framesPainted).toBe(paintedAtStall);
        expect(viewerTraffic.mediaAcksSent).toBe(acksBaseline);
        expect(viewerTraffic.mediaAcksSent).toBeLessThanOrEqual(paintedAtStall);

        const vEnd = await waitForReport(
          viewerPage,
          (r) => (r.tunnelState === 'stopped' || r.tunnelState === 'expired') && r.end !== null,
          'viewer bounded timeout termination after stalled draw',
          10_000,
        );
        const hEnd = await waitForReport(
          hostPage,
          (r) => (r.tunnelState === 'stopped' || r.tunnelState === 'expired') && r.end !== null,
          'host bounded timeout termination after stalled draw',
          10_000,
        );

        const stallElapsedMs = Date.now() - stallStartedMs;
        expect(stallElapsedMs).toBeGreaterThanOrEqual(2_500);
        expect(stallElapsedMs).toBeLessThan(10_000);
        expect(vEnd.counters.framesPainted).toBe(paintedAtStall);
        expect(viewerTraffic.mediaAcksSent).toBe(acksBaseline);
        expect(vEnd.counters.cleanupCalls).toBe(1);
        expect(vEnd.counters.cleanupFailures).toBe(0);
        expect(hEnd.counters.cleanupCalls).toBe(1);
        expect(hEnd.counters.cleanupFailures).toBe(0);

        await assertCleanPostEndSilence(viewerPage, hostPage);
      },
    );
  });

  test('terminates on mid-session media lane disconnect with no residual input or frame', async ({
    browser,
  }) => {
    test.skip(!binaryPath, 'Set FRONTERA_TUNNEL_BINARY to an absolute precompiled Go test executable');

    await runWithLiveFixture(
      browser,
      { role: 'viewer' },
      { role: 'host' },
      async ({ viewerPage, hostPage }) => {
        await waitForReport(
          viewerPage,
          (r) => r.firstFrameReady && r.counters.framesPainted >= 1,
          'viewer first painted frame',
        );

        const dropped = await viewerPage.evaluate(() => {
          return (window as FixtureBrowserWindow).__dropMediaSocket?.() ?? false;
        });
        expect(dropped).toBe(true);

        const vEnd = await waitForReport(
          viewerPage,
          (r) => (r.tunnelState === 'stopped' || r.tunnelState === 'expired') && r.end !== null,
          'viewer termination after media disconnect',
        );
        const hEnd = await waitForReport(
          hostPage,
          (r) => (r.tunnelState === 'stopped' || r.tunnelState === 'expired') && r.end !== null,
          'host termination after media disconnect',
        );

        expect(vEnd.end).not.toBeNull();
        expect(hEnd.end).not.toBeNull();
        await assertCleanPostEndSilence(viewerPage, hostPage);
      },
      true,
    );
  });

  test('ends at the progress deadline when viewer progress refreshes are lost', async ({
    browser,
  }) => {
    test.skip(!binaryPath, 'Set FRONTERA_TUNNEL_BINARY to an absolute precompiled Go test executable');

    await runWithLiveFixture(
      browser,
      { role: 'viewer', suppressProgress: true },
      { role: 'host' },
      async ({ viewerPage, hostPage, viewerTraffic, hostTraffic }) => {
        const vActive = await waitForReport(
          viewerPage,
          (r) => r.tunnelState === 'active' && r.firstFrameReady && r.counters.framesPainted >= 1,
          'viewer active with first painted frame before progress deadline',
        );
        const hActive = await waitForReport(
          hostPage,
          (r) => r.tunnelState === 'active' && r.firstFrameReady && r.counters.framesSent >= 1,
          'host active with first frame acked before progress deadline',
        );

        expect(vActive.manifestDigest).toBeTruthy();
        expect(vActive.manifestDigest).toBe(hActive.manifestDigest);
        const activeDigest = vActive.manifestDigest;
        if (!activeDigest) {
          throw new Error('Expected active session manifest digest');
        }
        expect(vActive.toggles.suppressProgress).toBe(true);
        expect(vActive.counters.progressOk).toBe(0);
        expect(vActive.counters.progressFailed).toBe(0);

        const vEnd = await waitForReport(
          viewerPage,
          (r) => (r.tunnelState === 'stopped' || r.tunnelState === 'expired') && r.end !== null,
          'viewer terminal outcome at progress deadline',
          20_000,
        );
        const hEnd = await waitForReport(
          hostPage,
          (r) => (r.tunnelState === 'stopped' || r.tunnelState === 'expired') && r.end !== null,
          'host terminal outcome at progress deadline',
          20_000,
        );
        const endObservedWallMs = Date.now();

        // Require zero /progress HTTP attempts and zero progress successes/failures.
        expect(viewerTraffic.httpPaths.has('/progress')).toBe(false);
        expect(hostTraffic.httpPaths.has('/progress')).toBe(false);
        expect(vEnd.toggles.suppressProgress).toBe(true);
        expect(vEnd.counters.progressOk).toBe(0);
        expect(vEnd.counters.progressFailed).toBe(0);
        expect(hEnd.counters.progressOk).toBe(0);
        expect(hEnd.counters.progressFailed).toBe(0);

        // Require prior active session and multiple local + peer renewals on both roles.
        expect(vEnd.counters.activeCalls).toBe(1);
        expect(hEnd.counters.activeCalls).toBe(1);
        expect(vEnd.counters.callbackOrderValid).toBe(true);
        expect(hEnd.counters.callbackOrderValid).toBe(true);
        expect(vEnd.localLeaseSeq).toBeGreaterThanOrEqual(3);
        expect(vEnd.peerLeaseSeq).toBeGreaterThanOrEqual(3);
        expect(hEnd.localLeaseSeq).toBeGreaterThanOrEqual(3);
        expect(hEnd.peerLeaseSeq).toBeGreaterThanOrEqual(3);
        expect(viewerTraffic.leasesReceived.length).toBeGreaterThanOrEqual(vEnd.localLeaseSeq);
        expect(viewerTraffic.leasesReceived.length).toBeLessThanOrEqual(vEnd.localLeaseSeq + 1);
        expect(hostTraffic.leasesReceived.length).toBeGreaterThanOrEqual(hEnd.localLeaseSeq);
        expect(hostTraffic.leasesReceived.length).toBeLessThanOrEqual(hEnd.localLeaseSeq + 1);
        expect(vEnd.grants.rejectedCount).toBe(0);
        expect(hEnd.grants.rejectedCount).toBe(0);
        expect(vEnd.grants.acceptedCount).toBeGreaterThanOrEqual(5);
        expect(hEnd.grants.acceptedCount).toBeGreaterThanOrEqual(5);
        const vGrantCheck = hasBothLocalAndPeerRenewalGrants(vEnd.grants.history);
        const hGrantCheck = hasBothLocalAndPeerRenewalGrants(hEnd.grants.history);
        expect(vGrantCheck.strictlyIncreasingPositive).toBe(true);
        expect(vGrantCheck.sawLocalRenewal).toBe(true);
        expect(vGrantCheck.sawPeerRenewalWithSameLocalSeq).toBe(true);
        expect(hGrantCheck.strictlyIncreasingPositive).toBe(true);
        expect(hGrantCheck.sawLocalRenewal).toBe(true);
        expect(hGrantCheck.sawPeerRenewalWithSameLocalSeq).toBe(true);

        // Prove ~7-8s gateway progress cutoff from first lease issue (expiresMs - ttlMs) to shared repeated final expiresMs.
        const vSchedule = assertProgressClippedLeaseSchedule(
          viewerTraffic.leasesReceived,
          'viewer',
          activeDigest,
        );
        const hSchedule = assertProgressClippedLeaseSchedule(
          hostTraffic.leasesReceived,
          'host',
          activeDigest,
        );
        expect(vSchedule.finalExpiresMs).toBe(hSchedule.finalExpiresMs);
        const sharedCutoffMs = vSchedule.finalExpiresMs;
        const earliestFirstIssuedMs = Math.min(vSchedule.firstIssuedMs, hSchedule.firstIssuedMs);
        expect(sharedCutoffMs - earliestFirstIssuedMs).toBeGreaterThanOrEqual(6_800);
        expect(sharedCutoffMs - earliestFirstIssuedMs).toBeLessThanOrEqual(8_000);

        expect(viewerTraffic.controlBinaryFrames).toBe(0);
        expect(hostTraffic.controlBinaryFrames).toBe(0);
        expect(viewerTraffic.invalidBinaryShapeCount).toBe(0);
        expect(hostTraffic.invalidBinaryShapeCount).toBe(0);
        expect(viewerTraffic.plaintextLeakCount).toBe(0);
        expect(hostTraffic.plaintextLeakCount).toBe(0);
        expect(viewerTraffic.stopRequestsSent).toBeLessThanOrEqual(1);
        expect(hostTraffic.stopRequestsSent).toBeLessThanOrEqual(1);

        const endedViaConfirmedStop =
          vEnd.tunnelState === 'stopped' ||
          hEnd.tunnelState === 'stopped' ||
          vEnd.end?.confirmed === true ||
          hEnd.end?.confirmed === true ||
          vEnd.end?.reason === 'stop_confirmed' ||
          hEnd.end?.reason === 'stop_confirmed';

        if (endedViaConfirmedStop) {
          assertStrictConfirmedStopEnd(vEnd, activeDigest);
          assertStrictConfirmedStopEnd(hEnd, activeDigest);
          expect(vEnd.end?.endedMs).toBe(hEnd.end?.endedMs);
          const confirmedEndedMs = vEnd.end?.endedMs;
          if (!isSafePositiveInt(confirmedEndedMs)) {
            throw new Error('Expected safe positive endedMs on stop_confirmed');
          }

          expect(viewerTraffic.stopConfirmationsSent).toBe(0);
          expect(hostTraffic.stopConfirmationsSent).toBe(1);
          expect(viewerTraffic.stopRequestsSent + hostTraffic.stopRequestsSent).toBeGreaterThanOrEqual(
            1,
          );

          expect(hostTraffic.stopNoticesReceived).toHaveLength(1);
          expect(viewerTraffic.stopNoticesReceived.length).toBeLessThanOrEqual(1);
          const hostStopNotice = hostTraffic.stopNoticesReceived[0];
          if (!hostStopNotice) {
            throw new Error('Expected signed stop notice on host control lane');
          }
          expect(hostStopNotice.digest).toBe(activeDigest);
          const viewerStopNotice = viewerTraffic.stopNoticesReceived[0];
          if (viewerStopNotice) {
            expect(viewerStopNotice).toEqual(hostStopNotice);
          }

          // Fixture hardExpiry is 90s (~82s past the 8s cutoff), so deadlineMs - 3000 recovers exact gateway Stop start.
          const inferredStopStartMs = hostStopNotice.deadlineMs - STOP_CONFIRM_BUDGET_MS;
          const preCutoffLeadMs = sharedCutoffMs - inferredStopStartMs;
          expect(preCutoffLeadMs).toBeGreaterThanOrEqual(0);
          expect(preCutoffLeadMs).toBeLessThanOrEqual(250);
          expect(confirmedEndedMs).toBeGreaterThanOrEqual(inferredStopStartMs);
          expect(confirmedEndedMs).toBeLessThanOrEqual(hostStopNotice.deadlineMs);

          const expectedEndedMeta: ObservedEndedNoticeMetadata = {
            digest: activeDigest,
            reason: 'stop_confirmed',
            confirmed: true,
            endedMs: confirmedEndedMs,
          };
          expect(viewerTraffic.endedNoticesReceived).toEqual([expectedEndedMeta]);
          expect(hostTraffic.endedNoticesReceived).toEqual([expectedEndedMeta]);
        } else {
          expect(endObservedWallMs).toBeGreaterThanOrEqual(sharedCutoffMs - 250);
          expect(vEnd.tunnelState).toBe('expired');
          expect(hEnd.tunnelState).toBe('expired');
          expect(vEnd.end?.state).toBe('expired');
          expect(hEnd.end?.state).toBe('expired');
          expect(vEnd.end?.confirmed).toBe(false);
          expect(hEnd.end?.confirmed).toBe(false);
          expect(vEnd.end?.digest).toBe(activeDigest);
          expect(hEnd.end?.digest).toBe(activeDigest);
          expect(['progress_timeout', 'lease_expired']).toContain(vEnd.end?.reason);
          expect(['progress_timeout', 'lease_expired']).toContain(hEnd.end?.reason);
          expect(vEnd.counters.cleanupCalls).toBe(1);
          expect(vEnd.counters.cleanupFailures).toBe(0);
          expect(hEnd.counters.cleanupCalls).toBe(1);
          expect(hEnd.counters.cleanupFailures).toBe(0);

          expect(viewerTraffic.stopConfirmationsSent).toBe(0);
          expect(hostTraffic.stopConfirmationsSent).toBe(0);
          expect(viewerTraffic.stopNoticesReceived).toHaveLength(0);
          expect(hostTraffic.stopNoticesReceived).toHaveLength(0);

          for (const [roleReport, roleTraffic] of [
            [vEnd, viewerTraffic],
            [hEnd, hostTraffic],
          ] as const) {
            const roleEnd = roleReport.end;
            expect(roleEnd).not.toBeNull();
            if (!roleEnd) {
              throw new Error('Expected terminal end status');
            }
            if (roleEnd.signedEnded) {
              expect(isSafePositiveInt(roleEnd.endedMs)).toBe(true);
              if (isSafePositiveInt(roleEnd.endedMs)) {
                expect(roleEnd.endedMs).toBeGreaterThanOrEqual(sharedCutoffMs - 1);
                expect(roleEnd.endedMs).toBeLessThanOrEqual(sharedCutoffMs + 50);
                expect(roleTraffic.endedNoticesReceived).toEqual([
                  {
                    digest: activeDigest,
                    reason: roleEnd.reason,
                    confirmed: false,
                    endedMs: roleEnd.endedMs,
                  },
                ]);
              }
            } else {
              expect(roleEnd.endedMs).toBeNull();
              expect(roleTraffic.endedNoticesReceived.length).toBeLessThanOrEqual(1);
              const observedEnded = roleTraffic.endedNoticesReceived[0];
              if (observedEnded) {
                expect(observedEnded.digest).toBe(activeDigest);
                expect(observedEnded.confirmed).toBe(false);
                expect(['progress_timeout', 'lease_expired']).toContain(observedEnded.reason);
                expect(observedEnded.endedMs).toBeGreaterThanOrEqual(sharedCutoffMs - 1);
                expect(observedEnded.endedMs).toBeLessThanOrEqual(sharedCutoffMs + 50);
              }
            }
          }
          if (vEnd.end?.signedEnded && hEnd.end?.signedEnded) {
            expect(vEnd.end.endedMs).toBe(hEnd.end.endedMs);
            expect(vEnd.end.reason).toBe(hEnd.end.reason);
          }
        }

        await assertCleanPostEndSilence(viewerPage, hostPage);
        expect(viewerTraffic.httpPaths.has('/progress')).toBe(false);
        const vAfterSilence = await getFixtureReport(viewerPage);
        expect(vAfterSilence.counters.progressOk).toBe(0);
        expect(vAfterSilence.counters.progressFailed).toBe(0);
      },
    );
  });

  test('rejects ended session reuse and runs a fresh two-role session after prior end', async ({
    browser,
  }) => {
    test.skip(!binaryPath, 'Set FRONTERA_TUNNEL_BINARY to an absolute precompiled Go test executable');

    let firstDigest: string | null = null;

    await runWithLiveFixture(
      browser,
      { role: 'viewer' },
      { role: 'host' },
      async ({ viewerPage, hostPage, viewerTraffic, hostTraffic }) => {
        const vReady = await waitForReport(
          viewerPage,
          (r) => r.firstFrameReady && r.counters.framesPainted >= 1,
          'session 1 viewer first painted frame',
        );
        firstDigest = vReady.manifestDigest;
        expect(firstDigest).toBeTruthy();

        await callFixtureStop(viewerPage);
        const vEnd1 = await waitForReport(
          viewerPage,
          (r) => r.tunnelState === 'stopped' && r.end?.reason === 'stop_confirmed',
          'session 1 viewer stop_confirmed',
        );
        const hEnd1 = await waitForReport(
          hostPage,
          (r) => r.tunnelState === 'stopped' && r.end?.reason === 'stop_confirmed',
          'session 1 host stop_confirmed',
        );
        assertStrictConfirmedStopEnd(vEnd1, firstDigest!);
        assertStrictConfirmedStopEnd(hEnd1, firstDigest!);
        expect(viewerTraffic.stopConfirmationsSent).toBe(0);
        expect(hostTraffic.stopConfirmationsSent).toBe(1);

        // Reloading against the ended single-session Go authority rejects re-registration (HTTP 409).
        await viewerPage.reload();
        const rejectedReuse = await waitForReport(
          viewerPage,
          (r) => r.ready && r.error !== null,
          'ended session re-registration rejection',
        );
        expect(rejectedReuse.error).toBe('register_http_409');
      },
    );

    await runWithLiveFixture(
      browser,
      { role: 'viewer' },
      { role: 'host' },
      async ({ viewerPage, hostPage, viewerTraffic, hostTraffic }) => {
        const vSecond = await waitForReport(
          viewerPage,
          (r) => r.firstFrameReady && r.counters.framesPainted >= 1,
          'session 2 viewer first painted frame',
        );
        expect(vSecond.manifestDigest).toBeTruthy();
        expect(vSecond.manifestDigest).not.toBe(firstDigest);

        expect(await callAttemptInput(viewerPage, 'click', 0.5, 1 / 3)).toBe(true);
        await waitForReport(
          hostPage,
          (r) => r.counters.clicksReceived >= 1,
          'session 2 host click received',
        );
        const paintedCount = (await getFixtureReport(viewerPage)).counters.framesPainted;
        await waitForReport(
          viewerPage,
          (r) => r.counters.framesPainted >= paintedCount + 2,
          'session 2 post-input frame painted',
        );
        const pixel = await readCanvasPixel(viewerPage, 120, 120);
        expect(pixel[0]).toBeGreaterThan(150);
        expect(pixel[2]).toBeLessThan(80);

        await callFixtureStop(viewerPage);
        const vEnd = await waitForReport(
          viewerPage,
          (r) => r.tunnelState === 'stopped' && r.end !== null,
          'session 2 viewer confirmed stop',
        );
        const hEnd = await waitForReport(
          hostPage,
          (r) => r.tunnelState === 'stopped' && r.end !== null,
          'session 2 host confirmed stop',
        );
        assertStrictConfirmedStopEnd(vEnd, vSecond.manifestDigest!);
        assertStrictConfirmedStopEnd(hEnd, vSecond.manifestDigest!);
        expect(viewerTraffic.stopConfirmationsSent).toBe(0);
        expect(hostTraffic.stopConfirmationsSent).toBe(1);

        await assertCleanPostEndSilence(viewerPage, hostPage);
      },
    );
  });
});
