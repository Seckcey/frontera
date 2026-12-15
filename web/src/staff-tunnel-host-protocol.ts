import type { TunnelBootstrap } from './tunnel-client';

export const HOST_ORIGIN = 'https://frontera-host.invalid';
export const HOST_PAGE = `${HOST_ORIGIN}/staff-tunnel-host.html`;
export const HOST_SOCKET_META = 'frontera-synthetic-socket-target';
export const MAX_HOST_JPEG_BYTES = 256_000;
export const MAX_GRANT_MS = 3_000;
export const DRAIN_TIMEOUT_MS = 2_500;

const MAX_MESSAGE_BYTES = 4_096;
const MAX_RUN_MS = 30 * 60_000;
const BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

type Command =
  | { readonly kind: 'prepare'; readonly run: string; readonly socketTarget: string }
  | { readonly kind: 'begin'; readonly run: string; readonly bootstrap: TunnelBootstrap }
  | { readonly kind: 'stop'; readonly run: string }
  | { readonly kind: 'drained'; readonly run: string; readonly nonce: string };

export interface Pixels {
  readonly run: string;
  readonly grant: number;
  readonly frame: number;
  readonly width: number;
  readonly height: number;
  readonly notAfterUnixMs: number;
}

export function validNonce(value: unknown): value is string {
  return typeof value === 'string' && /^[a-f0-9]{32}$/.test(value) && /[1-9a-f]/.test(value) && value.length === 32;
}

function validToken(value: string | undefined, bytes: number): value is string {
  const chars = Math.ceil(bytes * 8 / 6);
  if (!value || value.length !== chars || /[^A-Za-z0-9_-]/.test(value) || !/[^A]/.test(value)) return false;
  const tail = BASE64URL.indexOf(value.charAt(chars - 1));
  return tail % 2 ** (chars * 6 - bytes * 8) === 0;
}

export function validPublicKeys(kx: string, sign: string): boolean {
  return validToken(kx, 32) && validToken(sign, 32) && kx !== sign;
}

function positiveInteger(value: string | undefined): number | null {
  if (!value || !/^[1-9][0-9]*$/.test(value)) return null;
  const number = Number(value);
  return Number.isSafeInteger(number) ? number : null;
}

function loopbackPort(value: string | undefined, scheme: 'https' | 'wss'): number | null {
  const prefix = `${scheme}://127.0.0.1:`;
  if (!value?.startsWith(prefix)) return null;
  const port = positiveInteger(value.slice(prefix.length));
  return port !== null && port >= 1024 && port <= 65_535 && value === `${prefix}${port}` ? port : null;
}

export function validSocketTarget(value: string): boolean {
  return loopbackPort(value, 'wss') !== null;
}

function fields(value: unknown): string[] | null {
  if (typeof value !== 'string' || value.length > MAX_MESSAGE_BYTES || !/^[!-~]+(?: [!-~]+)*$/.test(value) || /[^ -~]/.test(value)) {
    return null;
  }
  return value.split(' ');
}

export function parseHostCommand(value: unknown, socketPin: string, wallMs: number): Command | null {
  const tokens = fields(value);
  if (!tokens) return null;
  const [version, command, run] = tokens;
  if (version !== 'H2' || !validNonce(run)) return null;

  if (command === 'PREPARE' && tokens.length === 4 && tokens[3] === socketPin && validSocketTarget(socketPin)) {
    return { kind: 'prepare', run, socketTarget: socketPin };
  }
  if (command === 'STOP' && tokens.length === 3) return { kind: 'stop', run };
  const nonce = tokens[3];
  if (command === 'DRAINED' && tokens.length === 4 && validNonce(nonce)) return { kind: 'drained', run, nonce };
  if (command !== 'BEGIN' || tokens.length !== 13) return null;

  const [, , , role, attempt, sid, binding, authorityPublicKey, expiry, viewerOrigin, socketTarget, control, media] = tokens;
  const hardExpiryMs = positiveInteger(expiry);
  const viewerPort = loopbackPort(viewerOrigin, 'https');
  if (
    role !== 'HOST' || !validNonce(attempt) || !validToken(sid, 16) || !validToken(binding, 32) ||
    !validToken(authorityPublicKey, 32) || hardExpiryMs === null || hardExpiryMs <= wallMs || hardExpiryMs - wallMs > MAX_RUN_MS ||
    !viewerOrigin || viewerPort === null || !socketTarget || socketTarget !== socketPin || !validSocketTarget(socketTarget) ||
    viewerPort === loopbackPort(socketTarget, 'wss') || !validToken(control, 32) || !validToken(media, 32) || control === media
  ) return null;

  return {
    kind: 'begin',
    run,
    bootstrap: {
      role: 'host',
      sid,
      binding,
      purpose: 'staff',
      viewerOrigin,
      hostOrigin: HOST_ORIGIN,
      sourceOrigin: HOST_ORIGIN,
      socketTarget,
      authorityPublicKey,
      hardExpiryMs,
      tickets: { control, media },
    },
  };
}

export function parsePixels(value: unknown): Pixels | null {
  const tokens = fields(value);
  if (!tokens || tokens.length !== 8) return null;
  const [version, kind, run, grantText, frameText, widthText, heightText, deadlineText] = tokens;
  const grant = positiveInteger(grantText);
  const frame = positiveInteger(frameText);
  const width = positiveInteger(widthText);
  const height = positiveInteger(heightText);
  const notAfterUnixMs = positiveInteger(deadlineText);
  if (
    version !== 'H2' || kind !== 'PIXELS' || !validNonce(run) || grant === null || frame === null ||
    width === null || width > 1920 || height === null || height > 1080 || notAfterUnixMs === null
  ) return null;
  return { run, grant, frame, width, height, notAfterUnixMs };
}
