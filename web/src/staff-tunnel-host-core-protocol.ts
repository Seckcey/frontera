import type { TunnelBootstrap } from './tunnel-client';

export const HOST_ORIGIN = 'https://frontera-host.invalid';
export const HOST_PAGE_PATH = '/staff-tunnel-host.html';
export const HOST_PAGE = 'https://frontera-host.invalid/staff-tunnel-host.html';
export const MAX_HOST_JPEG_BYTES = 256_000;
export const MAX_GRANT_MS = 3_000;
export const DRAIN_TIMEOUT_MS = 2_500;

const MAX_MESSAGE_BYTES = 4_096;
const MAX_RUN_MS = 30 * 60_000;
const BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

export type HostCommand =
  | { readonly kind: 'prepare'; readonly run: string; readonly socketTarget: string }
  | { readonly kind: 'begin'; readonly run: string; readonly bootstrap: TunnelBootstrap }
  | { readonly kind: 'stop'; readonly run: string }
  | { readonly kind: 'drained'; readonly run: string; readonly nonce: string };

export interface HostCommandPolicy {
  readonly validPins: () => boolean;
  readonly matchPrepareSocket: (socketTarget: string) => boolean;
  readonly matchBeginEndpoints: (viewerOrigin: string, socketTarget: string) => boolean;
}

export interface Pixels {
  readonly run: string;
  readonly grant: number;
  readonly frame: number;
  readonly width: number;
  readonly height: number;
  readonly notAfterUnixMs: number;
}

export interface Idle {
  readonly run: string;
  readonly grant: number;
  readonly frame: number;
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

export function positiveInteger(value: string | undefined): number | null {
  if (!value || !/^[1-9][0-9]*$/.test(value)) return null;
  const number = Number(value);
  return Number.isSafeInteger(number) ? number : null;
}

function fields(value: unknown): string[] | null {
  if (typeof value !== 'string' || value.length > MAX_MESSAGE_BYTES || !/^[!-~]+(?: [!-~]+)*$/.test(value) || /[^ -~]/.test(value)) {
    return null;
  }
  return value.split(' ');
}

export function parseHostCommandWithPolicy(
  value: unknown,
  policy: HostCommandPolicy,
  wallMs: number,
): HostCommand | null {
  if (!Number.isSafeInteger(wallMs) || wallMs <= 0) return null;
  const tokens = fields(value);
  if (!tokens) return null;
  const [version, command, run] = tokens;
  if (version !== 'H2' || !validNonce(run)) return null;

  if (command === 'PREPARE') {
    const socketTarget = tokens[3];
    if (
      tokens.length !== 4 ||
      !socketTarget ||
      !policy.validPins() ||
      !policy.matchPrepareSocket(socketTarget)
    ) {
      return null;
    }
    return { kind: 'prepare', run, socketTarget };
  }
  if (command === 'STOP') {
    return tokens.length === 3 ? { kind: 'stop', run } : null;
  }
  if (command === 'DRAINED') {
    const nonce = tokens[3];
    return tokens.length === 4 && validNonce(nonce) ? { kind: 'drained', run, nonce } : null;
  }
  if (command !== 'BEGIN' || tokens.length !== 13) return null;

  const [, , , role, attempt, sid, binding, authorityPublicKey, expiry, viewerOrigin, socketTarget, control, media] = tokens;
  const hardExpiryMs = positiveInteger(expiry);
  if (
    role !== 'HOST' ||
    !validNonce(attempt) ||
    !validToken(sid, 16) ||
    !validToken(binding, 32) ||
    !validToken(authorityPublicKey, 32) ||
    hardExpiryMs === null ||
    hardExpiryMs <= wallMs ||
    hardExpiryMs - wallMs > MAX_RUN_MS ||
    !viewerOrigin ||
    !socketTarget ||
    !policy.validPins() ||
    !policy.matchBeginEndpoints(viewerOrigin, socketTarget) ||
    !validToken(control, 32) ||
    !validToken(media, 32) ||
    control === media
  ) {
    return null;
  }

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

export function parseIdle(value: unknown): Idle | null {
  const tokens = fields(value);
  if (!tokens || tokens.length !== 5) return null;
  const [version, kind, run, grantText, frameText] = tokens;
  const grant = positiveInteger(grantText);
  const frame = positiveInteger(frameText);
  if (version !== 'H2' || kind !== 'IDLE' || !validNonce(run) || grant === null || frame === null) {
    return null;
  }
  return { run, grant, frame };
}
