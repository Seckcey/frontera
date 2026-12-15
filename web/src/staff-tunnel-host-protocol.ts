import {
  DRAIN_TIMEOUT_MS,
  HOST_ORIGIN,
  HOST_PAGE,
  MAX_GRANT_MS,
  MAX_HOST_JPEG_BYTES,
  parseHostCommandWithPolicy,
  parsePixels,
  positiveInteger,
  validNonce,
  validPublicKeys,
  type HostCommand,
  type HostCommandPolicy,
  type Pixels,
} from './staff-tunnel-host-core-protocol';

export {
  DRAIN_TIMEOUT_MS,
  HOST_ORIGIN,
  HOST_PAGE,
  MAX_GRANT_MS,
  MAX_HOST_JPEG_BYTES,
  parseHostCommandWithPolicy,
  parsePixels,
  validNonce,
  validPublicKeys,
  type HostCommand,
  type HostCommandPolicy,
  type Pixels,
};

export const HOST_SOCKET_META = 'frontera-synthetic-socket-target';

function loopbackPort(value: string | undefined, scheme: 'https' | 'wss'): number | null {
  const prefix = `${scheme}://127.0.0.1:`;
  if (!value?.startsWith(prefix)) return null;
  const port = positiveInteger(value.slice(prefix.length));
  return port !== null && port >= 1024 && port <= 65_535 && value === `${prefix}${port}` ? port : null;
}

export function validSocketTarget(value: string): boolean {
  return loopbackPort(value, 'wss') !== null;
}

export function createSyntheticHostPolicy(socketPin: string): HostCommandPolicy {
  const expectedSocketPort = loopbackPort(socketPin, 'wss');
  const valid = expectedSocketPort !== null;
  const expectedSocket = valid ? socketPin : null;
  return Object.freeze({
    validPins: (): boolean => valid,
    matchPrepareSocket: (socketTarget: string): boolean =>
      valid && expectedSocket !== null && socketTarget === expectedSocket,
    matchBeginEndpoints: (viewerOrigin: string, socketTarget: string): boolean => {
      if (!valid || expectedSocket === null || socketTarget !== expectedSocket) return false;
      const viewerPort = loopbackPort(viewerOrigin, 'https');
      return viewerPort !== null && viewerPort !== expectedSocketPort;
    },
  });
}

export function parseHostCommand(value: unknown, socketPin: string, wallMs: number): HostCommand | null {
  return parseHostCommandWithPolicy(value, createSyntheticHostPolicy(socketPin), wallMs);
}
