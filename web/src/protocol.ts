export type Role = 'host' | 'viewer';

export type Invitation = { role: Role; id: string; key: string; origin: string };

export type WireMessage = Record<string, unknown> & { type: string };

export type Identity = { technician: string; business: string; device: string; relay: boolean; iceServers: RTCIceServer[] };

export type Capabilities =
  | { pairing: 'standalone'; relay: boolean }
  | { pairing: 'operator'; relay: true; viewerOrigin: string }
  | { pairing: 'viewer'; relay: true };

const dnsLabel = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const pairedViewerAddress = new RegExp(`^https://${dnsLabel}\\.${dnsLabel}\\.ts\\.net(?::[1-9][0-9]{0,4})?$`);

function canonicalOrigin(value: string): boolean {
  try { return new URL(value).origin === value; } catch { return false; }
}

export function pairedViewerOrigin(value: unknown): value is string {
  return typeof value === 'string' && pairedViewerAddress.test(value) && canonicalOrigin(value);
}

export function pairedOperatorOrigin(value: unknown): value is string {
  return typeof value === 'string' && /^http:\/\/127\.0\.0\.1(?::[1-9][0-9]{0,4})?$/.test(value) && canonicalOrigin(value);
}

export function readCapabilities(value: unknown): Capabilities | undefined {
  if (!record(value) || typeof value.relay !== 'boolean') return;
  const fields = Object.keys(value).length;
  if (fields === 1) return { pairing: 'standalone', relay: value.relay };
  if (value.relay !== true) return;
  if (fields === 2 && value.pairing === 'viewer') return { pairing: 'viewer', relay: true };
  if (fields === 3 && value.pairing === 'operator' && pairedViewerOrigin(value.viewerOrigin)) {
    return { pairing: 'operator', relay: true, viewerOrigin: value.viewerOrigin };
  }
}

export function pairingCode(value: string): string | undefined {
  const code = value.replace(/\s/g, '');
  if (/^[0-9]{10}$/.test(code)) return code;
}

function invitationFields(value: Record<string, unknown>, keyField: 'hostKey' | 'viewerKey'): { id: string; key: string } | undefined {
  const { id } = value;
  const key = value[keyField];
  if (typeof id === 'string' && /^[\w-]{8,128}$/.test(id) && typeof key === 'string' && /^[\w-]{16,128}$/.test(key)) return { id, key };
}

export function readPairedSession(value: unknown, expectedOrigin: string): { id: string; key: string; pairCode: string } | undefined {
  if (!record(value) || Object.keys(value).length !== 5 || value.relay !== true ||
      !pairedViewerOrigin(value.viewerOrigin) || value.viewerOrigin !== expectedOrigin ||
      typeof value.pairCode !== 'string' || !/^[0-9]{10}$/.test(value.pairCode)) return;
  const fields = invitationFields(value, 'hostKey');
  if (fields) return { ...fields, pairCode: value.pairCode };
}

export function readPairedClaim(value: unknown, origin: string): Invitation | undefined {
  if (!record(value) || Object.keys(value).length !== 2 || !pairedViewerOrigin(origin)) return;
  const fields = invitationFields(value, 'viewerKey');
  if (fields) return { ...fields, role: 'viewer', origin };
}

export function messageFrom(text: unknown): WireMessage | undefined {
  if (typeof text !== 'string' || text.length > 131072) return;
  try {
    const value: unknown = JSON.parse(text);
    if (record(value) && typeof value.type === 'string') return value as WireMessage;
  } catch {
    // Invalid payloads cannot be translated into a command.
  }
}

export function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function canonicalBase64Url(value: unknown, bytes: number): value is string {
  if (typeof value !== 'string' || value.length !== Math.ceil(bytes * 8 / 6) || !/^[A-Za-z0-9_-]+$/.test(value)) return false;
  const decoded = atob(value.replace(/-/g, '+').replace(/_/g, '/'));
  return decoded.length === bytes && [...decoded].some(byte => byte !== '\0') &&
    btoa(decoded).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') === value;
}

export function invitationFrom(url: URL): Invitation | undefined {
  const parts = /^#(host|viewer)=([\w-]{8,128})\.([\w-]{16,128})$/.exec(url.hash);
  if (!parts || url.username || url.password || url.search || !['/', '/index.html'].includes(url.pathname)) return;
  const [, role, id, key] = parts;
  if (id && key && (role === 'host' || role === 'viewer')) return { role, id, key, origin: url.origin };
}

export function nativeInvitation(text: string): Invitation | undefined {
  try {
    const value = text.trim();
    if (!/^https?:\/\/[^/?#\\\s]+\/(?:index\.html)?#host=/.test(value)) return;
    const url = new URL(value);
    const host = url.hostname;
    const loopback = host === 'localhost' || host === '127.0.0.1';
    // Compare the original host so alternate IPv4 spellings and URL normalization do not widen HTTP.
    const plainHttp = /^http:\/\/(?:127\.0\.0\.1|localhost)(?::[0-9]+)?\//.test(value);
    const privateIPv4 = /^(?:10\.\d+|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+$/.test(host);
    const privateIPv6 = /^\[(?:fc|fd)[0-9a-f]{2}:/i.test(host);
    const localName = /^(?:[a-z0-9-]+\.)+(?:local|test|internal)$/.test(host) || /^[a-z0-9-]+$/.test(host);
    const localHost = loopback || host === '[::1]' || privateIPv4 || privateIPv6 || localName;
    if (!(url.protocol === 'http:' && loopback && plainHttp) && !(url.protocol === 'https:' && localHost)) return;
    const invitation = invitationFrom(url);
    if (invitation?.role === 'host') return invitation;
  } catch {
    // The paste field is the only source of a native signaling address.
  }
}

export function readIdentity(message: WireMessage): Identity | undefined {
  const { technician, business, device, relay, iceServers } = message;
  if (technician !== 'Alex Morgan' || business !== '8 West Lab' || device !== 'DEMO-PC' ||
      typeof relay !== 'boolean' || !Array.isArray(iceServers) || iceServers.length !== Number(relay)) return;
  if (!relay) return { technician, business, device, relay, iceServers: [] };
  const server: unknown = iceServers[0];
  if (!record(server)) return;
  const { urls, username, credential } = server;
  if (!Array.isArray(urls) || urls.length !== 1 || typeof urls[0] !== 'string' ||
      !allowedTurnUrl(urls[0]) ||
      typeof username !== 'string' || !/^[\w-]{16,128}$/.test(username) ||
      typeof credential !== 'string' || !/^[\w-]{16,128}$/.test(credential)) return;
  return { technician, business, device, relay, iceServers: [{ urls: urls[0], username, credential }] };
}

export function readManagedTestIdentity(message: WireMessage): Identity | undefined {
  return readManagedIdentity(message, ['Test technician', 'Example client', 'Front desk']);
}

export function isManagedRelayIPv4(address: string): boolean {
  return allowedTurnUrl(`turn:${address}:3478?transport=udp`);
}

export function readManagedRelayIdentity(message: WireMessage, trustedIPv4: string): Identity | undefined {
  if (!isManagedRelayIPv4(trustedIPv4)) return;
  return readManagedIdentity(message, ['Test technician', 'Example client', 'Front desk'], trustedIPv4);
}

export function readManagedEmployeeIdentity(message: WireMessage, trustedIPv4?: string): Identity | undefined {
  if (trustedIPv4 !== undefined && !isManagedRelayIPv4(trustedIPv4)) return;
  return readManagedIdentity(message, ['Employee', 'Work from home', 'Assigned computer'], trustedIPv4);
}

function readManagedIdentity(message: WireMessage, labels: readonly [string, string, string], trustedIPv4?: string): Identity | undefined {
  const { technician, business, device, relay, iceServers } = message;
  if (technician !== labels[0] || business !== labels[1] || device !== labels[2] || !Array.isArray(iceServers)) return;
  if (trustedIPv4 === undefined) {
    if (relay !== false || iceServers.length !== 0) return;
    return { technician, business, device, relay, iceServers: [] };
  }
  if (relay !== true || iceServers.length !== 1) return;
  const server: unknown = iceServers[0];
  if (!record(server) || Object.keys(server).length !== 3) return;
  const { urls, username, credential } = server;
  if (!Array.isArray(urls) || urls.length !== 1 || typeof urls[0] !== 'string' ||
      !urls[0].startsWith(`turn:${trustedIPv4}:`) || !allowedTurnUrl(urls[0]) ||
      !canonicalBase64Url(username, 18) || !canonicalBase64Url(credential, 32)) return;
  return { technician, business, device, relay, iceServers: [{ urls: urls[0], username, credential }] };
}

function allowedTurnUrl(value: string): boolean {
  const match = /^turn:([0-9]{1,3}(?:\.[0-9]{1,3}){3}):([1-9][0-9]{0,4})\?transport=udp$/.exec(value);
  const address = match?.[1];
  if (!address || Number(match[2]) > 65535) return false;
  const octets = address.split('.').map(Number);
  const [first, second] = octets;
  if (octets.join('.') !== address || octets.some(octet => octet > 255)) return false;
  return address === '127.0.0.1' || first === 100 && second !== undefined && second >= 64 && second <= 127;
}

const fingerprintPattern = /^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/;

export function fingerprint(sdp: string): string | undefined {
  const pins = sdp.split(/\r?\n/).filter(line => line.startsWith('a=fingerprint:'));
  const sha256 = pins.map(line => /^a=fingerprint:sha-256 ([\dA-Fa-f:]+)$/.exec(line)?.[1]?.toUpperCase());
  const first = sha256[0];
  if (first && fingerprintPattern.test(first) && sha256.every(pin => pin === first)) return first;
}

export class PeerLease {
  sequence = 0;
  private deadline = 0;

  constructor(private readonly id: string) {}

  accept(message: WireMessage, offerPin: string | undefined, answerPin: string | undefined, receivedAt: number, now: number): boolean {
    const { id, seq, ttlMs, offerFingerprint, answerFingerprint } = message;
    if (!offerPin || !answerPin || id !== this.id || offerFingerprint !== offerPin || answerFingerprint !== answerPin ||
        typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq <= this.sequence ||
        typeof ttlMs !== 'number' || !Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > 60_000 ||
        this.sequence !== 0 && this.deadline <= now || receivedAt + ttlMs <= now) return false;
    this.sequence = seq;
    this.deadline = receivedAt + ttlMs;
    return true;
  }

  remaining(now = performance.now()): number {
    return Math.max(0, Math.floor(this.deadline - now));
  }
}
