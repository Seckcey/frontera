export type Role = 'host' | 'viewer';

export type Invitation = { role: Role; id: string; key: string; origin: string };

export type WireMessage = Record<string, unknown> & { type: string };

export type Identity = { technician: string; business: string; device: string; relay: boolean; iceServers: RTCIceServer[] };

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
      !/^turn:127\.0\.0\.1:[1-9][0-9]{0,4}\?transport=udp$/.test(urls[0]) ||
      typeof username !== 'string' || !/^[\w-]{16,128}$/.test(username) ||
      typeof credential !== 'string' || !/^[\w-]{16,128}$/.test(credential)) return;
  return { technician, business, device, relay, iceServers: [{ urls: urls[0], username, credential }] };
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
