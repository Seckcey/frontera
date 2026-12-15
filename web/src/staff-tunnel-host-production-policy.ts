import {
  parseHostCommandWithPolicy,
  type HostCommand,
  type HostCommandPolicy,
} from './staff-tunnel-host-core-protocol';

export const PRODUCTION_VIEWER_ORIGIN_META = 'frontera-viewer-origin';
export const PRODUCTION_HOST_SOCKET_META = 'frontera-host-socket';

const PIN_META_PREFIX = 'frontera-';
const MAX_DNS_HOST_LENGTH = 253;
const MAX_AUTHORITY_LENGTH = MAX_DNS_HOST_LENGTH + 6;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ALPHA_TLD_RE = /^[a-z]{2,63}$/;
const PORT_TEXT_RE = /^[1-9][0-9]{0,4}$/;

const NON_PUBLIC_TLDS = new Set([
  'alt',
  'arpa',
  'corp',
  'example',
  'home',
  'internal',
  'intranet',
  'invalid',
  'lan',
  'local',
  'localdomain',
  'localhost',
  'loopback',
  'mail',
  'onion',
  'private',
  'test',
]);

const LOOPBACK_ALIAS_DOMAINS = [
  'localtest.me',
  'lvh.me',
  'nip.io',
  'sslip.io',
  'traefik.me',
  'vcap.me',
  'xip.io',
] as const;

export interface ProductionHostPins {
  readonly viewerOrigin: string;
  readonly hostSocket: string;
}

export interface MetaElementLike {
  readonly name?: string;
  readonly content?: string;
  getAttribute?(qualifiedName: string): string | null;
}

export interface MetaDocumentLike {
  querySelectorAll(selector: 'meta'): ArrayLike<MetaElementLike>;
}

interface ParsedPublicEndpoint {
  readonly canonical: string;
  readonly hostname: string;
  readonly port: number | null;
}

function canonicalOptionalNonDefaultPort(portText: string): number | null {
  if (!PORT_TEXT_RE.test(portText)) return null;
  const port = Number(portText);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535 || port === 443) {
    return null;
  }
  return String(port) === portText ? port : null;
}

function isPublicLowercaseDnsHostname(hostname: string): boolean {
  if (
    hostname.length === 0 ||
    hostname.length > MAX_DNS_HOST_LENGTH ||
    hostname.startsWith('.') ||
    hostname.endsWith('.') ||
    /[^a-z0-9.-]/.test(hostname)
  ) {
    return false;
  }

  const labels = hostname.split('.');
  if (labels.length < 2) return false;

  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label) || label.startsWith('xn--')) {
      return false;
    }
  }

  const tld = labels[labels.length - 1];
  if (!tld || !ALPHA_TLD_RE.test(tld) || NON_PUBLIC_TLDS.has(tld)) {
    return false;
  }

  for (const aliasDomain of LOOPBACK_ALIAS_DOMAINS) {
    if (hostname === aliasDomain || hostname.endsWith(`.${aliasDomain}`)) {
      return false;
    }
  }

  return true;
}

function parseCanonicalPublicEndpoint(
  value: unknown,
  scheme: 'https' | 'wss',
): ParsedPublicEndpoint | null {
  if (typeof value !== 'string') return null;
  const prefix = `${scheme}://`;
  if (!value.startsWith(prefix)) return null;

  const authority = value.slice(prefix.length);
  if (authority.length === 0 || authority.length > MAX_AUTHORITY_LENGTH || /[^a-z0-9.:-]/.test(authority)) {
    return null;
  }

  const colonIndex = authority.indexOf(':');
  let hostname: string;
  let port: number | null = null;
  if (colonIndex === -1) {
    hostname = authority;
  } else {
    if (authority.indexOf(':', colonIndex + 1) !== -1) return null;
    hostname = authority.slice(0, colonIndex);
    port = canonicalOptionalNonDefaultPort(authority.slice(colonIndex + 1));
    if (port === null) return null;
  }

  if (!isPublicLowercaseDnsHostname(hostname)) return null;

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }

  const expectedPort = port === null ? '' : String(port);
  const expectedCanonical = port === null ? `${prefix}${hostname}` : `${prefix}${hostname}:${port}`;
  if (
    url.protocol !== `${scheme}:` ||
    url.username !== '' ||
    url.password !== '' ||
    url.hostname !== hostname ||
    url.port !== expectedPort ||
    url.pathname !== '/' ||
    url.search !== '' ||
    url.hash !== '' ||
    url.origin !== expectedCanonical ||
    value !== expectedCanonical
  ) {
    return null;
  }

  return { canonical: expectedCanonical, hostname, port };
}

export function parseProductionViewerOrigin(value: unknown): string | null {
  return parseCanonicalPublicEndpoint(value, 'https')?.canonical ?? null;
}

export function parseProductionHostSocket(value: unknown): string | null {
  return parseCanonicalPublicEndpoint(value, 'wss')?.canonical ?? null;
}

export function parseProductionHostPins(
  viewerOrigin: unknown,
  hostSocket: unknown,
): ProductionHostPins | null {
  const parsedViewer = parseCanonicalPublicEndpoint(viewerOrigin, 'https');
  const parsedSocket = parseCanonicalPublicEndpoint(hostSocket, 'wss');
  if (!parsedViewer || !parsedSocket || parsedViewer.hostname === parsedSocket.hostname) {
    return null;
  }
  return Object.freeze({
    viewerOrigin: parsedViewer.canonical,
    hostSocket: parsedSocket.canonical,
  });
}

export function productionPinsEqual(a: ProductionHostPins, b: ProductionHostPins): boolean {
  return a.viewerOrigin === b.viewerOrigin && a.hostSocket === b.hostSocket;
}

function readMetaAttribute(element: MetaElementLike, attribute: 'name' | 'content' | 'http-equiv'): string | null {
  if (typeof element.getAttribute === 'function') {
    return element.getAttribute(attribute);
  }
  if (attribute === 'name') {
    return typeof element.name === 'string' ? element.name : null;
  }
  if (attribute === 'content') {
    return typeof element.content === 'string' ? element.content : null;
  }
  return null;
}

export function readProductionHostPinsFromMeta(
  elements: ArrayLike<MetaElementLike>,
): ProductionHostPins | null {
  let viewerOrigin: string | null = null;
  let hostSocket: string | null = null;

  for (let i = 0; i < elements.length; i++) {
    const element = elements[i];
    if (!element) continue;
    const rawName = readMetaAttribute(element, 'name');
    if (rawName === null || rawName === '') continue;

    const normalizedName = rawName.trim().toLowerCase();
    if (!normalizedName.startsWith(PIN_META_PREFIX)) continue;

    if (readMetaAttribute(element, 'http-equiv') !== null) {
      return null;
    }

    if (rawName === PRODUCTION_VIEWER_ORIGIN_META) {
      if (viewerOrigin !== null) return null;
      const content = readMetaAttribute(element, 'content');
      if (content === null) return null;
      viewerOrigin = content;
    } else if (rawName === PRODUCTION_HOST_SOCKET_META) {
      if (hostSocket !== null) return null;
      const content = readMetaAttribute(element, 'content');
      if (content === null) return null;
      hostSocket = content;
    } else {
      return null;
    }
  }

  if (viewerOrigin === null || hostSocket === null) return null;
  return parseProductionHostPins(viewerOrigin, hostSocket);
}

export function readDocumentProductionHostPins(doc: MetaDocumentLike): ProductionHostPins | null {
  try {
    return readProductionHostPinsFromMeta(doc.querySelectorAll('meta'));
  } catch {
    return null;
  }
}

export function createProductionHostPolicy(pins: ProductionHostPins): HostCommandPolicy {
  const validated = parseProductionHostPins(pins?.viewerOrigin, pins?.hostSocket);
  const expectedViewerOrigin = validated?.viewerOrigin ?? null;
  const expectedHostSocket = validated?.hostSocket ?? null;

  return Object.freeze({
    validPins: (): boolean => expectedViewerOrigin !== null && expectedHostSocket !== null,
    matchPrepareSocket: (socketTarget: string): boolean =>
      expectedViewerOrigin !== null &&
      expectedHostSocket !== null &&
      socketTarget === expectedHostSocket,
    matchBeginEndpoints: (viewerOrigin: string, socketTarget: string): boolean =>
      expectedViewerOrigin !== null &&
      expectedHostSocket !== null &&
      viewerOrigin === expectedViewerOrigin &&
      socketTarget === expectedHostSocket,
  });
}

export function parseProductionHostCommand(
  value: unknown,
  pins: ProductionHostPins,
  wallMs: number,
): HostCommand | null {
  return parseHostCommandWithPolicy(value, createProductionHostPolicy(pins), wallMs);
}
