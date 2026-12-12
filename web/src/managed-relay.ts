import { managedInvitation } from './managed-ui';
import { showManagedViewer } from './managed-viewer';
import { isManagedRelayIPv4, pairedOperatorOrigin } from './protocol';
import type { ManagedSessionMode } from './session';

export function bindManagedRelayViewer(viewerOrigin: string, trustedIPv4: string) {
  requireRelayBinding(viewerOrigin, trustedIPv4);
  return bindPortalViewer(viewerOrigin, '/frontera.php', { kind: 'managed-relay', trustedIPv4 });
}

export function bindManagedDirectViewer(viewerOrigin: string) {
  requireLoopbackBinding(viewerOrigin);
  return bindPortalViewer(viewerOrigin, '/frontera.php', 'managed-test');
}

export function bindManagedEmployeeViewer(viewerOrigin: string, trustedIPv4?: string) {
  if (viewerOrigin === 'https://frontera-host.invalid') throw new Error('Invalid managed employee viewer binding.');
  if (trustedIPv4 === undefined) requireLoopbackBinding(viewerOrigin);
  else requireRelayBinding(viewerOrigin, trustedIPv4);
  return bindPortalViewer(viewerOrigin, '/portal/frontera.php', { kind: 'assigned', trustedIPv4 });
}

function requireLoopbackBinding(viewerOrigin: string) {
  if (!pairedOperatorOrigin(viewerOrigin) || !new URL(viewerOrigin).port) {
    throw new Error('Direct managed viewing requires its exact loopback origin.');
  }
}

function requireRelayBinding(viewerOrigin: string, trustedIPv4: string) {
  const origin = new URL(viewerOrigin);
  const permittedOrigin = trustedIPv4 === '127.0.0.1' ? pairedOperatorOrigin(viewerOrigin) : origin.protocol === 'https:';
  if (!permittedOrigin || origin.origin !== viewerOrigin || !isManagedRelayIPv4(trustedIPv4)) {
    throw new Error('Invalid managed relay viewer binding.');
  }
}

function bindPortalViewer(viewerOrigin: string, viewerPath: string, mode: ManagedSessionMode) {
  return function startManagedViewer(credentials: unknown, computerName: string, onStop: () => void): { stop(): void } {
    if (location.href !== viewerOrigin + viewerPath) {
      throw new Error('The managed viewer requires its configured portal page.');
    }
    return showManagedViewer(managedInvitation(credentials, 'viewer'), computerName, onStop, mode);
  };
}

export function startManagedRelayTestViewer(credentials: unknown, computerName: string, onStop: () => void): { stop(): void } {
  if (!pairedOperatorOrigin(location.origin) || location.pathname !== '/frontera/relay-lab-viewer' || location.search || location.hash) {
    throw new Error('The relay viewer needs its loopback lab page.');
  }
  return showManagedViewer(managedInvitation(credentials, 'viewer'), computerName, onStop, {
    kind: 'managed-relay', trustedIPv4: '127.0.0.1',
  });
}
