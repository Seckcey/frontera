import { managedInvitation } from './managed-ui';
import { showManagedViewer } from './managed-viewer';
import { isManagedRelayIPv4, pairedOperatorOrigin } from './protocol';

export function bindManagedRelayViewer(viewerOrigin: string, trustedIPv4: string) {
  const origin = new URL(viewerOrigin);
  const permittedOrigin = trustedIPv4 === '127.0.0.1' ? pairedOperatorOrigin(viewerOrigin) : origin.protocol === 'https:';
  if (!permittedOrigin || origin.origin !== viewerOrigin || !isManagedRelayIPv4(trustedIPv4)) {
    throw new Error('Invalid managed relay viewer binding.');
  }
  const mode = Object.freeze({ kind: 'managed-relay', trustedIPv4 } as const);
  return function startManagedViewer(credentials: unknown, computerName: string, onStop: () => void): { stop(): void } {
    if (location.origin !== viewerOrigin || location.pathname !== '/frontera.php' || location.search || location.hash) {
      throw new Error('The managed relay viewer requires its configured portal page.');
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
