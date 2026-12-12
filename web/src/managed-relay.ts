import { managedInvitation } from './managed-ui';
import { showManagedViewer } from './managed-viewer';
import { pairedOperatorOrigin } from './protocol';

export function startManagedRelayTestViewer(credentials: unknown, computerName: string, onStop: () => void): { stop(): void } {
  if (!pairedOperatorOrigin(location.origin) || location.pathname !== '/frontera/relay-lab-viewer' || location.search || location.hash) {
    throw new Error('The relay viewer needs its loopback lab page.');
  }
  return showManagedViewer(managedInvitation(credentials, 'viewer'), computerName, onStop, {
    kind: 'managed-relay', trustedIPv4: '127.0.0.1',
  });
}
