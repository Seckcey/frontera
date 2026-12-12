import { managedInvitation } from '../../src/managed-ui';
import { showManagedViewer } from '../../src/managed-viewer';
import { pairedOperatorOrigin } from '../../src/protocol';

export function startManagedViewer(credentials: unknown, computerName: string, onStop: () => void): { stop(): void } {
  if (!pairedOperatorOrigin(location.origin) || location.pathname !== '/frontera.php' || location.search || location.hash) {
    throw new Error('The relay fixture viewer needs its loopback portal page.');
  }
  return showManagedViewer(managedInvitation(credentials, 'viewer'), computerName, onStop, {
    kind: 'managed-relay', trustedIPv4: '127.0.0.1',
  });
}
