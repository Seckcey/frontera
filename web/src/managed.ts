import { managedInvitation } from './managed-ui';
import { showManagedViewer } from './managed-viewer';
import { pairedOperatorOrigin } from './protocol';

export function startManagedViewer(credentials: unknown, computerName: string, onStop: () => void): { stop(): void } {
  if (!pairedOperatorOrigin(location.origin)) throw new Error('Direct managed viewing requires its loopback test origin.');
  return showManagedViewer(managedInvitation(credentials, 'viewer'), computerName, onStop, 'managed-test');
}
