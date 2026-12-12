import { managedInvitation } from './managed-ui';
import { showManagedViewer } from './managed-viewer';

export function startManagedViewer(credentials: unknown, computerName: string, onStop: () => void): { stop(): void } {
  return showManagedViewer(managedInvitation(credentials, 'viewer'), computerName, onStop, 'managed-test');
}
