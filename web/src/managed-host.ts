import { showManagedTestHost } from './managed-synthetic-host';
import { managedInvitation } from './managed-ui';

export function startManagedTestHost(credentials: unknown): { stop(): void } {
  if (location.pathname !== '/frontera/lab-host') throw new Error('The synthetic host needs its lab page.');
  return showManagedTestHost(managedInvitation(credentials, 'host'), 'managed-test');
}
