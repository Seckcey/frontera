import { showManagedTestHost } from './managed-synthetic-host';
import { managedInvitation } from './managed-ui';
import { pairedOperatorOrigin } from './protocol';
import type { ManagedSessionMode } from './session';

export function startManagedRelayTestHost(credentials: unknown, signalOrigin: string): { stop(): void } {
  return startRelayHost(credentials, signalOrigin, { kind: 'managed-relay', trustedIPv4: '127.0.0.1' });
}

export function startManagedEmployeeRelayTestHost(credentials: unknown, signalOrigin: string): { stop(): void } {
  return startRelayHost(credentials, signalOrigin, { kind: 'assigned', trustedIPv4: '127.0.0.1' });
}

function startRelayHost(credentials: unknown, signalOrigin: string, mode: ManagedSessionMode): { stop(): void } {
  if (location.origin !== 'https://frontera-host.invalid' || location.pathname !== '/frontera/relay-lab-host' ||
      location.search || location.hash || !pairedOperatorOrigin(signalOrigin)) {
    throw new Error('The synthetic relay host needs its native-origin lab page and a loopback gateway.');
  }
  const invitation = { ...managedInvitation(credentials, 'host'), origin: signalOrigin };
  return showManagedTestHost(invitation, mode);
}
