import { createSyntheticHostPolicy } from './staff-tunnel-host-protocol';
import { StaffTunnelHost, type StaffTunnelHostDependencies } from './staff-tunnel-host-machine';

export interface HostDependencies extends Omit<StaffTunnelHostDependencies, 'policy'> {
  readonly socketPin: string;
}

export class SyntheticStaffTunnelHost extends StaffTunnelHost {
  constructor(dependencies: HostDependencies) {
    super({
      ...dependencies,
      policy: createSyntheticHostPolicy(dependencies.socketPin),
    });
  }
}
