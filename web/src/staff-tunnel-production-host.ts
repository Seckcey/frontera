import {
  bootProductionStaffTunnelHost,
  createBrowserProductionHostEnvironment,
} from './staff-tunnel-host-production-runtime';

if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  bootProductionStaffTunnelHost(createBrowserProductionHostEnvironment());
}
