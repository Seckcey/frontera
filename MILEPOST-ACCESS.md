# Managed Milepost access direction

This is design and isolated authorization work. A live Frontera connection from Milepost does not exist yet. No employee rollout is underway.

## Managed support

A signed-in Milepost admin or technician should select **Connect** once for an authorized managed endpoint. Installing the Milepost agent and successfully enrolling the device establishes ongoing authorization for managed MSP support. The endpoint should not need an on-site click, code or per-session human approval for this support. Show visible session status and provide Stop.

Existing trusted enrolled devices should receive the capability through an authenticated update, without asking people to enroll again. Bind each connection to the device identity and current enrollment generation. The generation is a stable identifier for the current installation that changes on re-enrollment. It is not a new enrollment for each session. At session start and renewal, recheck the staff role, current business and active enrollment. Unenrollment or loss of the staff member's admin or technician access must revoke access, stop affected sessions and record the outcome in the audit trail.

Employee work-from-home access has a distinct authorization path. Preserve existing device visibility independently of permission to launch a session. Keep the existing on-demand ad hoc support path available.

The isolated broker in `server/internal/managed` holds tickets and sessions in memory and defines an authority interface for current access checks. A separate Milepost prototype reads eligibility from current staff and enrollment data. These source components are not connected. They have no persistence, live authentication adapter, device key verification, public launch flow or signed endpoint rollout yet.

## Existing source context

The pinned Milepost remote handoff checks signed-in admin or technician roles and resolves the device within the tenant. It is an existing remote flow, not a Frontera integration. See [remote handoff](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/public/remote.php#L14-L45).

The pinned enrollment path handles device enrollment and reattachment. Existing enrollment evidence records receipts and checks customer continuity. Those pieces inform the proposed binding and do not establish the new access flow. See [enrollment](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/public/api/enroll.php#L174-L275) and [enrollment evidence](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/lib/enrollment_evidence.php#L4-L17).

The pinned customer-device access rules distinguish seeing company computers from what a role may do. The employee access path remains separate from managed MSP support. See [customer device access](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/lib/customer_device_access.php#L11-L32).