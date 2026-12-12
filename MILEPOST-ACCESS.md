# Managed Milepost access direction

In the isolated preview, **Connect > Frontera** reaches live browser video and input for a synthetic test document. Windows desktop control through Milepost and employee rollout remain unavailable.

## Managed support

For an eligible managed Windows computer, a signed-in Milepost administrator or technician chooses **Connect > Frontera**. RustDesk remains available from the same choice. Successful Milepost enrollment establishes ongoing managed-support authorization. The intended experience needs no remote click, code, shared or stored password, or manual per-device Frontera enrollment. Employee work-from-home access and the existing ad hoc support path remain separate. Device visibility remains independent of authorization to launch a session. Existing trusted enrolled devices should receive the capability through an authenticated signed update without reinstalling or enrolling again.

The prototype rechecks current staff, tenant, customer, device and enrollment state for requests. A simulated authenticated device check-in registers a public key and signs a fresh challenge. The in-memory broker verifies launch and same-session renewal proof and expires attempts. Proof-only behavior is the default. An opt-in loopback fixture connects the Go broker, PHP portal and Chromium peers. It carries real browser video and input for a synthetic document, reports progress and supports Stop. The host receipt determines whether stopping is confirmed.

This remains synthetic source work. There is no production service or pilot. The broker has no production listener, and the Windows agent service is not wired to the proof helper or preview. A verified device alone does not provide a live screen. Real Windows integration, persistent device identity, endpoint delivery and rollout remain separate work. The attended desktop lab remains separate. See Milepost's `docs/FRONTERA.md` in the companion worktree for fixture commands and configuration shape.

The source-level preview uses separate staff and device checks. The same staff member sends progress every two seconds. Joining must complete within 12 seconds of proof. The independent eight-second staff freshness window begins when the viewer key is claimed and is refreshed by authorized progress. Registration expires after 45 seconds without check-in and a grant lasts at most 60 seconds. A fresh operation 2 device signature renews the grant and moves the captured device cutoff, subject to the fixed 30-minute maximum from the original grant. Staff progress alone cannot move that cutoff. Reattachment or token reset changes the enrollment generation and invalidates old proof.

The intended session design binds each connection to current device identity and enrollment generation. At start and renewal it rechecks staff role, business and active enrollment. Unenrollment or loss of staff access must revoke access, stop affected sessions and record the outcome in the audit trail.

## Existing source context

The pinned Milepost remote handoff checks signed-in admin or technician roles and resolves the device within the tenant. It is an existing remote flow, not a Frontera integration. See [remote handoff](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/public/remote.php#L14-L45).

The pinned enrollment path handles device enrollment and reattachment. Existing enrollment evidence records receipts and checks customer continuity. Those pieces inform the proposed binding and do not establish the new access flow. See [enrollment](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/public/api/enroll.php#L174-L275) and [enrollment evidence](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/lib/enrollment_evidence.php#L4-L17).

The pinned customer-device access rules distinguish seeing company computers from what a role may do. The employee access path remains separate from managed MSP support. See [customer device access](https://github.com/Seckcey/8westit_webapp/blob/c6fe0df577595a6f269b4881fcae521c4600453e/portal/lib/customer_device_access.php#L11-L32).