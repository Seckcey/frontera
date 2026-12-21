# Lock reporting outside the Windows console pilot

This status path applies to ordinary staff support that requires an unlocked desktop. For the selected PC with approved Windows screen access, [Milepost v2](../MILEPOST-ACCESS.md) can follow lock and sign-in directly.

The service receives a short-lived lock report through the existing private Milepost bridge. It does not acquire a viewer, grant control, change the registration lease or confirm Stop. An authorized technician sees that Windows is locked, including while an older registration is still valid.

The authenticated Windows Agent sends only protocol, operation `console_locked` and the enrollment generation. Milepost checks the tenant and current device enrollment, supplies the scoped tenant, client and agent IDs, and forwards six fields through the private administrative route. Staff identifiers, user names, public keys, input and desktop contents are absent. The acknowledgment and the staff status response carry only the protocol and state `locked`. There is no unlock operation.

A matching report suppresses a new connection for 15 seconds and cancels a pending launch for that desktop. A connected session retains its existing local desktop checks, Stop and signed cleanup path. Expiration of a report alone cannot restore Ready. The matching device must complete a fresh authenticated poll after expiry. Existing lease expiry, revocation and resource cleanup requirements still apply. A report received after a network delay can briefly postpone a legitimate new connection. A missing report does not prove that Windows is unlocked.

Run `go test -count=10 ./internal/managed -run TestConsoleLock` and `go test ./...` from the server directory. Check cold lock, stale status, lock during connection, cancellation of a queued launch, old leases, a different enrollment, a new poll, and the normal Stop tests. Use the matching Milepost device, bridge, staff and computer page tests. Verify a real lock and subsequent reconnect on the private pilot before rollout. The browser cannot authenticate to Windows through this status protocol.

Milepost and the gateway readers can be deployed in either order. Update both before installing a reporting Windows Agent. Restore the prior Agent first during rollback. No database changes, exposed listeners, or Windows policy changes are required.
