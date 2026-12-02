# Staff recipient setup candidate

This extension remains disabled until its schema, HMS consumer and live acceptance
are deployed. Canonical public Go models live in `apps/api/staffcontract/recipient.go`;
`contracts/staff-recovery.ts` is generated. The existing
[Staff identity contract](staff-identity-provisioning.md) retains authority over
creation, source evidence and recovery. Setup grants no business access.

`PUT /v1/orgs/:id/staff-identities/:commandId/invitations/:invitationId`
requires the registered product principal, current canonical/source binding and
the closed body `{"actor_subject":"<initiating actor>"}`, optionally with
`"requested_by":"<current product-authorised human>"` (helivanta#1948). The
initiator stays the scope key; the requester (default: the initiator) is stored
on a new delivery and in its audit, so another administrator can resend after
the inviter leaves. Recipient resends store no requester. Both IDs are UUIDv7.
Only a confirmed creation without a closed/replaced recovery can receive a link.
The server chooses email or password from native state. Configured accounts
receive no further setup mail. The administrator receives state, phase, expiry
and delivery ID; never the code, raw ticket, recipient email or password.

Recipient workload-only POSTs live beneath
`/internal/v1/customer-signups/staff-invitations/`: `status`, `email`, `password`
and `resend`. Each closed body requires `invitation_id` and `ticket`. `email`
also requires `code` and accepts an optional `password`, which is set first with a
request-scoped native reset code before the email proof (helivanta#1777); a policy
refusal is 422 `password_policy` and keeps the link usable. `password` requires
`code` and `password`; `resend` requires
a new UUIDv7 `delivery_id`. Reject unknown, duplicate, case-aliased, malformed,
oversized or phase-inappropriate fields and query parameters. Recipient input has
redacted diagnostics. HMS must expose these through same-origin public auth
routes; ordinary clients must not contact the identity owner directly.

Receipt states: `email_action_required`, `already_verified`,
`password_action_required`, `complete`, `consumed`, `expired`,
`delivery_unresolved`, `proof_unresolved`, `superseded`. `complete` describes credential setup,
not effective product access. Only a `complete` recipient receipt also carries
`subject` and `organization_id`, naming the native account so the product server
can continue sign-in without a second password entry (helivanta#1778). Products
must strip both before answering the browser. Verified email links are redundant. Replaying a
completed password proof never resets credentials. New deliveries supersede old
proof. Lost responses cannot redispatch the same uncertain proof. Status reconciles
native state; a deliberate new delivery retains separate evidence. Successful native
commands are durably acknowledged before reading their projections. An acknowledged
email verification with an unverified native projection returns unavailable and
suppresses redispatch until source reconciliation. Password acknowledgement prevents
another password setup even while the authentication-method projection lags.
Historical acknowledgements never establish current tenant eligibility. Completion
inferred after a lost response is audited separately from accepted proof.

Links expire after 30 minutes. Permit five retained dispatch attempts/account per
rolling 24 hours and one delivery/phase per 60 seconds. Email-to-password progression
can proceed immediately after native proof. Rate limits return 429 and conservative
`Retry-After` seconds (60 or 86400). Count attempts before native/Resend calls.
Duplicate delivery IDs return retained state without sending. Provider acceptance
is not inbox delivery. Limit proof to ten attempts/delivery and serialize per
account with a bounded lease. Codes, passwords and raw tickets are not persisted.
State changes and disclosure require audit; dependency failures fail closed.

## Product revocation (helivanta#1948)

`PUT /v1/orgs/:id/staff-identities/:commandId/invitation-revocations/:revocationId`
takes the same principal, binding and closed body as delivery
(`actor_subject`, optional `requested_by`); the revocation ID is a
product-generated UUIDv7 and the idempotency key. It supersedes every delivery
made so far: their links answer `superseded`, refuse email/password proof (409)
and the product's delivery receipt for them reads `superseded`. Recipient
`resend` from any link of that command is refused (409) until the product's
next delivery, which lifts the suspension and stays subject to the usual
limits. HTTP 200 returns `schema_version`, `revocation_id`, `command_id`,
optional `revoked_invitation_id` (the delivery that was current; absent when
none existed) and `revoked_at`. A retry with the same ID returns the retained
revocation and never revokes a later delivery; a new ID revokes whatever is
current then. Each revocation and replay is audited
(`staff.invitation.revoked`, `staff.invitation.revoked.replay`) with the
requester. It is owner-side only: no native call, mail or account change. A
proof already in flight when the revocation commits may still finish; a native
code sent in a revoked message is refused by these routes but is not cancelled
in the provider. Unknown or foreign revocation IDs are 404; the route never
uses the generic replay cache. Requires
[tesserix-k8s #1738](https://github.com/tesserix/tesserix-k8s/pull/1738)
(chart 0.3.68): `staff_identity_invitation_attempts.requested_by` and
`staff_identity_invitation_revocations`.

The additive schema prerequisite is chart 0.3.64 in
[tesserix-k8s #1672](https://github.com/tesserix/tesserix-k8s/pull/1672).
[ADR 0006](../adr/0006-staff-recipient-setup.md) records capacity assumptions and
recovery/acceptance gates. HMS integration, recipient UI, ordinary membership,
reviewed Staff linking, first-reviewer policy and live owner/recipient acceptance
remain open until verified.

## Native account consumer SDK

`apps/api/staffclient` provides scoped creation, retained receipt reads, fresh
observations and idempotent invitation delivery using canonical public Go models
in `staffcontract/identity.go`. Legacy internal type names are aliases, preserving
wire shape. The consumer supplies a dedicated registered product token source;
it never receives the identity service's administrative Zitadel credential.

The SDK accepts only the private owner service destination, disables redirects
and cookies, bounds deadlines/responses and verifies tenant, product, command and
initiating actor in every returned receipt. It does not retry native commands or
cache eligibility. `X-Expected-Product-Key` is an additional rejection guard: the
server compares it to the verified product principal before preparing a command.
It supplies no identity or authority. Existing clients may omit it. Private
provider bodies and token-source errors are never returned to callers.

## Product initiation contracts and integration tests

The public Staff contract now exports strict contact decoding, generated creation
and observation receipt schemas, and a browser contact schema that omits
actor_subject. The product binds that field from the verified session.
Unknown authority fields, duplicate keys, case aliases, non-string values,
trailing documents and bodies over 4096 bytes are refused before delegation.
The existing identity command remains the durable source of frozen input and
exact-actor recovery; consumers must retain their UUIDv7 command on uncertain
responses and must not replace it to retry.

The staffclienttest package provides the actual owner API, ledger and least-privilege
application role against a checked canonical SQL file. It accepts only named
loopback test databases, creates a disposable isolated schema, and simulates only
native Zitadel and email delivery. Production does not import it. CI retains
the checked SQL path as ONBOARDING_TEST_SCHEMA for cross-owner integration
tests. A real database is required; the fixture never starts a local database.
