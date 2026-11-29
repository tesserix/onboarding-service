# Helivanta Staff account unlock

Work for [Helivanta #855](https://github.com/tesserix/helivanta/issues/855),
design `docs/superpowers/specs/2026-11-29-admin-unlock-design.md` in Helivanta
(D3 is this repository's part). The owner command and its client are
implemented. The Helivanta authorization, audit and Workforce UI are separate
work, and native end-to-end acceptance and deployment are unverified.

Zitadel locks the user, not a factor, after 10 wrong passwords or authenticator
codes (`maxPasswordAttempts`/`maxOtpAttempts`, tesserix-k8s `zitadel-bootstrap`),
and never unlocks by time. Helivanta IAM decides who may unlock whom: the
`iam.member.manage` permission, recent authentication, not self and an ordinary
member. Onboarding owns the native write, the command record and its evidence.

## Contract

`apps/api/customercontract/staff_account_unlock.go` defines both types.
`go run ./cmd/customercontract` generates their Zod schemas in
`contracts/customer-signup.ts`; `-check` verifies parity. `staffclient`
exposes `UnlockAccount` and `GetAccountUnlock`.

| Method | Path under `/v1/orgs/{tenant}/staff-account-unlocks/{command}` | Body / answer |
| ------ | -------------------------------------------------------------- | ------------- |
| `PUT`  | Base path, no query | `StaffAccountUnlockInput`; `200` with a receipt, or `503` |
| `GET`  | Base path, exactly one `actor_subject` query, no body | `200` with the stored receipt; `404` for another actor |

`StaffAccountUnlockInput` is a strict object: `actorSubject`, `subject` (the
native user), `staffId`, `expectedStaffVersion` (1 to 2^53-1) and `reason`
(1 to 500 characters, no surrounding space or control characters, the same
rules as the authenticator reset reason). Unknown, recased and duplicate keys
are refused with `400`. `actorSubject` must differ from `subject`.

`StaffAccountUnlockReceipt` is `{commandId, result}`:

| `result` | Meaning |
| -------- | ------- |
| `completed` | The account was `USER_STATE_LOCKED`; `POST /v2/users/{id}/unlock` was acknowledged and a readback is `USER_STATE_ACTIVE` at or after the acknowledged sequence. |
| `not_locked` | The account was not locked. Zitadel was not written. |
| `rejected` | Zitadel refused the unlock (400, 409 or 412), or the account is an organisation owner or manager. Final. |
| `unavailable` | Only from `GET`. `PUT` answers `503` instead. Retry the same command id. |

The command id is a client-generated UUIDv7, so a retry is the same command.
A final command (`completed`, `not_locked`, `rejected`) is replayed from its
record without reading or writing Zitadel. Reusing the id with a different
body is `409`. A user that is missing, deleted, a machine or owned by another
organisation is `404`, and no record is kept. A concurrent request holding a
fresh claim on the same command gets `503`, so two requests never both write.
A claim abandoned for over a minute can be reclaimed.

An unconfirmed unlock (lost acknowledgement, 5xx, readback still locked or
behind the acknowledgement) is recorded as `unavailable`. On retry the owner
reads the account again: still locked unlocks again; active is `completed`,
confirmed by that readback, because the earlier attempt may have cleared the
lock before its acknowledgement was lost.

Immediately before the unlock request the owner commits `native_unlock_sent_at`
on the claimed command. A retry answers `completed` from an active readback only
when that marker is set; without it nothing was sent, so an active account is
`not_locked`. A `completed` row requires the marker (database check). An outcome
known without a native write (`not_locked`, an owner/manager `rejected`) is
inserted already final in one transaction, so a lost record leaves no row and
a retry reads the account afresh rather than mistaking it for a sent unlock.

A command first claimed over 10 minutes ago never sends another unlock. If the
account is locked on such a resend, the command is decided `rejected`; if it is
active, the earlier attempt is confirmed `completed`. A late resend therefore
cannot unlock an account that was locked again afterwards. Start a new command
instead.

`GET` is read-only and answers `404` for a command that was never claimed or
decided (for example, when the account read was unavailable).

Unlock clears the lock and Zitadel's failed-attempt counter. It does not change
the password, the authenticator or security keys, and it signs nobody in.

## Record, audit and logging

`staff_account_unlock_commands` (tesserix-k8s `onboarding_db.sql`) keeps the
actor, target, Staff id and version, reason, state and the acknowledged native
sequence. Only `processing` and `unavailable` rows change. A decided row is
final, enforced by trigger, and the application role cannot update request
columns or delete rows.

Audit events are `staff.account.unlock.claim`, `.sent`, `.completed`, `.not_locked`,
`.rejected`, `.unavailable` and `.read`, carrying only `actor_subject`. The
reason is never in audit detail, logs or a receipt. Unavailable paths log only
their stage (`native_read`, `decide`, `claim`, `mark_sent`, `unlock`, `record`, or the Zitadel stage
`user_read`, `member_read`, `unlock`, `acknowledgement`, `readback`).

## Lock state on the staff read

`POST /v1/orgs/{tenant}/staff-identities/{command}/observations` already
reports `observation.state: "locked"` for `USER_STATE_LOCKED`, from a fresh
user read cross-checked against the `user.locked`/`user.unlocked` events.
Workforce reads the lock state from that field. No separate `locked` boolean
was added: it would duplicate `state`, and the pinned Helivanta client decodes
this receipt with unknown fields disallowed, so a new field breaks it until it
upgrades.
