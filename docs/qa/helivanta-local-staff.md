# Local Helivanta Staff recipient fixture

Refs tesserix/helivanta#1965 and #2011; stacked on onboarding-service#71.

The explicitly enabled local customer-onboarding fixture now configures the
existing Staff identity service with the real local Zitadel adapter. Staff
creation remains role-free; native account creation, verification and password
setup do not grant IAM membership, a Staff link or review/operating authority.
The fixture refuses creation contacts outside `@helivanta.invalid` and Staff
given names without the `TEST ` prefix. Existing product-machine authentication,
current owner authorization and command persistence remain authoritative.

Only the four canonical POST recipient actions are admitted to the local
customer workload boundary. The fixture-only bearer is refused for these
requests. Unknown actions retain 404. The local mail transport delivers only to
synthetic Mailpit recipients. Staff links use the same explicit local origin as
customer links; the default client still uses production HTTPS. Native opaque
codes retain their original fragment encoding.

Before this change, regression tests failed because a Staff recipient status
request returned 404 and a local invitation pointed to production. A separate
synthetic-contact test failed because the wrapper accepted a real-contact
creation request. After the correction, both entire affected packages pass with
`go test -race -tags identityfixture ./internal/signupmail ./cmd/helivanta-identity-fixture -count=1`
from apps/api. The existing opaque-code test caught a double-encoding error in
the first implementation; fragment encoding was corrected without weakening it.
The non-fixture mail suite and focused go vet are also required.

Native Helivanta account creation, recipient setup, MFA, ordinary membership,
Staff linking and independent review acceptance are recorded separately in the
Helivanta story. These unit and boundary results do not complete that journey.
No production deployment, database migration, administrator grant or policy
activation is part of this fixture correction.

## Native signup identity-scope diagnosis

Helivanta's email/password proof-response-loss cases reach native password
completion, where the private identity credential projection returns 404.
`customerIdentityScope` remains strict: current tenant-owned organization,
product enrollment and native proof are still required. The account lookup
boundary now records a fixed info-level `account lookup denied` phase for
`ErrNotFound`, while dependency failures retain the existing error-level message.
Neither log includes tenant, subject, mailbox proof or upstream error/body text.

The diagnostic regression first failed in hosted run 47763406933 on d07c205
because no denial phase was emitted. The collector consumer allowlists only the
four existing scope phases. This does not establish the rejected live condition,
change admission or relax the strict fresh-tenant decision in #41. A new pinned
native run is required to observe the actual rejected phase.

## Native proof progress and provisioning scheduling

Real PostgreSQL regressions failed in run 47765197186 on 68abfbf: newly verified
email, password proof and durable credential configuration all stayed behind an
older retry delay, and a delivery leased before the proof could schedule another
old delay after proof committed. No native permission or scope assertion failed
in those tests; they reproduce the owner queue's timing independently.

New durable proof progress now brings pending provisioning due immediately in
the same owner write. An active lease is preserved. When that older lease
finishes, it compares its captured proof/credential state with current durable
state and preserves the wake-up if progress occurred. Lease and intent-state
fences remain; an old result after reassignment still conflicts. Repeated proof
with unchanged durable state cannot bypass provisioning backoff. No new worker,
service, migration, native policy, retry budget or application authorization is
introduced. Strict enrollment/native proof still gates identity projection.
Hosted green and exact-pin browser acceptance remain required.
