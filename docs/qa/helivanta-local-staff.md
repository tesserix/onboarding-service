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
