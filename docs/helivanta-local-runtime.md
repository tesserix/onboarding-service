# Helivanta local customer onboarding

The `identityfixture`-only `helivanta-identity-fixture` command supports
`-customer-onboarding` alongside `-staff-mfa-recovery` and its isolated recovery
mailbox. It requires `HELIVANTA_ENV=dev`, `HELIVANTA_LOCAL_ONBOARDING=true`, the exact
local Zitadel issuer, its fixed loopback fixture database and the owned local
Kubernetes workload configuration. Production builds exclude this command.

Fresh commands require real, audience-bound TokenReview authorization; the static
read/recovery fixture credential cannot create or prove a customer signup. The
native organization controller's activation audience is separate from the app's
customer-onboarding audience. All newly accepted workspace names start with
`TEST ` and owner addresses end in `@helivanta.invalid`.

The service runs the production customer state machine, native code/password
verification, claim client, enrollment callback and durable delivery leases.
Claims go to a real local Kubernetes API. Identity and owner decisions remain in
Zitadel and the existing published handlers; the fixture does not create product
membership rows itself or synthesize a completed receipt.

New verification emails use local links and SMTP delivery to `mailpit:1025`.
No request reaches Resend. Existing isolated recovery messages retain their
private fixture outbox. Native codes are sensitive: keep the mailbox and browser
profile private and exclude them from Git, screenshots, traces and logs.

The Helivanta Compose launcher owns boot order, private mounts and verification
inbox exposure. Kubernetes/SMTP/storage adapters establish local QA evidence;
this does not assert production cloud availability or regulatory acceptance.
