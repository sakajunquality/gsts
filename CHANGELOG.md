# Changelog

## Unreleased

**Breaking** (see [Upgrading from v0.2 to v0.3](docs/upgrading-v0.3.md) before deploying):

- `GSTS_ALLOWED_ORGS` is required; startup fails when it is empty. Set `*` to keep serving every organization where the App is installed. The Terraform module's `allowed_orgs` no longer has a default.
- Org policies must set `repositories`; a policy without it is denied with 403 `invalid_policy` and fails `gsts policy validate --org`. Write `repositories = ["*"]` to keep permitting every repository the installation can access.

Other changes:

- Release images now carry a Sigstore-signed GitHub build provenance attestation pushed to GHCR. Verify with `gh attestation verify oci://ghcr.io/sakajunquality/gsts@sha256:... --repo sakajunquality/gsts`.
- Charge the exchange rate limit and in-flight cap after the ID token is verified, admitted by the audience allowlist and checked for replay, instead of before parsing the request. Unauthenticated or forged requests no longer spend the budget; they are bounded by request limits and platform concurrency instead. A 429 `overloaded` response no longer consumes the ID token.
- Bound JWKS refreshes to one per issuer every 30 seconds for every token, including tokens naming a cached key. While a refresh is withheld, an expired key is not used and a failed refresh is not retried; affected requests get 502 `upstream_error` rather than 401.
- `GSTS_REPLAY_PROTECTION` also accepts a comma-separated list of issuers, so replay protection can stay on for GitHub Actions while Google metadata-server tokens remain reusable.
- Action: retry HTTP 429 `overloaded` up to three times, honoring `Retry-After` (capped at 30 seconds) with a fresh OIDC token each time. Other failures are still never retried.
- Log `allowed_orgs_unrestricted` at startup when `GSTS_ALLOWED_ORGS` is empty, and `org_policy_all_repositories` when an org-scope exchange uses a policy without `repositories`.
- Terraform: add `replay_protection`, `replay_max_entries`, `org_trust_file` and `kms_protection_level`.
- Pin `govulncheck` in CI and the release workflow; refresh stale wording in `SECURITY.md` and `README.md`.
- Bump Go to 1.27.4 (toolchain, build image) and update all Go module dependencies, including `cloud.google.com/go/kms` v1.37.0, `golang-jwt/jwt/v5` v5.4.0, `gax-go/v2` v2.27.1, `tink-go/v2` v2.9.0 and `google.golang.org/grpc` v1.85.0.

## v0.2.0

First stable release. `v0.2.0-rc.1` (same code) passed live Cloud Run / Cloud KMS / GitHub acceptance of the exchange, policy, replay-denial, pinned-commit and revocation paths ([record](docs/acceptance.md)); organization trusted-issuer enforcement and the `claim` table were verified offline only. Stable tags update `latest`.

Changes since `v0.2.0-alpha.1`:

- Pin policy reads to one revision: each exchange resolves the default branch head commit of each repository it reads and fetches the trust file and identity policy at that SHA, so a branch update mid-exchange cannot combine files from different revisions. Adds one GitHub call per repository read; logs `policy_commit` / `org_trust_commit`.
- Revoke the minted caller token when the response cannot be delivered (request already cancelled before the write, or a write/flush error), log `caller_token_revoked_undelivered`, and log `exchange_success` only after delivery.
- Run JWKS discovery/refresh on its own deadline, independent of the initiating request, and apply the 30-second unknown-key throttle only after the attempt completes, so a cancelled request cannot leave an issuer's empty key cache throttled.
- Record the `v0.2.0` release-gate work (repository security settings, dependency and provenance checks, local rate-limit boundary and fault-injection tests, tool-assisted security review) and the `v0.2.0-rc.1` live acceptance in `docs/acceptance.md`.

Changes since `v0.1.0-alpha.2` are listed under `v0.2.0-alpha.1` below.

## v0.2.0-alpha.1

Prerelease for live acceptance testing of the v0.2 features. Not production-ready.

- Add per-instance, in-memory ID-token replay prevention (`GSTS_REPLAY_PROTECTION`, `GSTS_REPLAY_MAX_ENTRIES`); reused tokens get 403 `token_replayed`. Tokens are keyed by decoded bytes, a full store returns 429 `overloaded`, and a token expiring before the check returns 401.
- Add opt-in organization trusted-issuer allowlist (`GSTS_ORG_TRUST_FILE`, `gsts policy validate-trust`); issuers outside the org file get 403 `issuer_not_trusted`. An inaccessible org policy repository fails closed.
- Add exact-match `claim` table to trust policies (strings, integers, booleans; strict types) for pinning immutable claims such as `repository_id`.
- Document the `v0.1.0-alpha.2` live acceptance record (`docs/acceptance.md`) and the sts-cat migration guide (`docs/migration-sts-cat.md`); update status wording and reconcile SECURITY.md trust-boundary text with the current admission controls.
- The v0.2 features above have not been live-tested; this tag exists to run that acceptance.

## v0.1.0-alpha.2

- Separate process liveness (`/live`) from fresh App signing/authentication readiness (`/ready`); remove `/healthz`.
- Reject unlisted audiences before KMS/GitHub and bound per-instance exchange concurrency/rate/burst.
- Add a reusable Node24 GitHub Action with OIDC, masking and post-job token revocation.
- Add offline `policy validate/test` commands and workflow-reference fixtures.
- Propagate rate-limit retry delays and log request IDs, stage timings and policy content fingerprints.
- Passed live Cloud Run / Cloud KMS / GitHub acceptance of the core exchange, policy and revocation paths; see `docs/acceptance.md` for what was and was not covered.

## v0.1.0-alpha.1

- Update Go to 1.26.9 and x/net to v0.60.0 with required transitive dependencies for the October security fixes.
- Add prerelease/manual GHCR publication, digest-based promotion, and dual-platform version checks.
- OIDC exchange for Google service accounts and GitHub Actions.
- Repository/org TOML trust policies, Google selectors, and request scope narrowing.
- Cloud KMS signing with CRC32C integrity checks and App JWT caching.
- In-memory RSA/AES KMS import command and local-only PEM signer.
- Default-branch policy reads, scoped temporary tokens, and explicit revocation.
- Cloud Run/KMS/IAM Terraform module, nonroot container, and deployment runbook.
- Structured audit logs, security tests, CI, and opt-in tag-triggered image publication.
