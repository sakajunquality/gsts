# Security

`v0.2.0` is the first stable release. Its release gate ([record](docs/acceptance.md)) covered live acceptance of the exchange, policy, replay-denial, pinned-commit and revocation paths, a tool-assisted (Codex) security review with all findings fixed, local rate-limit boundary and fault-injection tests, and dependency and provenance checks. Organization trusted-issuer enforcement and the `claim` table were verified offline only, long-running operation and live fault injection were not tested, and there has been no human third-party security audit. Do not infer more than that record states.

## Reporting a vulnerability

Do not include credentials, private keys, or tokens in issues. Use [GitHub's private report form](https://github.com/sakajunquality/gsts/security/advisories/new). If that form is unavailable, contact the maintainer through an existing private channel; a public issue may request a private contact without disclosing exploit details.

## Trust boundaries

- The GitHub App key can authenticate as the App across all its installations. The gsts runtime's signing permission is consequently sensitive even though it cannot export key material. Restrict deployment, runtime IAM, and code changes.
- Repository default-branch writers can change repo policies. Org policy-repository writers can grant org-wide authority. Protect both with reviews, CODEOWNERS, and rulesets suitable for your organization.
- `GSTS_ALLOWED_ORGS` is required. `*` serves every organization where the App is installed: if the App can be installed by others, they can then use the deployment for their own organization and spend its KMS and GitHub budget. List organizations instead.
- Permission ceilings come from the policy and GitHub App installation. Repository policies cannot grant organization-level permissions. Org policies must name their repositories or opt into all of them with `["*"]`. Org permissions are not constrained by a `repositories` list.
- `[google] project` includes future matching service accounts. Email selectors can match a recreated account with the same email. Add numeric `subject` when immutable identity is needed.
- Audience overrides opt into accepting tokens issued for another audience. Avoid broad audience patterns. `azp` is not checked by default; pin it with `claim` or `claim_pattern` if needed.
- Service account impersonation permissions can allow another principal to mint a valid caller ID token. Control those permissions outside gsts.
- Replay prevention is per instance and in memory: each instance accepts a given ID token once (`GSTS_REPLAY_PROTECTION`, default on). It can be limited to listed issuers; tokens from the other issuers are then reusable until they expire, which Google metadata-server clients need. There is no fleet-wide store, so a stolen token may still be accepted once by each other instance or after a restart, and a full store (`GSTS_REPLAY_MAX_ENTRIES`) refuses exchanges with 429 rather than evicting live entries. Tokens are keyed by their decoded bytes, so alternate base64url encodings of one signature count as the same token. A `max_token_lifetime` policy restricts accepted ID-token lifetime; it does not shorten GitHub's returned token lifetime.
- The service audience allowlist (`GSTS_ALLOWED_AUDIENCES`, default `GSTS_IDENTIFIER`) is enforced after signature and timestamp verification and before any KMS or GitHub call; policy audience overrides can only select among allowlisted audiences. A validly signed token from an allowed issuer for any allowlisted audience still triggers App signing, installation lookup and a policy read before the policy's own audience, subject and claim checks run. The App's GitHub rate limit is shared; use org allowlists and monitor denied exchanges.
- Per-instance admission limits bound exchanges before KMS or GitHub work: a token bucket (default 60/minute, burst 10) and an in-flight cap (default 16); excess requests get 429 `overloaded`. They are charged only after the ID token is verified, admitted by the audience allowlist and not a replay, so unauthenticated requests cannot exhaust them. Such requests do local work on bounded input (parsing and one RSA verification) with no gsts-side rate or concurrency limit, so a flood of them can still consume CPU and request capacity up to the platform's concurrency and instance limits; set Cloud Run concurrency and `max_instances` accordingly. JWKS refreshes are limited to one per issuer every 30 seconds, and an expired key is never used while a refresh is withheld. They are in memory and per instance, so they are not a fleet-wide quota or per-identity fairness: a principal that can obtain validly signed tokens for an allowlisted audience (for example any GitHub Actions workflow) can still spend the shared budget. New instances and restarts start with a full burst. See [admission controls](docs/api.md#admission-and-retry-controls).
- Temporary read tokens are revoked on normal success/failure paths, including request cancellation. If the minted caller token cannot be delivered (the client disconnected before the response was written, or the write failed), gsts attempts to revoke it as well. An outage or process crash can leave them valid until expiry. Network uncertainty during token creation can also orphan a token. There is no exactly-once guarantee.
- HTTP responses do not reveal claim mismatch details. Logs contain authenticated identity information and need access controls, retention policy, and review.

## Key handling

GitHub generates the private key and downloads it as PEM. Initial import necessarily handles plaintext outside KMS. The import command performs wrapping in memory, but managed-language memory is not guaranteed to be securely erased. Choose a trusted import machine and account for backups and snapshots when deleting PEM copies. Never commit PEM, Terraform state, ADC files, or tokens.

Production configuration uses KMS only. `file` and `env` are explicitly gated by `GSTS_ALLOW_INSECURE_KEY=1` and are for local development. Do not set this flag in deployed services.

## Not yet done

Live verification of organization trusted-issuer enforcement and the `claim` table, KMS/GitHub fault injection, long-running operation, and an independent human security review of the authorization and cleanup paths. The CI workflow never requires production credentials.
