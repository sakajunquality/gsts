# Upgrading from v0.2 to v0.3

v0.3 makes two settings that used to default to "everything" mandatory, and changes how admission limits, JWKS refreshes and replay protection behave. **A v0.2 deployment that relied on either default stops working after the upgrade until you change its configuration or policies.** Read this page before you deploy `v0.3.0-rc.1` or later.

The full list of changes is in the [CHANGELOG](../CHANGELOG.md).

## Am I affected?

| You… | Required action |
| --- | --- |
| Run gsts with `GSTS_ALLOWED_ORGS` empty or unset (the Terraform module's old default `allowed_orgs = []`) | **Yes.** Set it before upgrading; see [step 2](#2-set-gsts_allowed_orgs). |
| Have org-scope policies (in the org's `.github` repository) without a `repositories` line | **Yes.** Add it before upgrading; see [step 1](#1-add-repositories-to-every-org-policy). |
| Only use repository-scope policies and already set `GSTS_ALLOWED_ORGS` | No required action. Read [behavior changes](#behavior-changes) for what you may observe. |
| Use the [GitHub Action](../action/README.md) | No required action. The Action now retries 429 `overloaded` responses. |

## Breaking changes

### `GSTS_ALLOWED_ORGS` is required

v0.2 treated an empty value as "serve every organization where the App is installed". v0.3 refuses to start when it is empty and reports:

```text
GSTS_ALLOWED_ORGS is required; set "*" to serve every organization where the App is installed
```

| Before (v0.2) | After (v0.3) |
| --- | --- |
| unset or empty → all organizations | startup error |
| `example-org,other-org` | unchanged |
| — | `*` → all organizations (explicit opt-in; startup logs `allowed_orgs_unrestricted`) |

`*` must be the only entry; `*,example-org` is rejected.

### Org policies must set `repositories`

v0.2 treated an org policy without `repositories` as "every repository the installation can access". v0.3 rejects such a policy: exchanges get **403 `invalid_policy`** and `gsts policy validate --org` fails with:

```text
org policies must set repositories; use ["*"] for all installed repositories
```

Before (v0.2, implicitly all repositories):

```toml
[google]
service_account = "ci@my-project.iam.gserviceaccount.com"

[permissions]
contents = "read"
```

After (v0.3), either an explicit list (preferred):

```toml
repositories = ["infra", "api"]

[google]
service_account = "ci@my-project.iam.gserviceaccount.com"

[permissions]
contents = "read"
```

or the explicit "all" form, which keeps the v0.2 behavior and logs `org_policy_all_repositories` on each exchange:

```toml
repositories = ["*"]
```

`repositories` is a root TOML field, so it must come before the first `[table]` header. `["*"]` must be the only entry. Repository-scope policies still must not set `repositories`, including `["*"]`.

Writing `repositories = ["*"]` in a policy is **also valid on v0.2.x**: v0.2 treats `*` as an invalid repository name and denies the exchange. So do not add `["*"]` while v0.2 is still serving traffic. Add explicit lists first (valid on both versions), and add `["*"]` only together with the v0.3 rollout.

### Terraform: `allowed_orgs` has no default

The `terraform/google` module now requires `allowed_orgs`. `terraform plan` fails until you set it:

```hcl
module "gsts" {
  # ...
  allowed_orgs = ["example-org"] # or ["*"] for every organization where the App is installed
}
```

## Upgrade steps

Do these in order. Steps 1 and 2 must be complete before the new image serves traffic.

### 1. Add `repositories` to every org policy

List the org policies in each organization's policy repository (default `.github`, path `.github/gsts/*.sts.toml`), then validate each one with the v0.3 binary:

```sh
# Build or pull a v0.3 binary first.
for f in .github/gsts/*.sts.toml; do
  gsts policy validate --policy "$f" --org || echo "NEEDS FIX: $f"
done
```

Run this from a checkout of the org policy repository. Every file reported as `NEEDS FIX` with the `org policies must set repositories` message needs a `repositories` line.

- Where you can, add an explicit list. It works on both v0.2 and v0.3, so you can merge it now.
- Where a policy truly needs every repository, plan to add `repositories = ["*"]` at the same time as the v0.3 rollout (see the note above), or accept that the policy is denied for the short window between the policy change and the rollout.

If you check policies in CI with [`gsts policy validate/test`](policy-cli.md), update the `gsts` version used in CI too.

### 2. Set `GSTS_ALLOWED_ORGS`

Set the organizations this deployment serves. With Cloud Run directly:

```sh
gcloud run services update gsts --region REGION \
  --update-env-vars GSTS_ALLOWED_ORGS=example-org,other-org
```

With the Terraform module, set `allowed_orgs` as shown above. Setting it on v0.2 first is safe: a non-empty list behaves the same on both versions.

Use `*` only if you deliberately serve every organization that installs the App. If the App can be installed by other people, they can then use your deployment and spend its KMS and GitHub budget.

### 3. Review the new optional settings

None of these is required; the defaults match v0.2 behavior.

| Setting (env / Terraform) | Default | When to change |
| --- | --- | --- |
| `GSTS_REPLAY_PROTECTION` / `replay_protection` | `on` | Set to `https://token.actions.githubusercontent.com` if Google workloads reuse one metadata-server ID token for several exchanges: replay protection then stays on for GitHub Actions only. |
| `GSTS_REPLAY_MAX_ENTRIES` / `replay_max_entries` | `100000` | Raise for very high exchange volume per instance. |
| `GSTS_ORG_TRUST_FILE` / `org_trust_file` | empty (off) | Opt into [organization trusted issuers](policies.md#organization-trusted-issuers). |
| — / `kms_protection_level` | `SOFTWARE` | Only for a **new** key. Leave the default on existing deployments: the key ring's key is not changed in place. |

### 4. Verify and deploy the new image

Release images from `v0.3.0-rc.1` onward carry a signed GitHub build provenance attestation. Resolve the tag to a digest, verify it, and deploy the digest:

```sh
gh attestation verify oci://ghcr.io/sakajunquality/gsts@sha256:... --repo sakajunquality/gsts
```

Then deploy `ghcr.io/sakajunquality/gsts@sha256:...` as described in the [deployment runbook](deployment.md).

### 5. Check after rollout

- The service starts and `/ready` succeeds ([health checks](health.md)). A startup failure that mentions `GSTS_ALLOWED_ORGS` means step 2 is missing.
- Search logs for `exchange_denied` with `reason` `invalid_policy`. These are org policies still missing `repositories` (step 1).
- Optionally search for `org_policy_all_repositories` and `allowed_orgs_unrestricted` to find remaining "all" opt-ins you may want to narrow later.

### Rollback

Redeploy the previous v0.2 image digest. Explicit `repositories` lists and a non-empty `GSTS_ALLOWED_ORGS` keep working on v0.2. Policies with `repositories = ["*"]` do not: remove that line (v0.2 then means "all repositories" again) when you roll back.

## Behavior changes

These need no configuration change, but clients and dashboards may see different results.

- **Admission limits are charged only for authenticated requests.** The per-instance rate limit and in-flight cap now apply after the ID token is verified, its audience allowed and its replay check passed. Unauthenticated or forged requests no longer use up the budget, and they are no longer limited by gsts either: they are bounded only by Cloud Run concurrency and `max_instances`. Set those accordingly. A 429 `overloaded` response no longer consumes the ID token, so the caller can retry with the same token.
- **JWKS refreshes are limited to one per issuer every 30 seconds** for all tokens. While a refresh is held back, an expired key is not used. A token signed by such a key now gets **502 `upstream_error`** (retryable) instead of 401.
- **Replay protection can be limited to some issuers** (see step 3). With the default `on`, behavior is unchanged.
- **The GitHub Action retries 429 `overloaded`** up to three times. It honors `Retry-After` (capped at 30 seconds) and fetches a fresh OIDC token for each attempt. Other errors are still not retried.
- **New log events:** `allowed_orgs_unrestricted` at startup when `GSTS_ALLOWED_ORGS=*`, and `org_policy_all_repositories` for each org-scope exchange under `repositories = ["*"]`.

## Help

Open an issue if something in this guide does not match what you see. Report security problems privately as described in [SECURITY.md](../SECURITY.md).
