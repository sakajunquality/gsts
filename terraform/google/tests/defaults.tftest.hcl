# Terraform >= 1.7; mocked plans never contact Google Cloud.
mock_provider "google" {}

variables {
  project_id    = "gsts-test-project"
  region        = "asia-northeast1"
  github_app_id = "12345"
  allowed_orgs  = ["example-org"]
  identifier    = "https://gsts.example.com"
  image         = "ghcr.io/example/gsts:v0.1.0"
}

run "default_bootstrap" {
  command = plan

  assert {
    condition     = can(regex("^[a-z][-a-z0-9]{4,28}[a-z0-9]$", google_service_account.gsts.account_id))
    error_message = "The default runtime account ID must satisfy Google's 6–30 character constraint."
  }
  assert {
    condition     = google_kms_crypto_key.gsts.import_only && google_kms_crypto_key.gsts.skip_initial_version_creation
    error_message = "Bootstrap must create an empty import-only key."
  }
  assert {
    condition     = google_cloud_run_v2_service.gsts.template[0].containers[0].startup_probe[0].http_get[0].path == "/live"
    error_message = "Bootstrap must use process liveness, independent of KMS readiness."
  }
  assert {
    condition     = google_kms_crypto_key_iam_member.signer.role == "roles/cloudkms.signerVerifier"
    error_message = "The runtime must have signing permissions only."
  }
}

run "longest_name" {
  command = plan
  variables {
    name = "abcdefghijklmnopqrstuv"
  }
  assert {
    condition     = can(regex("^[a-z][-a-z0-9]{4,28}[a-z0-9]$", google_service_account.gsts.account_id))
    error_message = "The longest resource name must still yield a valid service account ID."
  }
}

run "default_environment" {
  command = plan
  assert {
    condition     = { for e in google_cloud_run_v2_service.gsts.template[0].containers[0].env : e.name => e.value }["GSTS_REPLAY_PROTECTION"] == "on"
    error_message = "Replay protection must default to on."
  }
  assert {
    condition     = !contains([for e in google_cloud_run_v2_service.gsts.template[0].containers[0].env : e.name], "GSTS_ORG_TRUST_FILE")
    error_message = "The org trust file must stay disabled by default."
  }
  assert {
    condition     = google_kms_crypto_key.gsts.version_template[0].protection_level == "SOFTWARE"
    error_message = "The default protection level must not change."
  }
}

run "v02_settings" {
  command = plan
  variables {
    replay_protection    = "https://token.actions.githubusercontent.com"
    org_trust_file       = ".github/gsts/trusted-issuers.toml"
    kms_protection_level = "HSM"
  }
  assert {
    condition     = { for e in google_cloud_run_v2_service.gsts.template[0].containers[0].env : e.name => e.value }["GSTS_REPLAY_PROTECTION"] == "https://token.actions.githubusercontent.com"
    error_message = "Per-issuer replay protection must reach the service."
  }
  assert {
    condition     = { for e in google_cloud_run_v2_service.gsts.template[0].containers[0].env : e.name => e.value }["GSTS_ORG_TRUST_FILE"] == ".github/gsts/trusted-issuers.toml"
    error_message = "The org trust file must reach the service."
  }
  assert {
    condition     = google_kms_crypto_key.gsts.version_template[0].protection_level == "HSM"
    error_message = "The protection level must be configurable."
  }
}

run "rejects_unsafe_settings" {
  command = plan
  variables {
    replay_protection = "https://issuer.example"
    org_trust_file    = "../trusted-issuers.toml"
  }
  expect_failures = [var.replay_protection, var.org_trust_file]
}

run "rejects_unclean_trust_path_dot" {
  command = plan
  variables {
    org_trust_file = "."
  }
  expect_failures = [var.org_trust_file]
}

run "rejects_unclean_trust_path_segments" {
  command = plan
  variables {
    org_trust_file = "dir//trusted-issuers.toml"
  }
  expect_failures = [var.org_trust_file]
}

run "rejects_unclean_trust_path_prefix" {
  command = plan
  variables {
    org_trust_file = "./trusted-issuers.toml"
  }
  expect_failures = [var.org_trust_file]
}

run "rejects_unclean_trust_path_trailing_slash" {
  command = plan
  variables {
    org_trust_file = "dir/"
  }
  expect_failures = [var.org_trust_file]
}

run "allowed_orgs_wildcard" {
  command = plan
  variables {
    allowed_orgs = ["*"]
  }
  assert {
    condition     = { for e in google_cloud_run_v2_service.gsts.template[0].containers[0].env : e.name => e.value }["GSTS_ALLOWED_ORGS"] == "*"
    error_message = "wildcard must reach GSTS_ALLOWED_ORGS"
  }
}

run "allowed_orgs_rejects_empty" {
  command = plan
  variables {
    allowed_orgs = []
  }
  expect_failures = [var.allowed_orgs]
}

run "allowed_orgs_rejects_mixed_wildcard" {
  command = plan
  variables {
    allowed_orgs = ["*", "example-org"]
  }
  expect_failures = [var.allowed_orgs]
}
