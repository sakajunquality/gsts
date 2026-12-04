variable "project_id" {
  description = "Google Cloud project with Cloud Run and Cloud KMS APIs enabled."
  type        = string
}
variable "region" {
  description = "Cloud Run and KMS region."
  type        = string
}
variable "name" {
  description = "Resource name; the service account ID appends -runtime."
  type        = string
  default     = "gsts"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,20}[a-z0-9]$", var.name))
    error_message = "name must be 4–22 lowercase letters, numbers, or hyphens."
  }
}
variable "github_app_id" {
  description = "GitHub App ID."
  type        = string
  validation {
    condition     = can(regex("^[1-9][0-9]*$", var.github_app_id))
    error_message = "github_app_id must be a positive integer."
  }
}
variable "identifier" {
  description = "Stable audience URL; need not resolve. Avoids a Cloud Run URL dependency cycle."
  type        = string
  validation {
    condition     = can(regex("^https://[^/?#]+[^?#]*$", var.identifier))
    error_message = "identifier must be an HTTPS URL."
  }
}
variable "image" {
  description = "Cloud Run-compatible image URL, preferably pinned by digest. No unreleased default image."
  type        = string
}
variable "kms_key_version_number" {
  description = "Imported key version number; 1 reserves the initial bootstrap version. Change after rotation."
  type        = number
  default     = 1
  validation {
    condition     = var.kms_key_version_number >= 1 && floor(var.kms_key_version_number) == var.kms_key_version_number
    error_message = "Use a positive integer version number."
  }
}
variable "allowed_orgs" {
  description = "Allowed GitHub organizations (required). [\"*\"] serves every organization where this App is installed."
  type        = list(string)
  validation {
    condition     = length(var.allowed_orgs) > 0 && (join(",", var.allowed_orgs) == "*" || alltrue([for org in var.allowed_orgs : can(regex("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$", org))]))
    error_message = "Set at least one organization, or [\"*\"] alone to serve every organization where the App is installed."
  }
}
variable "allowed_issuers" {
  description = "Enabled issuers from the built-in Google and GitHub Actions allowlist."
  type        = list(string)
  default     = ["https://accounts.google.com", "https://token.actions.githubusercontent.com"]
  validation {
    condition     = length(var.allowed_issuers) > 0 && alltrue([for issuer in var.allowed_issuers : contains(["https://accounts.google.com", "https://token.actions.githubusercontent.com"], issuer)])
    error_message = "Only Google and GitHub Actions issuers are supported."
  }
}
variable "allow_unauthenticated" {
  description = "Grant allUsers Cloud Run invoker. False requires separately configured IAM and X-Serverless-Authorization; see docs."
  type        = bool
  default     = true
}
variable "min_instances" {
  description = "Minimum Cloud Run instances."
  type        = number
  default     = 0
  validation {
    condition     = var.min_instances >= 0 && floor(var.min_instances) == var.min_instances
    error_message = "min_instances must be a nonnegative integer."
  }
}
variable "max_instances" {
  description = "Maximum Cloud Run instances."
  type        = number
  default     = 10
  validation {
    condition     = var.max_instances >= 1 && floor(var.max_instances) == var.max_instances
    error_message = "max_instances must be a positive integer."
  }
}
variable "deletion_protection" {
  description = "Protect Cloud Run from accidental Terraform deletion. The KMS key is always protected."
  type        = bool
  default     = true
}

variable "allowed_audiences" {
  description = "Exact service audience allowlist; empty defaults to identifier. Policies cannot expand this list."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for audience in var.allowed_audiences : length(trimspace(audience)) > 0 && length(audience) <= 2048 && !can(regex("[,\\r\\n\\t]", audience))])
    error_message = "Audiences must be nonempty, at most 2048 characters, and contain no commas or control whitespace."
  }
}

variable "max_concurrent_exchanges" {
  description = "Per-instance exchange admission limit; see docs/api.md."
  type        = number
  default     = 16
  validation {
    condition     = var.max_concurrent_exchanges >= 1 && var.max_concurrent_exchanges <= 10000 && floor(var.max_concurrent_exchanges) == var.max_concurrent_exchanges
    error_message = "Use a positive integer no larger than 10000."
  }
}

variable "exchange_rate_per_minute" {
  description = "Per-instance exchange admission limit; see docs/api.md."
  type        = number
  default     = 60
  validation {
    condition     = var.exchange_rate_per_minute >= 1 && var.exchange_rate_per_minute <= 1000000 && floor(var.exchange_rate_per_minute) == var.exchange_rate_per_minute
    error_message = "Use a positive integer no larger than 1000000."
  }
}

variable "exchange_burst" {
  description = "Per-instance exchange admission limit; see docs/api.md."
  type        = number
  default     = 10
  validation {
    condition     = var.exchange_burst >= 1 && var.exchange_burst <= 1000000 && floor(var.exchange_burst) == var.exchange_burst
    error_message = "Use a positive integer no larger than 1000000."
  }
}

variable "replay_protection" {
  description = "on, off, or a comma-separated list of issuers whose ID tokens are single-use per instance. Google metadata servers reuse ID tokens, so list only the GitHub Actions issuer when Google workloads exchange more than once per token lifetime."
  type        = string
  default     = "on"
  validation {
    condition     = contains(["on", "off"], var.replay_protection) || (length(var.replay_protection) > 0 && alltrue([for issuer in split(",", var.replay_protection) : contains(["https://accounts.google.com", "https://token.actions.githubusercontent.com"], trimspace(issuer))]))
    error_message = "Use on, off, or a comma-separated list of the Google and GitHub Actions issuers."
  }
}

variable "replay_max_entries" {
  description = "Per-instance replay store capacity; see docs/configuration.md."
  type        = number
  default     = 100000
  validation {
    condition     = var.replay_max_entries >= 1 && var.replay_max_entries <= 10000000 && floor(var.replay_max_entries) == var.replay_max_entries
    error_message = "Use a positive integer no larger than 10000000."
  }
}

variable "org_trust_file" {
  description = "Repository-relative path of the organization trusted-issuers file in the org policy repository; empty disables it. See docs/policies.md."
  type        = string
  default     = ""
  validation {
    condition     = var.org_trust_file == "" || (can(regex("^[^/\\\\?#]+(/[^/\\\\?#]+)*$", var.org_trust_file)) && !strcontains(var.org_trust_file, "..") && !contains(split("/", var.org_trust_file), "."))
    error_message = "org_trust_file must be a clean repository-relative path: no leading or trailing slash, empty or . segments, .., backslashes, ? or #."
  }
}

variable "kms_protection_level" {
  description = "Protection level of the signing key. Set before the key is created; the import job uses the same level."
  type        = string
  default     = "SOFTWARE"
  validation {
    condition     = contains(["SOFTWARE", "HSM"], var.kms_protection_level)
    error_message = "Use SOFTWARE or HSM."
  }
}
