# Changelog

All notable changes to this module are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the module
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Releases are cut automatically by `release-please` on merge to `main`,
driven by Conventional Commit prefixes (`feat:` → minor, `fix:`/`docs:`/`chore:` → patch,
`feat!:` or `BREAKING CHANGE:` footer → major).

## [1.1.0](https://github.com/devotica-labs/terraform-aws-kms/compare/v0.1.1...v1.1.0) (2026-12-07)


### Features

* **kms:** enterprise-grade security hardening v1.1.0 ([c4c4f42](https://github.com/devotica-labs/terraform-aws-kms/commit/c4c4f422700b60104881e4cd484d55302993d69c))


### Miscellaneous Chores

* set release version ([d22c309](https://github.com/devotica-labs/terraform-aws-kms/commit/d22c3099177fbe4ffebee5f0c1c1df70043600b9))

## [1.1.0] - 2026-12-07

### Security (Kumar Abhinav review — Priority Fix)
- **ViaService bug fixed**: The `kms:ViaService` condition previously
  used the global endpoint (e.g. `s3.amazonaws.com`), which AWS never
  matches. The condition now builds the regional endpoint at plan time
  using the provider's region from `data.aws_region.current` (e.g. `s3.ap-south-1.amazonaws.com`).
  With the old value, all service-principal grants were silently dead.
  `service_principals` now accepts a bare service name (`s3`), the global principal
  (`s3.amazonaws.com`) or a regional principal (`logs.ap-south-1.amazonaws.com`); all
  produce a single-region endpoint. New optional `service_principal_region_override`.
- **kms:CreateGrant added**: Service principals now receive `kms:CreateGrant`
  with a `kms:GrantIsForAWSResource = true` condition, required by EBS,
  RDS, and S3 SSE-KMS for envelope key management. It is a separate policy statement:
  conditions within a statement are ANDed, and `kms:GrantIsForAWSResource` exists only on
  CreateGrant requests, so in the crypto statement it would block Encrypt/Decrypt.
- **OPA policy**: Added `policies/kms.rego` enforcing deletion window,
  key rotation (symmetric encryption keys — AWS does not rotate other key specs),
  a no-disabled-at-creation rule, and required tags, with tests in `policies/kms_test.rego`.

### Changed
- Provider version constraint updated to `>= 6.44, < 7.0` (library standard).
- Terraform version constraint updated to `>= 1.11.0`.
- CI Terraform version raised to 1.11.4.
- Tag merge order fixed: `ManagedBy` now reads `devotica-terraform` and
  cannot be overridden by `var.tags`.
- New output `service_principal_via_service_endpoints` shows the endpoint written into
  the key policy for each service principal.

### Tests
- Added `tests/mocks/aws.tfmock.hcl` for offline unit testing.
- Updated `mock_provider` to use mock source file.
- Added tests: `module_tags_cannot_be_overridden`,
  `service_principal_viaservice_builds_regional_endpoint`,
  `viaservice_accepts_every_principal_form`, `viaservice_region_override`.
- `tags_merged_with_defaults` updated for the new `ManagedBy` value.

## [0.1.1](https://github.com/devotica-labs/terraform-aws-kms/compare/v0.1.0...v0.1.1) (2026-06-17)


### Bug Fixes

* **release:** replace dead CycloneDX action with anchore/sbom-action ([#6](https://github.com/devotica-labs/terraform-aws-kms/issues/6)) ([b63a546](https://github.com/devotica-labs/terraform-aws-kms/commit/b63a546e0224877c211092304d8a7ca3fded1062))

## 0.1.0 (2026-06-15)


### Features

* initial terraform-aws-kms module ([517e8f0](https://github.com/devotica-labs/terraform-aws-kms/commit/517e8f0aae1dc754e804945961f22492d67b75b9))

## [Unreleased]

### Added
- Initial module scaffold.
- KMS key with sensible fintech defaults: annual rotation, 30-day deletion
  window, symmetric SYMMETRIC_DEFAULT / ENCRYPT_DECRYPT.
- Multi-region opt-in for cross-region DR.
- Feature-flagged key policy built from `key_administrators`, `key_users`,
  `service_principals` (gated by `kms:ViaService`), and an
  `additional_policy_statements` escape hatch.
- KMS alias (with the leading `alias/` prefix added by the module).
- `examples/basic` (single workload key) and `examples/complete` (full
  surface including multi-region + admins + users + service principals).
- `tests/unit.tftest.hcl` and `tests/contract.tftest.hcl` (mock_provider,
  plan-only), and `tests/integration.tftest.hcl` (real apply on
  workflow_dispatch).
