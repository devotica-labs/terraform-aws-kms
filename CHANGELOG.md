# Changelog

All notable changes to this module are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the module
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Releases are cut automatically by `release-please` on merge to `main`,
driven by Conventional Commit prefixes (`feat:` → minor, `fix:`/`docs:`/`chore:` → patch,
`feat!:` or `BREAKING CHANGE:` footer → major).

## [0.2.0](https://github.com/devotica-labs/terraform-aws-kms/compare/v0.1.1...v0.2.0) (2026-12-17)


### ⚠ BREAKING CHANGES

* key administrators can no longer call kms:CreateGrant (or any kms:Create* action other than kms:CreateAlias); grant it through additional_policy_statements if a principal really needs it. deletion_window_in_days below 14 now fails plan; set 14-30. tags must include Environment set to "dev", "stage" or "prod" ("production" becomes "prod", "example" becomes "dev"); a missing Environment tag fails plan.

### Features

* drop CreateGrant from key admins, 14-day deletion minimum, Environment tag ([b6e9fd3](https://github.com/devotica-labs/terraform-aws-kms/commit/b6e9fd31297e2e349b3e98ee0a1f551286c66b9f))
* **kms:** enterprise-grade security hardening v1.1.0 ([c4c4f42](https://github.com/devotica-labs/terraform-aws-kms/commit/c4c4f422700b60104881e4cd484d55302993d69c))


### Bug Fixes

* make the KMS policy correct on real plan JSON; add the Environment rule ([84c906b](https://github.com/devotica-labs/terraform-aws-kms/commit/84c906b4606806378e6bb2d5a770a6805ea500f2))


### Miscellaneous Chores

* release as 0.2.0 ([96ea826](https://github.com/devotica-labs/terraform-aws-kms/commit/96ea82666800e0f5f1147561b9350e0c6cbe9b46))
* release as 0.2.0 ([932b5e1](https://github.com/devotica-labs/terraform-aws-kms/commit/932b5e154f719199bcf92a74d4f8305ea273fed7))
* set release version ([d22c309](https://github.com/devotica-labs/terraform-aws-kms/commit/d22c3099177fbe4ffebee5f0c1c1df70043600b9))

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
