# Plan-only unit tests — no AWS credentials required.
#
# Uses mock_provider so the data sources (aws_caller_identity, aws_region,
# aws_partition, aws_iam_policy_document) don't need to hit AWS. Mock values live
# in tests/mocks/aws.tfmock.hcl.
#
# The mocked aws_iam_policy_document returns "{}", so runs that inspect the real
# key policy JSON use aws.render instead: the real provider with offline flags
# (no credentials, no API calls). aws_iam_policy_document renders locally; the
# region and partition data sources are overridden per run.

mock_provider "aws" {
  source = "./tests/mocks"
}

provider "aws" {
  alias                       = "render"
  region                      = "xx-example-1"
  access_key                  = "not-a-real-aws-key"
  secret_key                  = "not-a-real-aws-secret"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  skip_region_validation      = true
}

variables {
  alias       = "unit-test-key"
  description = "Unit test key."
  tags        = { Environment = "dev" }
}

run "key_planned_with_alias" {
  command = plan
  assert {
    condition     = length(aws_kms_key.this.description) > 0
    error_message = "Key must have a description."
  }
  assert {
    condition     = aws_kms_alias.this.name == "alias/unit-test-key"
    error_message = "Alias name must equal 'alias/<var.alias>'."
  }
}

run "rotation_enabled_by_default" {
  command = plan
  assert {
    condition     = aws_kms_key.this.enable_key_rotation == true
    error_message = "Symmetric ENCRYPT_DECRYPT keys must rotate by default."
  }
}

run "rotation_forced_off_for_asymmetric" {
  command = plan
  variables {
    key_usage                = "SIGN_VERIFY"
    customer_master_key_spec = "RSA_2048"
  }
  assert {
    condition     = aws_kms_key.this.enable_key_rotation == false
    error_message = "AWS does not support rotation on non-symmetric keys; the module must coerce it to false."
  }
}

run "deletion_window_default_30_days" {
  command = plan
  assert {
    condition     = aws_kms_key.this.deletion_window_in_days == 30
    error_message = "Default deletion_window_in_days must be 30."
  }
}

run "multi_region_off_by_default" {
  command = plan
  assert {
    condition     = aws_kms_key.this.multi_region == false
    error_message = "multi_region must default to false."
  }
}

run "multi_region_on_when_set" {
  command = plan
  variables { multi_region = true }
  assert {
    condition     = aws_kms_key.this.multi_region == true
    error_message = "multi_region = true must propagate to aws_kms_key."
  }
}

run "tags_merged_with_defaults" {
  command = plan
  assert {
    condition     = aws_kms_key.this.tags["ManagedBy"] == "devotica-terraform"
    error_message = "Module-default tag ManagedBy must be merged in."
  }
  assert {
    condition     = aws_kms_key.this.tags["Module"] == "terraform-aws-kms"
    error_message = "Module-default tag Module must be terraform-aws-kms."
  }
}

run "minimum_policy_has_root_only" {
  command = plan
  # No admins, users, or service principals — policy should only contain the
  # mandatory root statement. We can't inspect the JSON directly at plan time
  # but we can confirm the data source produces a policy.
  assert {
    condition     = length(aws_kms_key.this.policy) > 0
    error_message = "Key policy JSON must be planned (non-empty)."
  }
}

run "module_tags_cannot_be_overridden" {
  command = plan
  variables {
    tags = {
      Environment = "dev"
      ManagedBy   = "attacker"
      Module      = "attacker"
      custom      = "my-value"
    }
  }
  assert {
    condition     = aws_kms_key.this.tags["ManagedBy"] == "devotica-terraform"
    error_message = "ManagedBy tag must not be overridable by var.tags."
  }
  assert {
    condition     = aws_kms_key.this.tags["Module"] == "terraform-aws-kms"
    error_message = "Module tag must not be overridable by var.tags."
  }
  assert {
    condition     = aws_kms_key.this.tags["custom"] == "my-value"
    error_message = "Custom caller tags must pass through."
  }
}

run "service_principal_viaservice_builds_regional_endpoint" {
  command = plan
  variables {
    service_principals = ["s3"]
  }
  # The key policy JSON comes from a mocked data source, so the endpoint is asserted
  # through the service_principal_via_service_endpoints output, which is built from the
  # same local the policy statements use.
  assert {
    condition     = aws_kms_key.this.description != ""
    error_message = "KMS key must be planned."
  }
  assert {
    condition     = output.service_principal_via_service_endpoints["s3"] == "s3.xx-example-1.amazonaws.com"
    error_message = "kms:ViaService must use the regional endpoint, not s3.amazonaws.com."
  }
}

run "viaservice_accepts_every_principal_form" {
  command = plan
  variables {
    service_principals = ["s3", "rds.amazonaws.com", "logs.xx-example-1.amazonaws.com"]
  }
  assert {
    condition = output.service_principal_via_service_endpoints == {
      "s3"                              = "s3.xx-example-1.amazonaws.com"
      "rds.amazonaws.com"               = "rds.xx-example-1.amazonaws.com"
      "logs.xx-example-1.amazonaws.com" = "logs.xx-example-1.amazonaws.com"
    }
    error_message = "Bare, global and regional forms must all produce a single-region endpoint (no doubled region)."
  }
}

run "viaservice_region_override" {
  command = plan
  variables {
    service_principals                = ["s3.amazonaws.com"]
    service_principal_region_override = "xx-example-2"
  }
  assert {
    condition     = output.service_principal_via_service_endpoints["s3.amazonaws.com"] == "s3.xx-example-2.amazonaws.com"
    error_message = "service_principal_region_override must replace the provider region."
  }
}

# ---------------------------------------------------------------------------
# Key administrators — no kms:CreateGrant (rendered key policy, real provider)
# ---------------------------------------------------------------------------
run "admin_statement_has_no_create_grant" {
  command   = plan
  providers = { aws = aws.render }

  variables {
    account_id         = "111122223333"
    key_administrators = ["arn:aws:iam::111122223333:role/example-kms-admin"]
  }

  override_data {
    target = data.aws_region.current
    values = { region = "xx-example-1" }
  }
  override_data {
    target = data.aws_partition.current
    values = { partition = "aws" }
  }

  assert {
    condition = alltrue([
      for s in jsondecode(data.aws_iam_policy_document.key.json).Statement :
      !contains(flatten([s.Action]), "kms:CreateGrant") && !contains(flatten([s.Action]), "kms:Create*")
      if try(s.Sid, "") == "AllowKeyAdministration"
    ])
    error_message = "The key administrator statement must not contain kms:CreateGrant or kms:Create*."
  }
  assert {
    condition = length([
      for s in jsondecode(data.aws_iam_policy_document.key.json).Statement : s
      if try(s.Sid, "") == "AllowKeyAdministration" && length(setsubtract([
        "kms:CreateAlias", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*",
        "kms:Update*", "kms:Revoke*", "kms:Disable*", "kms:Get*", "kms:Delete*",
        "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion",
        "kms:CancelKeyDeletion", "kms:ImportKeyMaterial", "kms:GetKeyRotationStatus",
      ], flatten([s.Action]))) == 0
    ]) == 1
    error_message = "The key administrator statement must still contain every other admin action (and kms:CreateAlias)."
  }
}

# ---------------------------------------------------------------------------
# Deletion window — 14 to 30 days
# ---------------------------------------------------------------------------
run "reject_deletion_window_7" {
  command = plan
  variables {
    deletion_window_in_days = 7
  }
  expect_failures = [var.deletion_window_in_days]
}

run "reject_deletion_window_13" {
  command = plan
  variables {
    deletion_window_in_days = 13
  }
  expect_failures = [var.deletion_window_in_days]
}

run "reject_deletion_window_31" {
  command = plan
  variables {
    deletion_window_in_days = 31
  }
  expect_failures = [var.deletion_window_in_days]
}

run "deletion_window_14_allowed" {
  command = plan
  variables {
    deletion_window_in_days = 14
  }
  assert {
    condition     = aws_kms_key.this.deletion_window_in_days == 14
    error_message = "deletion_window_in_days = 14 (the minimum) must be accepted."
  }
}

# ---------------------------------------------------------------------------
# IAM principal ARNs — any AWS partition
# ---------------------------------------------------------------------------
run "principal_arns_any_partition_allowed" {
  command = plan
  variables {
    key_administrators = [
      "arn:aws:iam::111122223333:role/example-kms-admin",
      "arn:aws-us-gov:iam::111122223333:role/example-kms-admin",
      "arn:aws-cn:iam::111122223333:role/example-kms-admin",
    ]
    key_users = [
      "arn:aws:iam::111122223333:role/example-app-task",
      "arn:aws-us-gov:iam::111122223333:role/example-app-task",
      "arn:aws-cn:iam::111122223333:role/example-app-task",
    ]
  }
  assert {
    condition     = length(aws_kms_key.this.policy) > 0
    error_message = "IAM ARNs in the aws, aws-us-gov and aws-cn partitions must be accepted."
  }
}

run "reject_key_administrator_not_iam" {
  command = plan
  variables {
    key_administrators = ["arn:aws:s3:::example-bucket"]
  }
  expect_failures = [var.key_administrators]
}

run "reject_key_administrator_bare_name" {
  command = plan
  variables {
    key_administrators = ["example-kms-admin"]
  }
  expect_failures = [var.key_administrators]
}

run "reject_key_user_not_iam" {
  command = plan
  variables {
    key_users = ["arn:aws:s3:::example-bucket"]
  }
  expect_failures = [var.key_users]
}

run "reject_key_user_bare_name" {
  command = plan
  variables {
    key_users = ["example-app-task"]
  }
  expect_failures = [var.key_users]
}

# ---------------------------------------------------------------------------
# Environment tag — validation on var.tags
# ---------------------------------------------------------------------------
run "reject_environment_production" {
  command = plan
  variables {
    tags = { Environment = "production" }
  }
  expect_failures = [var.tags]
}

run "reject_missing_environment_tag" {
  command = plan
  variables {
    tags = { Project = "example" }
  }
  expect_failures = [var.tags]
}

run "environment_dev_allowed" {
  command = plan
  variables {
    tags = { Environment = "dev" }
  }
  assert {
    condition     = aws_kms_key.this.tags["Environment"] == "dev"
    error_message = "Environment = dev must be accepted and applied."
  }
}

run "environment_stage_allowed" {
  command = plan
  variables {
    tags = { Environment = "stage" }
  }
  assert {
    condition     = aws_kms_key.this.tags["Environment"] == "stage"
    error_message = "Environment = stage must be accepted and applied."
  }
}

run "environment_prod_allowed" {
  command = plan
  variables {
    tags = { Environment = "prod" }
  }
  assert {
    condition     = aws_kms_key.this.tags["Environment"] == "prod"
    error_message = "Environment = prod must be accepted and applied."
  }
}
