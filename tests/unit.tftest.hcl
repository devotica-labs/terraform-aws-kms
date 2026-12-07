# Plan-only unit tests — no AWS credentials required.
#
# Uses mock_provider so the data sources (aws_caller_identity, aws_region,
# aws_partition, aws_iam_policy_document) don't need to hit AWS. Mock values live
# in tests/mocks/aws.tfmock.hcl.

mock_provider "aws" {
  source = "./tests/mocks"
}

variables {
  alias       = "unit-test-key"
  description = "Unit test key."
  tags        = { Environment = "unit-test" }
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
      ManagedBy = "attacker"
      Module    = "attacker"
      custom    = "my-value"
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
    condition     = output.service_principal_via_service_endpoints["s3"] == "s3.ap-south-1.amazonaws.com"
    error_message = "kms:ViaService must use the regional endpoint, not s3.amazonaws.com."
  }
}

run "viaservice_accepts_every_principal_form" {
  command = plan
  variables {
    service_principals = ["s3", "rds.amazonaws.com", "logs.ap-south-1.amazonaws.com"]
  }
  assert {
    condition = output.service_principal_via_service_endpoints == {
      "s3"                            = "s3.ap-south-1.amazonaws.com"
      "rds.amazonaws.com"             = "rds.ap-south-1.amazonaws.com"
      "logs.ap-south-1.amazonaws.com" = "logs.ap-south-1.amazonaws.com"
    }
    error_message = "Bare, global and regional forms must all produce a single-region endpoint (no doubled region)."
  }
}

run "viaservice_region_override" {
  command = plan
  variables {
    service_principals                = ["s3.amazonaws.com"]
    service_principal_region_override = "ap-southeast-1"
  }
  assert {
    condition     = output.service_principal_via_service_endpoints["s3.amazonaws.com"] == "s3.ap-southeast-1.amazonaws.com"
    error_message = "service_principal_region_override must replace the provider region."
  }
}
