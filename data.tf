# Region of the provider, used to build regional kms:ViaService endpoints. Resolved
# from the provider configuration without an API call, so offline plans still work.
data "aws_region" "current" {}

data "aws_caller_identity" "current" {
  # Only call STS when the caller didn't pass an explicit account_id. Lets
  # offline plan workflows (CI examples-build, architecture-diagram render)
  # skip the STS call by setting var.account_id directly.
  count = var.account_id == "" ? 1 : 0
}

data "aws_partition" "current" {}

# ---------------------------------------------------------------------------
# Key policy — built from feature flags via aws_iam_policy_document.
#
# Statement order:
#   1. Root account — full kms:*. Required by AWS to prevent the key being
#      orphaned. Always present.
#   2. Key administrators — manage-only actions.
#   3. Key users — crypto-op actions.
#   4. Service principals — crypto-op actions gated by kms:ViaService (regional
#      endpoint), plus a separate kms:CreateGrant statement for AWS resources.
#   5. Any additional_policy_statements the caller passes through.
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "key" {
  #checkov:skip=CKV_AWS_111:In a key policy, Resource * means this key; Checkov evaluates it as an identity policy.
  #checkov:skip=CKV_AWS_356:In a key policy, Resource * means this key; Checkov evaluates it as an identity policy.
  #checkov:skip=CKV_AWS_109:AWS requires root kms:* on every key, or the key can be orphaned. Admin kms:Put* includes PutKeyPolicy; the control is an SCP or permissions boundary plus a CloudTrail alert on PutKeyPolicy (see README, Key administrators).
  # 1. Root — required
  statement {
    sid     = "EnableIAMUserPermissions"
    effect  = "Allow"
    actions = ["kms:*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${local.effective_account_id}:root"]
    }
    resources = ["*"]
  }

  # 2. Administrators
  dynamic "statement" {
    for_each = length(var.key_administrators) > 0 ? [1] : []
    content {
      sid       = "AllowKeyAdministration"
      effect    = "Allow"
      actions   = local.admin_actions
      resources = ["*"]
      principals {
        type        = "AWS"
        identifiers = var.key_administrators
      }
    }
  }

  # 3. Users
  dynamic "statement" {
    for_each = length(var.key_users) > 0 ? [1] : []
    content {
      sid       = "AllowKeyUsage"
      effect    = "Allow"
      actions   = local.user_actions
      resources = ["*"]
      principals {
        type        = "AWS"
        identifiers = var.key_users
      }
    }
  }

  # 4a. Service principals — crypto operations, gated by kms:ViaService.
  dynamic "statement" {
    for_each = local.service_principal_grants
    content {
      sid       = "AllowService_${replace(statement.key, ".", "_")}"
      effect    = "Allow"
      actions   = local.user_actions
      resources = ["*"]
      principals {
        type        = "Service"
        identifiers = [statement.value.principal]
      }
      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        # kms:ViaService requires the REGIONAL endpoint, not the global one.
        # "s3.amazonaws.com" never matches; "s3.ap-south-1.amazonaws.com" does.
        values = [statement.value.via_service]
      }
    }
  }

  # 4b. Service principals — kms:CreateGrant for services that manage grants (EBS, RDS,
  #     S3 SSE-KMS), limited to grants made on behalf of AWS resources. This is a separate
  #     statement on purpose: conditions in one statement are ANDed, and
  #     kms:GrantIsForAWSResource exists only on CreateGrant requests — in the crypto
  #     statement above it would make every Encrypt/Decrypt fail.
  dynamic "statement" {
    for_each = local.service_principal_grants
    content {
      sid       = "AllowServiceGrants_${replace(statement.key, ".", "_")}"
      effect    = "Allow"
      actions   = ["kms:CreateGrant"]
      resources = ["*"]
      principals {
        type        = "Service"
        identifiers = [statement.value.principal]
      }
      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = [statement.value.via_service]
      }
      condition {
        test     = "Bool"
        variable = "kms:GrantIsForAWSResource"
        values   = ["true"]
      }
    }
  }

  # 5. Caller escape hatch
  dynamic "statement" {
    for_each = var.additional_policy_statements
    content {
      sid           = statement.value.sid
      effect        = statement.value.effect
      actions       = statement.value.actions
      not_actions   = statement.value.not_actions
      resources     = statement.value.resources
      not_resources = statement.value.not_resources

      dynamic "principals" {
        for_each = statement.value.principals
        content {
          type        = principals.value.type
          identifiers = principals.value.identifiers
        }
      }

      dynamic "condition" {
        for_each = statement.value.conditions
        content {
          test     = condition.value.test
          variable = condition.value.variable
          values   = condition.value.values
        }
      }
    }
  }
}
