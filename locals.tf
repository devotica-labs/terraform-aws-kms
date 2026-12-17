locals {
  # Module-owned tags are merged last so var.tags cannot override them.
  common_tags = merge(
    var.tags,
    {
      ManagedBy = "devotica-terraform"
      Module    = "terraform-aws-kms"
    }
  )

  # Region used to build kms:ViaService endpoints (the provider's region by default).
  service_region = coalesce(
    var.service_principal_region_override,
    data.aws_region.current.region
  )

  # Service principals, normalised. Callers may pass a bare service name ("s3"), the
  # global principal ("s3.amazonaws.com") or a regional one ("logs.ap-south-1.amazonaws.com").
  #   principal   — the Service principal identifier: what the caller passed when it is a
  #                 full principal, otherwise "<service>.amazonaws.com"
  #   via_service — the REGIONAL endpoint kms:ViaService matches: "<service>.<region>.amazonaws.com".
  #                 The global form ("s3.amazonaws.com") never matches, which left the
  #                 grant silently dead before v1.1.0.
  service_principal_grants = {
    for sp in var.service_principals : sp => {
      principal   = endswith(sp, ".amazonaws.com") ? sp : "${split(".", sp)[0]}.amazonaws.com"
      via_service = format("%s.%s.amazonaws.com", split(".", sp)[0], local.service_region)
    }
  }

  # Use var.account_id when provided; otherwise the data source (which is
  # only created when var.account_id is empty).
  effective_account_id = var.account_id != "" ? var.account_id : data.aws_caller_identity.current[0].account_id

  # Alias is stored with the leading "alias/" prefix on the resource but the
  # variable surface accepts the bare name to keep callers honest about it.
  alias_full = "alias/${var.alias}"

  # The key administrator action set — manage but not USE. kms:CreateAlias is
  # listed explicitly instead of kms:Create*, which would also grant
  # kms:CreateGrant (a grant can give any principal Encrypt/Decrypt). Note that
  # kms:Put* still includes kms:PutKeyPolicy, so an administrator can rewrite
  # the key policy; see README "Key administrators".
  admin_actions = [
    "kms:CreateAlias",
    "kms:Describe*",
    "kms:Enable*",
    "kms:List*",
    "kms:Put*",
    "kms:Update*",
    "kms:Revoke*",
    "kms:Disable*",
    "kms:Get*",
    "kms:Delete*",
    "kms:TagResource",
    "kms:UntagResource",
    "kms:ScheduleKeyDeletion",
    "kms:CancelKeyDeletion",
    "kms:ImportKeyMaterial",
    "kms:GetKeyRotationStatus",
  ]

  # The key user action set — USE the key for crypto ops, no management.
  user_actions = [
    "kms:Encrypt",
    "kms:Decrypt",
    "kms:ReEncrypt*",
    "kms:GenerateDataKey*",
    "kms:DescribeKey",
  ]
}
