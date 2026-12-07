output "key_arn" {
  description = "ARN of the KMS key."
  value       = aws_kms_key.this.arn
}

output "key_id" {
  description = "ID of the KMS key."
  value       = aws_kms_key.this.id
}

output "alias_arn" {
  description = "ARN of the KMS alias."
  value       = aws_kms_alias.this.arn
}

output "alias_name" {
  description = "Fully-qualified alias name (with the leading \"alias/\" prefix)."
  value       = aws_kms_alias.this.name
}

output "key_rotation_enabled" {
  description = "Whether automatic annual key-material rotation is on. Always false for non-symmetric keys (AWS does not support rotation on those)."
  value       = aws_kms_key.this.enable_key_rotation
}

output "service_principal_via_service_endpoints" {
  description = "Map of each service_principals entry to the regional kms:ViaService endpoint written into the key policy (e.g. \"s3\" => \"s3.ap-south-1.amazonaws.com\")."
  value       = { for sp, grant in local.service_principal_grants : sp => grant.via_service }
}

output "multi_region" {
  description = "Whether this key was created as a multi-region primary."
  value       = aws_kms_key.this.multi_region
}
