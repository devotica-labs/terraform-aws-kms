# Evaluate against `terraform show -json` plan output:
#   conftest test plan.json --policy policies --namespace kms
package kms
import rego.v1

required_tags := {"ManagedBy", "Module"}

resources := [rc |
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.change.after != null
]

kms_keys := [rc | some rc in resources; rc.type == "aws_kms_key"]

# AWS supports automatic rotation only for symmetric encryption keys (the module
# forces enable_key_rotation = false for every other spec), so the rotation rule
# applies to those keys only. Missing attributes default to the AWS defaults.
rotatable(after) if {
	object.get(after, "customer_master_key_spec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT"
	object.get(after, "key_usage", "ENCRYPT_DECRYPT") == "ENCRYPT_DECRYPT"
}

# DENY 1: Key must have deletion window >= 14 days
deny contains msg if {
	some key in kms_keys
	object.get(key.change.after, "deletion_window_in_days", 30) < 14
	msg := sprintf(
		"DENY: %v — deletion_window_in_days must be >= 14 (data-destruction safeguard).",
		[key.address],
	)
}

# DENY 2: Key rotation must be enabled (symmetric encryption keys)
deny contains msg if {
	some key in kms_keys
	rotatable(key.change.after)
	object.get(key.change.after, "enable_key_rotation", false) != true
	msg := sprintf(
		"DENY: %v — enable_key_rotation must be true (PCI-DSS 3.7.4, annual rotation).",
		[key.address],
	)
}

# DENY 3: Key must not be enabled = false at creation
deny contains msg if {
	some key in kms_keys
	object.get(key.change.after, "is_enabled", true) == false
	"create" in key.change.actions
	msg := sprintf(
		"DENY: %v — Creating a disabled KMS key is not permitted.",
		[key.address],
	)
}

# DENY 4: Required tags
deny contains msg if {
	some key in kms_keys
	some tag in required_tags
	not object.get(object.get(key.change.after, "tags", {}), tag, null)
	msg := sprintf(
		"DENY: %v — missing required tag: %v.",
		[key.address, tag],
	)
}
