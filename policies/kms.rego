# Evaluate against `terraform show -json` plan output:
#   conftest test plan.json --policy policies --namespace kms
package kms
import rego.v1

required_tags := {"ManagedBy", "Module"}

# Matches the validation on var.tags in variables.tf.
allowed_environments := {"dev", "stage", "prod"}

resources := [rc |
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.change.after != null
]

kms_keys := [rc | some rc in resources; rc.type == "aws_kms_key"]

# A value only known at apply is left out of change.after and marked true in
# change.after_unknown. A missing or null attribute that is NOT marked unknown is
# genuinely unset.
unknown(key, attr) if object.get(object.get(key.change, "after_unknown", {}), attr, false) == true

# Any unknown tag value makes the whole tags map unknown in plan JSON; a single tag
# can also be marked unknown on its own.
tag_unknown(key, _) if unknown(key, "tags")

tag_unknown(key, tag) if {
	tags_unknown := object.get(object.get(key.change, "after_unknown", {}), "tags", {})
	is_object(tags_unknown)
	object.get(tags_unknown, tag, false) == true
}

# AWS provider 6.x can report boolean flags as strings in plan JSON. Accept both forms.
flag_true(after, attr) if object.get(after, attr, null) in {true, "true"}

flag_false(after, attr) if object.get(after, attr, null) in {false, "false"}

# A tag counts as set only when it is a non-empty string. `not object.get(..., null)`
# would never fire: null is a value in Rego, not false.
tag_set(after, tag) if {
	value := object.get(object.get(after, "tags", {}), tag, null)
	is_string(value)
	value != ""
}

# AWS supports automatic rotation only for symmetric encryption keys (the module
# forces enable_key_rotation = false for every other spec), so the rotation rule
# applies to those keys only. Missing attributes default to the AWS defaults.
rotatable(after) if {
	object.get(after, "customer_master_key_spec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT"
	object.get(after, "key_usage", "ENCRYPT_DECRYPT") == "ENCRYPT_DECRYPT"
}

# DENY 1: Key must have deletion window >= 14 days. Absent means the AWS default (30).
# The variable validation (14-30) enforces it at apply, so an unknown value is not denied.
deny contains msg if {
	some key in kms_keys
	not unknown(key, "deletion_window_in_days")
	object.get(key.change.after, "deletion_window_in_days", 30) < 14
	msg := sprintf(
		"DENY: %v — deletion_window_in_days must be >= 14 (data-destruction safeguard).",
		[key.address],
	)
}

# DENY 2: Key rotation must be enabled (symmetric encryption keys). Callers may set
# enable_key_rotation = false and nothing in the module enforces it at apply, so an
# unknown value is still denied.
deny contains msg if {
	some key in kms_keys
	rotatable(key.change.after)
	not flag_true(key.change.after, "enable_key_rotation")
	msg := sprintf(
		"DENY: %v — enable_key_rotation must be true (PCI-DSS 3.7.4, annual rotation).",
		[key.address],
	)
}

# DENY 3: Key must not be enabled = false at creation. The module never sets
# is_enabled (the provider default is true), so absent or unknown is not denied.
deny contains msg if {
	some key in kms_keys
	flag_false(key.change.after, "is_enabled")
	"create" in key.change.actions
	msg := sprintf(
		"DENY: %v — Creating a disabled KMS key is not permitted.",
		[key.address],
	)
}

# DENY 4: Required tags. ManagedBy and Module are module constants, so a tag that is
# only known at apply counts as set.
deny contains msg if {
	some key in kms_keys
	some tag in required_tags
	not tag_set(key.change.after, tag)
	not tag_unknown(key, tag)
	msg := sprintf(
		"DENY: %v — missing required tag: %v.",
		[key.address, tag],
	)
}

# DENY 5: Environment tag must be dev, stage or prod. The var.tags validation checks
# the value at apply, so an unknown value is not denied.
deny contains msg if {
	some key in kms_keys
	not object.get(object.get(key.change.after, "tags", {}), "Environment", null) in allowed_environments
	not tag_unknown(key, "Environment")
	msg := sprintf(
		"DENY: %v — tag Environment must be one of dev, stage, prod.",
		[key.address],
	)
}
