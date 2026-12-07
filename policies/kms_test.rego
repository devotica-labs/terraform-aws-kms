package kms
import rego.v1

addr := "module.kms.aws_kms_key.this"

good_after := {
	"customer_master_key_spec": "SYMMETRIC_DEFAULT",
	"key_usage": "ENCRYPT_DECRYPT",
	"deletion_window_in_days": 30,
	"enable_key_rotation": true,
	"is_enabled": true,
	"tags": {"ManagedBy": "devotica-terraform", "Module": "terraform-aws-kms"},
}

key(actions, overrides) := {
	"address": addr, "type": "aws_kms_key", "mode": "managed",
	"change": {"actions": actions, "after": object.union(good_after, overrides)},
}

plan(overrides) := {"resource_changes": [key(["create"], overrides)]}

test_compliant_plan_passes if {
	count(deny) == 0 with input as plan({})
}

# DENY 1 — deletion window
test_short_deletion_window_denied if {
	sprintf("DENY: %v — deletion_window_in_days must be >= 14 (data-destruction safeguard).", [addr]) in deny with input as plan({"deletion_window_in_days": 7})
}

test_deletion_window_fourteen_allowed if {
	count([m | some m in deny; contains(m, "deletion_window_in_days")]) == 0 with input as plan({"deletion_window_in_days": 14})
}

# DENY 2 — rotation
test_rotation_disabled_denied if {
	sprintf("DENY: %v — enable_key_rotation must be true (PCI-DSS 3.7.4, annual rotation).", [addr]) in deny with input as plan({"enable_key_rotation": false})
}

test_rotation_enabled_allowed if {
	count([m | some m in deny; contains(m, "enable_key_rotation")]) == 0 with input as plan({})
}

test_asymmetric_key_without_rotation_allowed if {
	count([m | some m in deny; contains(m, "enable_key_rotation")]) == 0 with input as plan({"customer_master_key_spec": "RSA_2048", "key_usage": "SIGN_VERIFY", "enable_key_rotation": false})
}

# DENY 3 — disabled at creation
test_disabled_key_at_creation_denied if {
	sprintf("DENY: %v — Creating a disabled KMS key is not permitted.", [addr]) in deny with input as plan({"is_enabled": false})
}

test_disabling_existing_key_allowed if {
	count([m | some m in deny; contains(m, "disabled KMS key")]) == 0 with input as {"resource_changes": [key(["update"], {"is_enabled": false})]}
}

test_enabled_key_at_creation_allowed if {
	count([m | some m in deny; contains(m, "disabled KMS key")]) == 0 with input as plan({})
}

# DENY 4 — required tags
test_missing_module_tag_denied if {
	sprintf("DENY: %v — missing required tag: Module.", [addr]) in deny with input as plan({"tags": {"ManagedBy": "devotica-terraform"}})
}

test_missing_all_tags_denied if {
	count([m | some m in deny; contains(m, "missing required tag")]) == 2 with input as plan({"tags": {}})
}

test_required_tags_present_allowed if {
	count([m | some m in deny; contains(m, "missing required tag")]) == 0 with input as plan({})
}
