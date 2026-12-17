package kms
import rego.v1

addr := "module.kms.aws_kms_key.this"

good_after := {
	"customer_master_key_spec": "SYMMETRIC_DEFAULT",
	"key_usage": "ENCRYPT_DECRYPT",
	"deletion_window_in_days": 30,
	"enable_key_rotation": true,
	"is_enabled": true,
	"tags": {"ManagedBy": "devotica-terraform", "Module": "terraform-aws-kms", "Environment": "prod"},
}

# Replaces each top-level key of base that extra names. object.union alone merges
# nested objects, so {"tags": {}} would keep every tag and a missing-tag case could
# never be built.
override(base, extra) := object.union(object.remove(base, object.keys(extra)), extra)

key(actions, overrides) := {
	"address": addr, "type": "aws_kms_key", "mode": "managed",
	"change": {"actions": actions, "after": override(good_after, overrides)},
}

plan(overrides) := {"resource_changes": [key(["create"], overrides)]}

# A plan where `unknown` (change.after_unknown) marks attributes known only at apply.
# Unknown attributes are absent from change.after, as in real plan JSON.
plan_unknown(after, unknown) := {"resource_changes": [{
	"address": addr, "type": "aws_kms_key", "mode": "managed",
	"change": {"actions": ["create"], "after": after, "after_unknown": unknown},
}]}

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
	sprintf("DENY: %v — missing required tag: Module.", [addr]) in deny with input as plan({"tags": {"ManagedBy": "devotica-terraform", "Environment": "prod"}})
}

test_missing_all_tags_denied if {
	count([m | some m in deny; contains(m, "missing required tag")]) == 2 with input as plan({"tags": {}})
}

test_required_tags_present_allowed if {
	count([m | some m in deny; contains(m, "missing required tag")]) == 0 with input as plan({})
}

test_tags_attribute_absent_denied if {
	after := object.remove(good_after, ["tags"])
	count([m | some m in deny; contains(m, "missing required tag")]) == 2 with input as plan_unknown(after, {})
}

# DENY 5 — Environment tag value
test_environment_production_denied if {
	sprintf("DENY: %v — tag Environment must be one of dev, stage, prod.", [addr]) in deny with input as plan({"tags": {"ManagedBy": "devotica-terraform", "Module": "terraform-aws-kms", "Environment": "production"}})
}

test_environment_missing_denied if {
	count([m | some m in deny; contains(m, "tag Environment")]) == 1 with input as plan({"tags": {"ManagedBy": "devotica-terraform", "Module": "terraform-aws-kms"}})
}

test_environment_allowed_values if {
	every env in ["dev", "stage", "prod"] {
		count(deny) == 0 with input as plan({"tags": {"ManagedBy": "devotica-terraform", "Module": "terraform-aws-kms", "Environment": env}})
	}
}

# String booleans — AWS provider 6.x can write flags as strings in plan JSON
test_rotation_string_true_allowed if {
	count([m | some m in deny; contains(m, "enable_key_rotation")]) == 0 with input as plan({"enable_key_rotation": "true"})
}

test_rotation_string_false_denied if {
	count([m | some m in deny; contains(m, "enable_key_rotation")]) == 1 with input as plan({"enable_key_rotation": "false"})
}

test_disabled_key_string_false_denied if {
	count([m | some m in deny; contains(m, "disabled KMS key")]) == 1 with input as plan({"is_enabled": "false"})
}

test_enabled_key_string_true_allowed if {
	count([m | some m in deny; contains(m, "disabled KMS key")]) == 0 with input as plan({"is_enabled": "true"})
}

# Values known only at apply (plan JSON: absent from after, true in after_unknown)
test_deletion_window_unknown_allowed if {
	after := object.remove(good_after, ["deletion_window_in_days"])
	count([m | some m in deny; contains(m, "deletion_window_in_days")]) == 0 with input as plan_unknown(after, {"deletion_window_in_days": true})
}

test_deletion_window_absent_is_aws_default if {
	after := object.remove(good_after, ["deletion_window_in_days"])
	count([m | some m in deny; contains(m, "deletion_window_in_days")]) == 0 with input as plan_unknown(after, {})
}

test_rotation_unknown_still_denied if {
	after := object.remove(good_after, ["enable_key_rotation"])
	count([m | some m in deny; contains(m, "enable_key_rotation")]) == 1 with input as plan_unknown(after, {"enable_key_rotation": true})
}

test_rotation_unknown_with_unknown_spec_still_denied if {
	after := object.remove(good_after, ["enable_key_rotation", "customer_master_key_spec"])
	count([m | some m in deny; contains(m, "enable_key_rotation")]) == 1 with input as plan_unknown(after, {"enable_key_rotation": true, "customer_master_key_spec": true})
}

test_rotation_absent_not_unknown_denied if {
	after := object.remove(good_after, ["enable_key_rotation"])
	count([m | some m in deny; contains(m, "enable_key_rotation")]) == 1 with input as plan_unknown(after, {})
}

test_is_enabled_unknown_allowed if {
	after := object.remove(good_after, ["is_enabled"])
	count([m | some m in deny; contains(m, "disabled KMS key")]) == 0 with input as plan_unknown(after, {"is_enabled": true})
}

test_tags_map_unknown_allowed if {
	after := object.remove(good_after, ["tags"])
	count([m | some m in deny; contains(m, "tag")]) == 0 with input as plan_unknown(after, {"tags": true})
}

test_single_tag_unknown_allowed if {
	after := override(good_after, {"tags": {"ManagedBy": "devotica-terraform", "Module": "terraform-aws-kms"}})
	count([m | some m in deny; contains(m, "tag Environment")]) == 0 with input as plan_unknown(after, {"tags": {"Environment": true}})
}

test_tags_absent_not_unknown_denied if {
	after := object.remove(good_after, ["tags"])
	count([m | some m in deny; contains(m, "tag")]) == 3 with input as plan_unknown(after, {"tags": false})
}
