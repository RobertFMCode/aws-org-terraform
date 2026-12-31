# Lab guardrails for Terraform plans (conftest, OPA). Input: terraform show -json
# of a saved plan. Each rule names the resource and why it's refused. Unit tests
# are in guardrails_test.rego (conftest verify).
package main

import rego.v1

changing(rc) if {
	some a in rc.change.actions
	a in {"create", "update"}
}

as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

statements(doc) := as_list(json.unmarshal(doc).Statement)

world := {"0.0.0.0/0", "::/0"}

# 1. No long-lived credentials: people use Identity Center, hosts Roles Anywhere.
deny contains msg if {
	some rc in input.resource_changes
	rc.type in {"aws_iam_user", "aws_iam_access_key", "aws_iam_user_login_profile"}
	changing(rc)
	msg := sprintf("%s: no IAM users, passwords or access keys; sign in through SSO or a role", [rc.address])
}

# 2. Nothing open to the whole internet.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_security_group"
	changing(rc)
	some rule in rc.change.after.ingress
	some cidr in array.concat(object.get(rule, "cidr_blocks", []), object.get(rule, "ipv6_cidr_blocks", []))
	cidr in world
	msg := sprintf("%s: ingress from %s", [rc.address, cidr])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_vpc_security_group_ingress_rule"
	changing(rc)
	some k in ["cidr_ipv4", "cidr_ipv6"]
	rc.change.after[k] in world
	msg := sprintf("%s: ingress from %s", [rc.address, rc.change.after[k]])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_security_group_rule"
	changing(rc)
	rc.change.after.type == "ingress"
	some cidr in array.concat(object.get(rc.change.after, "cidr_blocks", []), object.get(rc.change.after, "ipv6_cidr_blocks", []))
	cidr in world
	msg := sprintf("%s: ingress from %s", [rc.address, cidr])
}

# 3. Every bucket comes with Block Public Access, all four switches on, in the
# same module (modules/locked-bucket does this).
module_of(rc) := object.get(rc, "module_address", "")

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket"
	"create" in rc.change.actions
	not bpa_in_module(module_of(rc))
	msg := sprintf("%s: no aws_s3_bucket_public_access_block beside it", [rc.address])
}

bpa_in_module(m) if {
	some b in input.resource_changes
	b.type == "aws_s3_bucket_public_access_block"
	module_of(b) == m
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_public_access_block"
	changing(rc)
	some k in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
	rc.change.after[k] != true
	msg := sprintf("%s: %s must be true", [rc.address, k])
}

# 4. No admin-everything policies.
deny contains msg if {
	some rc in input.resource_changes
	rc.type in {"aws_iam_policy", "aws_iam_role_policy"}
	changing(rc)
	some s in statements(rc.change.after.policy)
	s.Effect == "Allow"
	"*" in as_list(object.get(s, "Action", []))
	"*" in as_list(object.get(s, "Resource", []))
	msg := sprintf("%s: allows every action on every resource", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_iam_role_policy_attachment"
	changing(rc)
	endswith(rc.change.after.policy_arn, ":policy/AdministratorAccess")
	msg := sprintf("%s: attaches AdministratorAccess", [rc.address])
}

# 5. A GitHub OIDC trust must pin the repository (and branch or event), never
# just the audience: otherwise any GitHub repository could sign in.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_iam_role"
	changing(rc)
	some s in statements(rc.change.after.assume_role_policy)
	some fed in as_list(object.get(object.get(s, "Principal", {}), "Federated", []))
	contains(fed, "token.actions.githubusercontent.com")
	not pinned_sub(s)
	msg := sprintf("%s: GitHub OIDC trust without an exact sub condition", [rc.address])
}

pinned_sub(s) if {
	subs := as_list(s.Condition.StringEquals["token.actions.githubusercontent.com:sub"])
	count(subs) > 0
	every sub in subs {
		startswith(sub, "repo:")
		not contains(sub, "*")
	}
}

# 6. Trails stay complete and tamper-evident.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_cloudtrail"
	changing(rc)
	some k in ["enable_log_file_validation", "is_multi_region_trail", "include_global_service_events", "enable_logging"]
	object.get(rc.change.after, k, true) == false
	msg := sprintf("%s: %s must stay on", [rc.address, k])
}

# 7. Locked buckets stay locked: compliance mode, never governance (which an
# admin can bypass), and never removed.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_object_lock_configuration"
	changing(rc)
	some r in rc.change.after.rule
	some d in r.default_retention
	d.mode != "COMPLIANCE"
	msg := sprintf("%s: Object Lock must be COMPLIANCE, not %s", [rc.address, d.mode])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_object_lock_configuration"
	"delete" in rc.change.actions
	msg := sprintf("%s: removes a bucket's Object Lock", [rc.address])
}
