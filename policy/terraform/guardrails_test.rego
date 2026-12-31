# Unit tests for guardrails.rego: one bad and one good case per rule.
package main

import rego.v1

rc(type, after) := {"address": sprintf("%s.t", [type]), "type": type, "change": {"actions": ["create"], "after": after}}

plan(rcs) := {"resource_changes": rcs}

test_iam_user_denied if {
	count(deny) == 1 with input as plan([rc("aws_iam_access_key", {})])
}

test_world_open_sg_denied if {
	count(deny) == 1 with input as plan([rc("aws_security_group", {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]})])
}

test_world_open_rule_denied if {
	count(deny) == 1 with input as plan([rc("aws_vpc_security_group_ingress_rule", {"cidr_ipv6": "::/0"})])
}

test_lan_sg_allowed if {
	count(deny) == 0 with input as plan([rc("aws_security_group", {"ingress": [{"cidr_blocks": ["198.18.30.0/24"]}]})])
}

bpa_on := {"block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true}

test_bucket_without_bpa_denied if {
	count(deny) == 1 with input as plan([rc("aws_s3_bucket", {})])
}

test_bucket_with_bpa_allowed if {
	count(deny) == 0 with input as plan([rc("aws_s3_bucket", {}), rc("aws_s3_bucket_public_access_block", bpa_on)])
}

test_bpa_switch_off_denied if {
	count(deny) == 1 with input as plan([rc("aws_s3_bucket_public_access_block", object.union(bpa_on, {"block_public_policy": false}))])
}

test_star_policy_denied if {
	doc := json.marshal({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
	count(deny) == 1 with input as plan([rc("aws_iam_role_policy", {"policy": doc})])
}

test_scoped_policy_allowed if {
	doc := json.marshal({"Statement": {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::b/x/*"}})
	count(deny) == 0 with input as plan([rc("aws_iam_role_policy", {"policy": doc})])
}

test_admin_attachment_denied if {
	count(deny) == 1 with input as plan([rc("aws_iam_role_policy_attachment", {"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"})])
}

oidc(cond) := json.marshal({"Statement": [{
	"Effect": "Allow",
	"Principal": {"Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},
	"Action": "sts:AssumeRoleWithWebIdentity",
	"Condition": cond,
}]})

test_oidc_audience_only_denied if {
	doc := oidc({"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}})
	count(deny) == 1 with input as plan([rc("aws_iam_role", {"assume_role_policy": doc})])
}

test_oidc_wildcard_sub_denied if {
	doc := oidc({"StringEquals": {"token.actions.githubusercontent.com:sub": "repo:o/r:*"}})
	count(deny) == 1 with input as plan([rc("aws_iam_role", {"assume_role_policy": doc})])
}

test_oidc_pinned_allowed if {
	doc := oidc({"StringEquals": {"token.actions.githubusercontent.com:sub": ["repo:o/r:pull_request", "repo:o/r:ref:refs/heads/main"]}})
	count(deny) == 0 with input as plan([rc("aws_iam_role", {"assume_role_policy": doc})])
}

test_trail_without_validation_denied if {
	count(deny) == 1 with input as plan([rc("aws_cloudtrail", {"enable_log_file_validation": false, "is_multi_region_trail": true})])
}

test_governance_lock_denied if {
	count(deny) == 1 with input as plan([rc("aws_s3_bucket_object_lock_configuration", {"rule": [{"default_retention": [{"mode": "GOVERNANCE", "days": 30}]}]})])
}

test_lock_removal_denied if {
	r := {"address": "x", "type": "aws_s3_bucket_object_lock_configuration", "change": {"actions": ["delete"], "after": null}}
	count(deny) == 1 with input as plan([r])
}
