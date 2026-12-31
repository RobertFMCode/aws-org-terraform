# The same two permission sets as in the management account, for the same one
# person, in each new account. One SSO login then covers all three.
data "aws_ssoadmin_instances" "this" {}

locals {
  sso_instance_arn  = tolist(data.aws_ssoadmin_instances.this.arns)[0]
  identity_store_id = tolist(data.aws_ssoadmin_instances.this.identity_store_ids)[0]
  member_accounts = {
    log-archive = aws_organizations_account.log_archive.id
    lab         = aws_organizations_account.lab.id
  }
  permission_sets = ["AdministratorAccess", "SecurityAuditReadOnly"]
  assignments = {
    for pair in setproduct(keys(local.member_accounts), local.permission_sets) :
    "${pair[0]}/${pair[1]}" => { account = local.member_accounts[pair[0]], permission_set = pair[1] }
  }
}

data "aws_ssoadmin_permission_set" "this" {
  for_each     = toset(local.permission_sets)
  instance_arn = local.sso_instance_arn
  name         = each.value
}

data "aws_identitystore_user" "me" {
  identity_store_id = local.identity_store_id
  alternate_identifier {
    unique_attribute {
      attribute_path  = "UserName"
      attribute_value = var.sso_user_name
    }
  }
}

resource "aws_ssoadmin_account_assignment" "this" {
  for_each           = local.assignments
  instance_arn       = local.sso_instance_arn
  permission_set_arn = data.aws_ssoadmin_permission_set.this[each.value.permission_set].arn
  principal_type     = "USER"
  principal_id       = data.aws_identitystore_user.me.user_id
  target_type        = "AWS_ACCOUNT"
  target_id          = each.value.account
}
