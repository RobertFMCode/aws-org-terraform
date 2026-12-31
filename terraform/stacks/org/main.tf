# The Organization (made Dec 18 for Identity Center, imported here): two OUs,
# a log-archive and a lab account, the service control policies, and SSO
# access to the new accounts. SCPs never apply to the management account, so
# the lab's resources live in the member accounts, where they do.
terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

provider "aws" {
  region  = "us-east-1"
  profile = var.profile == "" ? null : var.profile
  default_tags {
    tags = { ManagedBy = "terraform", Stack = "org" }
  }
}

import {
  to = aws_organizations_organization.this
  id = "o-exampleorg1"
}

resource "aws_organizations_organization" "this" {
  feature_set = "ALL"
  # Every enabled integration must be listed, or Terraform turns it off.
  aws_service_access_principals = [
    "cloudtrail.amazonaws.com", # the organization trail (log-archive stack)
    "sso.amazonaws.com",        # Identity Center
  ]
  enabled_policy_types = ["SERVICE_CONTROL_POLICY"]
}

locals {
  root_id = aws_organizations_organization.this.roots[0].id
}

resource "aws_organizations_organizational_unit" "security" {
  name      = "Security"
  parent_id = local.root_id
}

resource "aws_organizations_organizational_unit" "workloads" {
  name      = "Workloads"
  parent_id = local.root_id
}

# A closed member account stays suspended for 90 days, so these are never
# destroyed by Terraform; closing one is a deliberate act in the console.
resource "aws_organizations_account" "log_archive" {
  name                       = "log-archive"
  email                      = var.account_emails["log-archive"]
  parent_id                  = aws_organizations_organizational_unit.security.id
  role_name                  = "OrganizationAccountAccessRole"
  iam_user_access_to_billing = "DENY"
  close_on_deletion          = false
  lifecycle {
    prevent_destroy = true
    ignore_changes  = [role_name, iam_user_access_to_billing] # only read at creation
  }
}

resource "aws_organizations_account" "lab" {
  name                       = "lab"
  email                      = var.account_emails["lab"]
  parent_id                  = aws_organizations_organizational_unit.workloads.id
  role_name                  = "OrganizationAccountAccessRole"
  iam_user_access_to_billing = "DENY"
  close_on_deletion          = false
  lifecycle {
    prevent_destroy = true
    ignore_changes  = [role_name, iam_user_access_to_billing]
  }
}
