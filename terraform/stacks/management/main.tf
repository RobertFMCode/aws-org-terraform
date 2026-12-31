# The management account's own baseline, set by aws/account-baseline.sh on
# Dec 18 and imported here. The script still covers what has to be repeated in
# every region (EBS encryption by default, Access Analyzer elsewhere, empty
# default security groups). The billing alarm and the $10 budget stay as they are.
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
    tags = { ManagedBy = "terraform", Stack = "management" }
  }
}

data "aws_caller_identity" "me" {}

import {
  to = aws_s3_account_public_access_block.this
  id = data.aws_caller_identity.me.account_id
}

resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

import {
  to = aws_iam_account_password_policy.this
  id = "iam-account-password-policy"
}

# Only IAM users have passwords, and there are none: people sign in through
# Identity Center. The policy is there in case one is ever made.
resource "aws_iam_account_password_policy" "this" {
  #checkov:skip=CKV_AWS_9:no forced expiry (NIST SP 800-63B advises against it), and the SCPs allow no IAM users anyway
  minimum_password_length        = 14
  require_symbols                = true
  require_numbers                = true
  require_uppercase_characters   = true
  require_lowercase_characters   = true
  password_reuse_prevention      = 24
  allow_users_to_change_password = true
}

import {
  to = aws_accessanalyzer_analyzer.this
  id = "lab-external-access"
}

resource "aws_accessanalyzer_analyzer" "this" {
  analyzer_name = "lab-external-access"
  type          = "ACCOUNT"
}

import {
  to = aws_accessanalyzer_archive_rule.sso
  id = "lab-external-access/identity-center-sso"
}

# The two Identity Center roles trust the account's own SAML provider, which is
# how SSO works; archive exactly those, and nothing else.
resource "aws_accessanalyzer_archive_rule" "sso" {
  analyzer_name = aws_accessanalyzer_analyzer.this.analyzer_name
  rule_name     = "identity-center-sso"
  filter {
    criteria = "resource"
    contains = ["role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_"]
  }
  filter {
    criteria = "principal.Federated"
    contains = [":saml-provider/AWSSSO_"]
  }
  filter {
    criteria = "isPublic"
    eq       = ["false"]
  }
}
