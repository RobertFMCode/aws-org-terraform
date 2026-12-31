# Service control policies on both OUs. They cap what anyone in a member account
# can do, the account's own admins included. Terraform reaches the member
# accounts through OrganizationAccountAccessRole (from the management account's
# SSO admin), so that role, and only that role, may change the protected
# settings. Nothing is exempt from the first policy.
locals {
  terraform_role = "arn:aws:iam::*:role/OrganizationAccountAccessRole"

  # Services that are global or run only in us-east-1; everything else is denied
  # outside us-east-1. Based on the AWS example region-deny policy.
  global_actions = [
    "a4b:*", "account:*", "acm:*", "aws-marketplace-management:*", "aws-marketplace:*",
    "aws-portal:*", "budgets:*", "ce:*", "chime:*", "cloudfront:*", "config:*", "cur:*",
    "directconnect:*", "ec2:DescribeRegions", "ec2:DescribeTransitGateways",
    "ec2:DescribeVpnGateways", "fms:*", "globalaccelerator:*", "health:*", "iam:*",
    "identitystore:*", "importexport:*", "kms:*", "networkmanager:*", "organizations:*",
    "pricing:*", "route53:*", "route53domains:*", "route53-recovery-cluster:*",
    "route53-recovery-control-config:*", "route53-recovery-readiness:*",
    "s3:GetAccountPublic*", "s3:ListAllMyBuckets", "s3:ListMultiRegionAccessPoints",
    "s3:PutAccountPublic*", "shield:*", "sso:*", "sts:*", "support:*", "trustedadvisor:*",
    "waf-regional:*", "waf:*", "wafv2:*", "wellarchitected:*",
  ]
}

resource "aws_organizations_policy" "baseline" {
  name        = "lab-baseline"
  description = "No leaving the Organization, no root user, no IAM users or keys, us-east-1 only."
  type        = "SERVICE_CONTROL_POLICY"
  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "StayInTheOrganization"
        Effect   = "Deny"
        Action   = ["organizations:LeaveOrganization"]
        Resource = "*"
      },
      {
        Sid       = "NoRootUser"
        Effect    = "Deny"
        Action    = "*"
        Resource  = "*"
        Condition = { StringLike = { "aws:PrincipalArn" = "arn:aws:iam::*:root" } }
      },
      {
        # People sign in through Identity Center and hosts through Roles
        # Anywhere; nothing gets a long-lived key or a password.
        Sid      = "NoIamUsersOrKeys"
        Effect   = "Deny"
        Action   = ["iam:CreateUser", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"]
        Resource = "*"
      },
      {
        Sid       = "UsEast1Only"
        Effect    = "Deny"
        NotAction = local.global_actions
        Resource  = "*"
        Condition = { StringNotEquals = { "aws:RequestedRegion" = ["us-east-1"] } }
      },
    ]
  })
}

resource "aws_organizations_policy" "protect" {
  name        = "lab-protect"
  description = "Logs, backups, account baselines, the Terraform and CI roles and the auto-fix can't be weakened."
  type        = "SERVICE_CONTROL_POLICY"
  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "TrailsKeepRunning"
        Effect   = "Deny"
        Action   = ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors"]
        Resource = "*"
      },
      {
        Sid    = "LogAndBackupBucketsStayLocked"
        Effect = "Deny"
        Action = [
          "s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:PutBucketPolicy",
          "s3:PutBucketObjectLockConfiguration", "s3:PutBucketVersioning",
          "s3:PutLifecycleConfiguration", "s3:PutBucketPublicAccessBlock",
          "s3:PutBucketOwnershipControls", "s3:PutEncryptionConfiguration",
        ]
        Resource  = ["arn:aws:s3:::lab-org-trail-*", "arn:aws:s3:::lab-backups-*"]
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.terraform_role } }
      },
      {
        Sid    = "BaselinesStayOn"
        Effect = "Deny"
        Action = [
          "s3:PutAccountPublicAccessBlock", "ec2:DisableEbsEncryptionByDefault",
          "access-analyzer:DeleteAnalyzer", "iam:DeleteAccountPasswordPolicy",
        ]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.terraform_role } }
      },
      {
        Sid    = "TerraformAndCiRolesStayAsBuilt"
        Effect = "Deny"
        Action = [
          "iam:AttachRolePolicy", "iam:DeleteRole", "iam:DeleteRolePermissionsBoundary",
          "iam:DeleteRolePolicy", "iam:DetachRolePolicy", "iam:PutRolePermissionsBoundary",
          "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:UpdateRole",
          "iam:TagRole", "iam:UntagRole",
        ]
        Resource  = ["arn:aws:iam::*:role/OrganizationAccountAccessRole", "arn:aws:iam::*:role/lab-terraform-plan", "arn:aws:iam::*:role/lab-autofix"]
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.terraform_role } }
      },
      {
        Sid    = "AutoFixStaysOn"
        Effect = "Deny"
        Action = [
          "events:DeleteRule", "events:DisableRule", "events:PutRule", "events:PutTargets", "events:RemoveTargets",
          "lambda:DeleteFunction", "lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration",
          "lambda:PutFunctionConcurrency", "lambda:AddPermission", "lambda:RemovePermission",
        ]
        Resource  = ["arn:aws:events:*:*:rule/lab-autofix", "arn:aws:lambda:*:*:function:lab-autofix"]
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.terraform_role } }
      },
    ]
  })
}

locals {
  scp_targets = {
    security  = aws_organizations_organizational_unit.security.id
    workloads = aws_organizations_organizational_unit.workloads.id
  }
}

resource "aws_organizations_policy_attachment" "baseline" {
  for_each  = local.scp_targets
  policy_id = aws_organizations_policy.baseline.id
  target_id = each.value
}

resource "aws_organizations_policy_attachment" "protect" {
  for_each  = local.scp_targets
  policy_id = aws_organizations_policy.protect.id
  target_id = each.value
}
