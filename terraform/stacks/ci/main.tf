# Keyless, read-only CI. GitHub Actions trades its OIDC token for an hour of
# credentials in the management account, only for this repository's pull
# requests and main branch, and from there may assume a plan role in each
# member account. Every role can read configuration but not data: no objects,
# secrets, parameters or decryption. Applies happen locally, with SSO.
terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

data "terraform_remote_state" "org" {
  backend = "s3"
  config = {
    bucket  = "lab-tfstate-111111111111"
    key     = "org.tfstate"
    region  = "us-east-1"
    profile = var.profile == "" ? null : var.profile
  }
}

locals {
  org         = data.terraform_remote_state.org.outputs
  state_arn   = "arn:aws:s3:::lab-tfstate-${local.org.management_account_id}"
  oidc_host   = "token.actions.githubusercontent.com"
  plan_role   = "lab-terraform-plan"
  member_ids  = [local.org.log_archive_account_id, local.org.lab_account_id]
  data_reads  = ["secretsmanager:GetSecretValue", "ssm:GetParameter*", "kms:Decrypt", "logs:GetLogEvents", "logs:FilterLogEvents"]
  github_subs = ["repo:${var.github_repo}:pull_request", "repo:${var.github_repo}:ref:refs/heads/main"]
}

provider "aws" {
  region  = "us-east-1"
  profile = var.profile == "" ? null : var.profile
  default_tags {
    tags = { ManagedBy = "terraform", Stack = "ci" }
  }
}

provider "aws" {
  alias   = "log"
  region  = "us-east-1"
  profile = var.profile == "" ? null : var.profile
  assume_role {
    role_arn = "arn:aws:iam::${local.org.log_archive_account_id}:role/${var.member_role_name}"
  }
  default_tags {
    tags = { ManagedBy = "terraform", Stack = "ci" }
  }
}

provider "aws" {
  alias   = "lab"
  region  = "us-east-1"
  profile = var.profile == "" ? null : var.profile
  assume_role {
    role_arn = "arn:aws:iam::${local.org.lab_account_id}:role/${var.member_role_name}"
  }
  default_tags {
    tags = { ManagedBy = "terraform", Stack = "ci" }
  }
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://${local.oidc_host}"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role" "ci" {
  name                 = local.plan_role
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc_host}:aud" = "sts.amazonaws.com"
          "${local.oidc_host}:sub" = local.github_subs
        }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ci_read" {
  role       = aws_iam_role.ci.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "ci" {
  name = "plan-only"
  role = aws_iam_role.ci.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "MemberPlanRoles"
        Effect   = "Allow"
        Action   = "sts:AssumeRole"
        Resource = [for id in local.member_ids : "arn:aws:iam::${id}:role/${local.plan_role}"]
      },
      {
        # ReadOnlyAccess can read any object; CI needs only the state.
        Sid         = "NoObjectsButState"
        Effect      = "Deny"
        Action      = ["s3:GetObject", "s3:GetObjectVersion"]
        NotResource = "${local.state_arn}/*"
      },
      { Sid = "NoDataReads", Effect = "Deny", Action = local.data_reads, Resource = "*" },
    ]
  })
}

module "plan_log" {
  source    = "./member-plan-role"
  providers = { aws = aws.log }
  ci_role   = aws_iam_role.ci.arn
  name      = local.plan_role
}

module "plan_lab" {
  source    = "./member-plan-role"
  providers = { aws = aws.lab }
  ci_role   = aws_iam_role.ci.arn
  name      = local.plan_role
}

output "ci_role_arn" {
  value = aws_iam_role.ci.arn
}
