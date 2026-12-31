# The log-archive account: the organization trail's bucket, locked so that no
# one, the management account's admins included, can delete a log for 30 days,
# and the role the Wazuh manager reads it with. The trail itself has to belong
# to the management account, so it's made there, through the mgmt provider.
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
  org        = data.terraform_remote_state.org.outputs
  trail_name = "lab-org-trail"
  trail_arn  = "arn:aws:cloudtrail:us-east-1:${local.org.management_account_id}:trail/${local.trail_name}"
}

provider "aws" {
  region  = "us-east-1"
  profile = var.profile == "" ? null : var.profile
  assume_role {
    role_arn = "arn:aws:iam::${local.org.log_archive_account_id}:role/${var.member_role_name}"
  }
  default_tags {
    tags = { ManagedBy = "terraform", Stack = "log-archive" }
  }
}

provider "aws" {
  alias   = "mgmt"
  region  = "us-east-1"
  profile = var.profile == "" ? null : var.profile
  default_tags {
    tags = { ManagedBy = "terraform", Stack = "log-archive" }
  }
}

module "trail_bucket" {
  source      = "../../modules/locked-bucket"
  name        = "lab-org-trail-${local.org.log_archive_account_id}"
  lock_days   = 30
  expire_days = 90
  policy_statements = [
    {
      Sid       = "CloudTrailAclCheck"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:GetBucketAcl"
      Resource  = "arn:aws:s3:::lab-org-trail-${local.org.log_archive_account_id}"
      Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
    },
    {
      Sid       = "CloudTrailWrite"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource = [
        "arn:aws:s3:::lab-org-trail-${local.org.log_archive_account_id}/AWSLogs/${local.org.management_account_id}/*",
        "arn:aws:s3:::lab-org-trail-${local.org.log_archive_account_id}/AWSLogs/${local.org.organization_id}/*",
      ]
      Condition = {
        StringEquals = {
          "s3:x-amz-acl"  = "bucket-owner-full-control"
          "aws:SourceArn" = local.trail_arn
        }
      }
    },
  ]
}

# Management events from every account and region: the first copy is free.
resource "aws_cloudtrail" "org" {
  #checkov:skip=CKV_AWS_35:SSE-S3, not KMS: a key costs a monthly fee (same as .trivyignore AWS-0015)
  #checkov:skip=CKV_AWS_252:no SNS topic per log file: Wazuh reads the bucket and alerts itself
  #checkov:skip=CKV2_AWS_10:no CloudWatch Logs copy: Wazuh is where the trail is searched and alerted on, and ingestion costs
  provider                      = aws.mgmt
  name                          = local.trail_name
  s3_bucket_name                = module.trail_bucket.id
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  depends_on                    = [module.trail_bucket]
}

resource "aws_rolesanywhere_trust_anchor" "lab_ca" {
  name    = "lab-ca"
  enabled = true
  source {
    source_type = "CERTIFICATE_BUNDLE"
    source_data {
      x509_certificate_data = file("${path.module}/../../example_root_ca.crt")
    }
  }
}

module "trail_reader" {
  source           = "../../modules/rolesanywhere-role"
  name             = "lab-trail-reader"
  common_name      = "wazuh.lab.example.com"
  trust_anchor_arn = aws_rolesanywhere_trust_anchor.lab_ca.arn
  policy_name      = "read-org-trail"
  policy_statements = [
    { Effect = "Allow", Action = "s3:ListBucket", Resource = module.trail_bucket.arn },
    { Effect = "Allow", Action = "s3:GetObject", Resource = "${module.trail_bucket.arn}/AWSLogs/*" },
  ]
}

resource "aws_rolesanywhere_profile" "trail_reader" {
  name             = "lab-trail-reader"
  enabled          = true
  duration_seconds = 3600
  role_arns        = [module.trail_reader.arn]
}
