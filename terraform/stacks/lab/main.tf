# The lab account: what the lab's hosts reach in AWS, each through IAM Roles
# Anywhere with its own lab CA certificate and a role that can do one thing.
# Moved here from the management account's CloudFormation stacks (aws/*.yml) so
# the service control policies cover it.
terraform {
  required_version = ">= 1.10"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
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
  lab_account_id = data.terraform_remote_state.org.outputs.lab_account_id
}

provider "aws" {
  region  = "us-east-1"
  profile = var.profile == "" ? null : var.profile
  assume_role {
    role_arn = "arn:aws:iam::${local.lab_account_id}:role/${var.member_role_name}"
  }
  default_tags {
    tags = { ManagedBy = "terraform", Stack = "lab" }
  }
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
