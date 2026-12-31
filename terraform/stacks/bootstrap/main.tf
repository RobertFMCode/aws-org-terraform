# The bucket that holds every stack's state (the management account). On the
# very first run backend.tf is moved aside and the state kept locally; then it's
# moved back and the state migrated in (see terraform/README.md).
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
    tags = { ManagedBy = "terraform", Stack = "bootstrap" }
  }
}

data "aws_caller_identity" "me" {}

module "state" {
  source          = "../../modules/locked-bucket"
  name            = "lab-tfstate-${data.aws_caller_identity.me.account_id}"
  noncurrent_days = 90 # old state versions are the undo button
}

output "bucket" {
  value = module.state.id
}
