# Shared S3 backend settings for every stack: terraform init -backend-config=../../backend.hcl
# The bucket comes from stacks/bootstrap. use_lockfile keeps the lock beside the
# state in S3, so no DynamoDB table is needed.
bucket       = "lab-tfstate-111111111111"
region       = "us-east-1"
use_lockfile = true
encrypt      = true
