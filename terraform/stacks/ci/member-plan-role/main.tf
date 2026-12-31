# A member account's plan role: assumable only by the CI role in the
# management account; reads configuration, never data. The lab-protect SCP
# stops anyone but Terraform changing it.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

variable "ci_role" {
  type = string
}

variable "name" {
  type = string
}

resource "aws_iam_role" "this" {
  name                 = var.name
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = var.ci_role }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "read" {
  role       = aws_iam_role.this.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "no_data" {
  name = "no-data-reads"
  role = aws_iam_role.this.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Deny"
      Action   = ["s3:GetObject", "s3:GetObjectVersion", "secretsmanager:GetSecretValue", "ssm:GetParameter*", "kms:Decrypt", "logs:GetLogEvents", "logs:FilterLogEvents"]
      Resource = "*"
    }]
  })
}
