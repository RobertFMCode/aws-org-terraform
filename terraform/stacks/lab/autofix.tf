# Automatic fixes for risky changes (project 19). EventBridge hands the
# lab account's CloudTrail events for security group ingress and bucket Block
# Public Access to a small Lambda, which undoes an internet-open ingress rule
# or a weakened Block Public Access within seconds, whoever made the change.
# The lab-protect SCP stops anyone but Terraform switching it off, and Wazuh
# rule 100544 alerts on every fix it makes.
locals {
  autofix = "lab-autofix"
}

data "archive_file" "autofix" {
  type        = "zip"
  source_file = "${path.module}/autofix/handler.py"
  output_path = "${path.module}/.build/autofix.zip"
}

resource "aws_iam_role" "autofix" {
  name = local.autofix
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.lab_account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "autofix" {
  name = "fix-only"
  role = aws_iam_role.autofix.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadRules"
        Effect = "Allow"
        # DescribeSecurityGroups finds a group that a change named instead of giving its ID
        Action   = ["ec2:DescribeSecurityGroupRules", "ec2:DescribeSecurityGroups"]
        Resource = "*" # describe calls take no resource
      },
      {
        Sid      = "RevokeIngress"
        Effect   = "Allow"
        Action   = "ec2:RevokeSecurityGroupIngress"
        Resource = "arn:aws:ec2:us-east-1:${local.lab_account_id}:security-group/*"
      },
      {
        Sid      = "RestoreBucketBlock"
        Effect   = "Allow"
        Action   = ["s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock"]
        Resource = "arn:aws:s3:::*"
      },
      {
        Sid      = "OwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.autofix.arn}:*"
      },
    ]
  })
}

resource "aws_cloudwatch_log_group" "autofix" {
  #checkov:skip=CKV_AWS_158:SSE by CloudWatch; a KMS key costs a monthly fee and the lines hold only IDs
  #checkov:skip=CKV_AWS_338:90 days is enough here; Wazuh keeps the CloudTrail record of every fix
  name              = "/aws/lambda/${local.autofix}"
  retention_in_days = 90
}

resource "aws_lambda_function" "autofix" {
  #checkov:skip=CKV_AWS_115:new accounts have 10 concurrent executions, too few to reserve any
  #checkov:skip=CKV_AWS_116:EventBridge retries a failed run twice; a dead-letter queue would add a resource to watch for no gain here
  #checkov:skip=CKV_AWS_117:calls only AWS APIs; a VPC would need NAT or endpoints, which cost hourly
  #checkov:skip=CKV_AWS_173:no environment variables
  #checkov:skip=CKV_AWS_272:the code is one reviewed file deployed from this repository by Terraform; Signer adds a profile to manage for no gain
  #checkov:skip=CKV_AWS_50:X-Ray tracing isn't needed for a one-call function
  function_name    = local.autofix
  role             = aws_iam_role.autofix.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.autofix.output_path
  source_code_hash = data.archive_file.autofix.output_base64sha256
  timeout          = 30
  memory_size      = 128
  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.autofix.name
  }
}

resource "aws_cloudwatch_event_rule" "autofix" {
  name        = local.autofix
  description = "Security group ingress and bucket Block Public Access changes, for the auto-fix"
  event_pattern = jsonencode({
    source        = ["aws.ec2", "aws.s3"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com", "s3.amazonaws.com"]
      eventName = [
        "AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules",
        "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock",
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "autofix" {
  rule = aws_cloudwatch_event_rule.autofix.name
  arn  = aws_lambda_function.autofix.arn
}

resource "aws_lambda_permission" "autofix" {
  statement_id  = "EventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.autofix.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.autofix.arn
}
