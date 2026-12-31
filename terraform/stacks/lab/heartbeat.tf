# A heartbeat checked from outside the house (fix 11): monitoring writes one
# data point every five minutes while Prometheus and Grafana answer; 15 minutes
# without one emails.
locals {
  heartbeat_namespace = "Lab/Heartbeat"
}

module "heartbeat_writer" {
  source           = "../../modules/rolesanywhere-role"
  name             = "lab-heartbeat-writer"
  common_name      = "monitoring.${var.zone_name}"
  trust_anchor_arn = aws_rolesanywhere_trust_anchor.lab_ca.arn
  policy_name      = "heartbeat-only"
  policy_statements = [{
    Effect    = "Allow"
    Action    = "cloudwatch:PutMetricData"
    Resource  = "*" # takes no resource; the namespace condition limits it
    Condition = { StringEquals = { "cloudwatch:namespace" = local.heartbeat_namespace } }
  }]
}

resource "aws_rolesanywhere_profile" "heartbeat" {
  name             = "lab-heartbeat"
  enabled          = true
  duration_seconds = 3600
  role_arns        = [module.heartbeat_writer.arn]
}

# Not KMS-encrypted: CloudWatch alarms can't publish to a topic under the
# AWS-managed SNS key, a customer managed key costs a monthly fee, and the
# messages carry only an alarm's name and state (.trivyignore AWS-0095).
resource "aws_sns_topic" "heartbeat" {
  #checkov:skip=CKV_AWS_26:not KMS-encrypted, for the reasons above (.trivyignore AWS-0095)
  name         = "lab-heartbeat"
  display_name = "Lab heartbeat"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.heartbeat.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_metric_alarm" "heartbeat_missing" {
  alarm_name        = "lab-heartbeat-missing"
  alarm_description = "No heartbeat from the lab's monitoring host for 15 minutes: the host, Prometheus or Grafana, the lab network, or the house's power or internet is down."
  # Every empty 5-minute slot becomes an explicit 0; without FILL a short gap
  # stayed OK on Dec 27, because the beats before it were still in range.
  metric_query {
    id          = "beat"
    return_data = false
    metric {
      namespace   = local.heartbeat_namespace
      metric_name = "Beat"
      dimensions  = { Host = "monitoring" }
      period      = 300
      stat        = "SampleCount"
    }
  }
  metric_query {
    id          = "filled"
    label       = "Heartbeats per 5 minutes"
    expression  = "FILL(beat, 0)"
    return_data = true
  }
  evaluation_periods  = 3
  datapoints_to_alarm = 3
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.heartbeat.arn]
  ok_actions          = [aws_sns_topic.heartbeat.arn]
}
