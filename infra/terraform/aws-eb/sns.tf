# ---------------- Amazon SNS: security-alert topic ----------------
# The app publishes every HIGH event (SQL injection, path traversal, account lockout...) here;
# subscribers (e-mail below, or SMS / Lambda / Slack later) get it within seconds.
resource "aws_sns_topic" "alerts" {
  name              = "sentinelstack-security-alerts"
  display_name      = "SentinelStack"
  kms_master_key_id = "alias/aws/sns" # encrypted at rest with the AWS-managed SNS key
}

data "aws_iam_policy_document" "alerts_topic" {
  statement {
    sid    = "AccountOwnerManagesTopic"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${local.account_id}:root"]
    }
    actions = [
      "SNS:Publish",
      "SNS:Subscribe",
      "SNS:Receive",
      "SNS:GetTopicAttributes",
      "SNS:SetTopicAttributes",
      "SNS:ListSubscriptionsByTopic",
      "SNS:DeleteTopic",
    ]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid    = "DenyPublishWithoutTLS"
    effect = "Deny"
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    actions   = ["SNS:Publish"]
    resources = [aws_sns_topic.alerts.arn]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.alerts_topic.json
}

# AWS sends a confirmation e-mail; alerts are delivered only after the link in it is clicked.
resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}
