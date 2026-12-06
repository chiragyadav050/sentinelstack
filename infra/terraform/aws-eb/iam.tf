# ---------------- IAM (least privilege) ----------------

# Instance role: what the SentinelStack EC2 instance (and its container) may do.
data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "eb_instance" {
  name               = "${local.name}-eb-instance"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

# AWS-managed baseline for EB web-tier instances (deployment bucket, CloudWatch Logs, X-Ray).
resource "aws_iam_role_policy_attachment" "eb_web_tier" {
  role       = aws_iam_role.eb_instance.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AWSElasticBeanstalkWebTier"
}

# The ONLY application permission: publish to this one topic. No KMS statement is needed because
# the AWS-managed alias/aws/sns key policy already allows use through SNS within this account.
data "aws_iam_policy_document" "publish_alerts" {
  statement {
    sid       = "PublishSecurityAlertsOnly"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
}

resource "aws_iam_role_policy" "publish_alerts" {
  name   = "publish-security-alerts"
  role   = aws_iam_role.eb_instance.id
  policy = data.aws_iam_policy_document.publish_alerts.json
}

resource "aws_iam_instance_profile" "eb" {
  name = "${local.name}-eb-instance-profile"
  role = aws_iam_role.eb_instance.name
}

# Service role: lets Elastic Beanstalk itself run enhanced health checks and platform updates.
data "aws_iam_policy_document" "eb_service_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["elasticbeanstalk.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = ["elasticbeanstalk"]
    }
  }
}

resource "aws_iam_role" "eb_service" {
  name               = "${local.name}-eb-service"
  assume_role_policy = data.aws_iam_policy_document.eb_service_assume.json
}

resource "aws_iam_role_policy_attachment" "eb_enhanced_health" {
  role       = aws_iam_role.eb_service.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSElasticBeanstalkEnhancedHealth"
}

resource "aws_iam_role_policy_attachment" "eb_managed_updates" {
  role       = aws_iam_role.eb_service.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AWSElasticBeanstalkManagedUpdatesCustomerRolePolicy"
}
