# ---------------- Elastic Beanstalk: Docker on Amazon Linux 2023 ----------------
# EB builds the image from the repo's root Dockerfile on the instance and puts its own Nginx
# (port 80) in front of the container's EXPOSEd port 8000.

data "aws_elastic_beanstalk_solution_stack" "docker_al2023" {
  most_recent = true
  name_regex  = var.solution_stack_regex
}

resource "aws_elastic_beanstalk_application" "app" {
  name        = local.name
  description = "SentinelStack - secure Flask workload with in-app WAF"

  appversion_lifecycle {
    service_role          = aws_iam_role.eb_service.arn
    max_count             = 10
    delete_source_from_s3 = true
  }
}

resource "aws_elastic_beanstalk_application_version" "app" {
  name        = local.version_label
  application = aws_elastic_beanstalk_application.app.name
  description = "Built by scripts/package_eb.sh"
  bucket      = aws_s3_bucket.versions.id
  key         = aws_s3_object.bundle.key
}

locals {
  # Non-secret option settings. Secrets are separate `setting` blocks below because sensitive
  # values cannot drive a dynamic block's for_each.
  eb_settings = [
    { namespace = "aws:elasticbeanstalk:environment", name = "EnvironmentType", value = "SingleInstance" },
    { namespace = "aws:elasticbeanstalk:environment", name = "ServiceRole", value = aws_iam_role.eb_service.arn },
    { namespace = "aws:ec2:instances", name = "InstanceTypes", value = var.instance_type },
    { namespace = "aws:autoscaling:launchconfiguration", name = "IamInstanceProfile", value = aws_iam_instance_profile.eb.name },
    { namespace = "aws:autoscaling:launchconfiguration", name = "DisableIMDSv1", value = "true" }, # IMDSv2 only
    { namespace = "aws:autoscaling:launchconfiguration", name = "RootVolumeType", value = "gp3" },
    { namespace = "aws:elasticbeanstalk:application", name = "Application Healthcheck URL", value = "/healthz" },
    { namespace = "aws:elasticbeanstalk:healthreporting:system", name = "SystemType", value = "enhanced" },
    { namespace = "aws:elasticbeanstalk:command", name = "DeploymentPolicy", value = "AllAtOnce" },
    { namespace = "aws:elasticbeanstalk:cloudwatch:logs", name = "StreamLogs", value = "true" },
    { namespace = "aws:elasticbeanstalk:cloudwatch:logs", name = "RetentionInDays", value = "7" },
    { namespace = "aws:elasticbeanstalk:cloudwatch:logs", name = "DeleteOnTerminate", value = "true" },
    # Application environment variables (read by app/config.py)
    { namespace = "aws:elasticbeanstalk:application:environment", name = "APP_ENV", value = var.environment },
    { namespace = "aws:elasticbeanstalk:application:environment", name = "SNS_TOPIC_ARN", value = aws_sns_topic.alerts.arn },
    { namespace = "aws:elasticbeanstalk:application:environment", name = "AWS_REGION", value = var.region },
    # Browsers only ever talk HTTPS to CloudFront, so the session cookie can be Secure.
    { namespace = "aws:elasticbeanstalk:application:environment", name = "SESSION_COOKIE_SECURE", value = "true" },
  ]
}

resource "aws_elastic_beanstalk_environment" "app" {
  name                   = local.name
  application            = aws_elastic_beanstalk_application.app.name
  solution_stack_name    = data.aws_elastic_beanstalk_solution_stack.docker_al2023.name
  version_label          = aws_elastic_beanstalk_application_version.app.name
  tier                   = "WebServer"
  wait_for_ready_timeout = "30m"

  dynamic "setting" {
    for_each = local.eb_settings
    content {
      namespace = setting.value.namespace
      name      = setting.value.name
      value     = setting.value.value
    }
  }

  # Secrets: supplied as TF_VAR_* at apply time, never stored in Git. Note they DO end up in the
  # Terraform state and the EB configuration, so keep state in an encrypted, private backend.
  setting {
    namespace = "aws:elasticbeanstalk:application:environment"
    name      = "SECRET_KEY"
    value     = var.secret_key
  }
  setting {
    namespace = "aws:elasticbeanstalk:application:environment"
    name      = "SEED_ADMIN_PASSWORD"
    value     = var.seed_admin_password
  }
  setting {
    namespace = "aws:elasticbeanstalk:application:environment"
    name      = "DATABASE_URL"
    value     = var.database_url
  }

  depends_on = [
    aws_iam_role_policy_attachment.eb_web_tier,
    aws_iam_role_policy.publish_alerts,
    aws_iam_role_policy_attachment.eb_enhanced_health,
  ]
}
