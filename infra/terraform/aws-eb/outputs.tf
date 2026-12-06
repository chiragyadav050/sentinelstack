output "cloudfront_url" {
  description = "Public entry point (HTTPS)."
  value       = "https://${aws_cloudfront_distribution.app.domain_name}"
}

output "eb_url" {
  description = "Elastic Beanstalk origin (HTTP) - for troubleshooting; users should use cloudfront_url."
  value       = "http://${aws_elastic_beanstalk_environment.app.cname}"
}

output "sns_topic_arn" {
  description = "Security-alert topic; injected into the app as SNS_TOPIC_ARN."
  value       = aws_sns_topic.alerts.arn
}

output "eb_environment_name" {
  value = aws_elastic_beanstalk_environment.app.name
}

output "solution_stack" {
  value = data.aws_elastic_beanstalk_solution_stack.docker_al2023.name
}

output "app_version_label" {
  value = aws_elastic_beanstalk_application_version.app.name
}

output "versions_bucket" {
  value = aws_s3_bucket.versions.id
}
