# Cloud deployment - SentinelStack on AWS Elastic Beanstalk behind Amazon CloudFront,
# with Amazon SNS for security alerts.
#
#   User --HTTPS--> CloudFront --HTTP--> Elastic Beanstalk (Docker, AL2023) --> SentinelStack container
#                                                         \--sns:Publish--> SNS topic --> e-mail
#
# STATUS: written and validated offline (terraform init -backend=false && terraform validate).
# It has NOT been applied to an AWS account. See docs/CLOUD_DEPLOYMENT.md for the deploy steps.
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.60" }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project     = "SentinelStack"
      Environment = var.environment
      Phase       = "Cloud-EB-CloudFront-SNS"
      ManagedBy   = "Terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  name          = "sentinelstack-${var.environment}"
  account_id    = data.aws_caller_identity.current.account_id
  version_label = trimsuffix(basename(var.bundle_path), ".zip")
}
