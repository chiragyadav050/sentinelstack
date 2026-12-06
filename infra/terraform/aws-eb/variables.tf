variable "region" {
  type    = string
  default = "ap-south-1" # Mumbai
}

variable "environment" {
  description = "Deployment stage; also sent to the app as APP_ENV."
  type        = string
  default     = "prod"
  validation {
    condition     = contains(["dev", "qa", "preprod", "prod"], var.environment)
    error_message = "environment must be one of dev, qa, preprod, prod."
  }
}

variable "bundle_path" {
  description = "Path to the source bundle built by scripts/package_eb.sh, e.g. ../../../dist/sentinelstack-eb-0.5.1-abc1234.zip"
  type        = string
  validation {
    condition     = endswith(var.bundle_path, ".zip")
    error_message = "bundle_path must point to the .zip produced by scripts/package_eb.sh."
  }
}

variable "instance_type" {
  type    = string
  default = "t3.small" # 2 GiB: enough to build the image on the instance and run gunicorn
}

variable "secret_key" {
  description = "Flask SECRET_KEY (e.g. `openssl rand -hex 32`). Pass via TF_VAR_secret_key, never commit it."
  type        = string
  sensitive   = true
  validation {
    condition     = length(var.secret_key) >= 32
    error_message = "secret_key must be at least 32 characters."
  }
}

variable "seed_admin_password" {
  description = "Password for the seeded 'admin' user. Pass via TF_VAR_seed_admin_password."
  type        = string
  sensitive   = true
  validation {
    condition     = length(var.seed_admin_password) >= 12
    error_message = "seed_admin_password must be at least 12 characters."
  }
}

variable "database_url" {
  description = <<-EOT
    SQLAlchemy URL. The default is SQLite on the container's /tmp: the app user cannot write
    to /app, and the data is lost on every redeploy (fine for a demo). For production point
    this at RDS MySQL (infra/terraform/rds.tf), e.g. mysql+pymysql://user:pass@host:3306/db
  EOT
  type        = string
  sensitive   = true
  default     = "sqlite:////tmp/sentinelstack.db"
}

variable "alert_email" {
  description = "E-mail address subscribed to the security-alert topic. Empty = no subscription."
  type        = string
  default     = ""
  validation {
    condition     = var.alert_email == "" || can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be empty or a valid e-mail address."
  }
}

variable "solution_stack_regex" {
  description = "Elastic Beanstalk platform; the newest matching stack is used."
  type        = string
  default     = "^64bit Amazon Linux 2023 v[0-9.]+ running Docker$"
}

variable "cloudfront_price_class" {
  type    = string
  default = "PriceClass_200" # includes edge locations in India
}
