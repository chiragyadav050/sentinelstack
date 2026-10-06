variable "region" {
  type    = string
  default = "ap-south-1" # Mumbai
}

variable "environment" {
  type    = string
  default = "qa"
}

variable "vpc_cidr" {
  type    = string
  default = "10.30.0.0/16"
}

variable "instance_type" {
  type    = string
  default = "t3.micro" # free-tier eligible
}

variable "ssh_cidr" {
  description = "Admin IP allowed to SSH, e.g. 203.0.113.10/32 (deploy script detects it automatically)"
  type        = string
  validation {
    condition     = can(cidrhost(var.ssh_cidr, 0)) && var.ssh_cidr != "0.0.0.0/0"
    error_message = "ssh_cidr must be a valid CIDR and must not open SSH to the whole internet."
  }
}
