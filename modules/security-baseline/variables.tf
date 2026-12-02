variable "project" {
  description = "Project identifier used for resource naming and tagging."
  type        = string
  default     = "fleetsec"
}

variable "environment" {
  description = "Deployment environment (e.g., prod, staging)."
  type        = string
  default     = "prod"
}

variable "aws_region" {
  description = "Primary AWS region for regional infrastructure."
  type        = string
  default     = "us-east-1"
}

variable "account_id" {
  description = "12-digit AWS account ID (passed explicitly to enable deterministic offline terraform plan)."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account identifier."
  }
}

variable "vpc_cidr" {
  description = "CIDR block for the FleetSec production VPC."
  type        = string
  default     = "10.0.0.0/16"
}

variable "availability_zones" {
  description = "List of at least two Availability Zones for high availability."
  type        = list(string)
  default     = ["us-east-1a", "us-east-1b"]
  validation {
    condition     = length(var.availability_zones) >= 2
    error_message = "At least 2 Availability Zones are required for Multi-AZ resilience."
  }
}

variable "public_subnet_cidrs" {
  description = "CIDR blocks for public subnets (ALB and NAT Gateways only)."
  type        = list(string)
  default     = ["10.0.1.0/24", "10.0.2.0/24"]
}

variable "app_subnet_cidrs" {
  description = "CIDR blocks for private application subnets (ECS Fargate tasks)."
  type        = list(string)
  default     = ["10.0.11.0/24", "10.0.12.0/24"]
}

variable "data_subnet_cidrs" {
  description = "CIDR blocks for isolated data subnets (RDS PostgreSQL Multi-AZ)."
  type        = list(string)
  default     = ["10.0.21.0/24", "10.0.22.0/24"]
}

variable "db_name" {
  description = "Initial PostgreSQL database name."
  type        = string
  default     = "fleetpay"
}

variable "db_username" {
  description = "Master username for RDS PostgreSQL (password managed by Secrets Manager)."
  type        = string
  default     = "fleetsec_admin"
}

variable "db_instance_class" {
  description = "RDS instance class."
  type        = string
  default     = "db.t4g.medium"
}

variable "allowed_countries" {
  description = "ISO 3166-1 alpha-2 country codes allowed by WAF geo-restriction."
  type        = list(string)
  default     = ["CO", "PE", "US"]
}

variable "vpn_exception_cidrs" {
  description = "Approved corporate VPN egress CIDRs exempted from geo-blocking."
  type        = list(string)
  default     = ["198.51.100.10/32"]
}

variable "security_alert_email" {
  description = "Security Operations email endpoint for SNS alerts."
  type        = string
  default     = "soc-alerts@fleetsec.co"
}

variable "secret_rotation_lambda_arn" {
  description = "ARN of the AWS Secrets Manager RDS rotation Lambda function."
  type        = string
  default     = "arn:aws:lambda:us-east-1:111122223333:function:fleetsec-rds-secret-rotator"
}

variable "threat_intel_set_s3_key" {
  description = "S3 object key for GuardDuty Threat Intel Set TXT file."
  type        = string
  default     = "threat-intel/guardduty-threat-intel-set.txt"
}

variable "tags" {
  description = "Common tags applied across all resources."
  type        = map(string)
  default = {
    Compliance = "Ley1581-ISO27001-CISv1.4"
    ManagedBy  = "Terraform"
    Owner      = "Cybersecurity"
  }
}
