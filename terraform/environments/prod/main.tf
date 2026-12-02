terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

# Offline deterministic plan configuration (no real AWS credentials required for validation/plan).
# In a real deployment, remove mock keys and skip_* flags and authenticate via GitHub OIDC IAM Role.
provider "aws" {
  region                      = var.aws_region
  access_key                  = var.aws_mock_mode ? "mock_access_key" : null
  secret_key                  = var.aws_mock_mode ? "mock_secret_key" : null
  skip_credentials_validation = var.aws_mock_mode
  skip_metadata_api_check     = var.aws_mock_mode
  skip_requesting_account_id  = var.aws_mock_mode
}

provider "aws" {
  alias                       = "us_east_1"
  region                      = "us-east-1"
  access_key                  = var.aws_mock_mode ? "mock_access_key" : null
  secret_key                  = var.aws_mock_mode ? "mock_secret_key" : null
  skip_credentials_validation = var.aws_mock_mode
  skip_metadata_api_check     = var.aws_mock_mode
  skip_requesting_account_id  = var.aws_mock_mode
}

module "security_baseline" {
  source = "../../../modules/security-baseline"

  providers = {
    aws           = aws
    aws.us_east_1 = aws.us_east_1
  }

  project              = "fleetsec"
  environment          = "prod"
  aws_region           = var.aws_region
  account_id           = var.account_id
  security_alert_email = var.security_alert_email
  allowed_countries    = ["CO", "PE", "US"]
  vpn_exception_cidrs  = ["198.51.100.10/32"]
}
