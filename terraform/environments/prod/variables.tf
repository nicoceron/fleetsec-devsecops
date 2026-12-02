variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "account_id" {
  type    = string
  default = "111122223333"
}

variable "security_alert_email" {
  type    = string
  default = "soc-alerts@fleetsec.co"
}

variable "aws_mock_mode" {
  description = "Enable offline provider validation & terraform plan without live AWS credentials."
  type        = bool
  default     = true
}
