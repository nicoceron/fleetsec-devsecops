output "vpc_id" {
  value = module.security_baseline.vpc_id
}

output "quarantine_security_group_id" {
  value = module.security_baseline.quarantine_security_group_id
}

output "kms_key_arns" {
  value = module.security_baseline.kms_key_arns
}

output "security_logs_bucket_name" {
  value = module.security_baseline.security_logs_bucket_name
}

output "waf_alb_arn" {
  value = module.security_baseline.waf_alb_arn
}

output "waf_cloudfront_arn" {
  value = module.security_baseline.waf_cloudfront_arn
}
