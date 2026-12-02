output "vpc_id" {
  description = "ID of the hardened 3-tier FleetSec VPC."
  value       = aws_vpc.main.id
}

output "quarantine_security_group_id" {
  description = "Zero-egress/zero-ingress Security Group ID for Incident Response isolation."
  value       = aws_security_group.quarantine.id
}

output "kms_key_arns" {
  description = "Map of service-dedicated KMS CMK ARNs (rds, s3, ecs, monitoring)."
  value       = { for k, v in aws_kms_key.service : k => v.arn }
}

output "security_logs_bucket_name" {
  description = "Immutable Object Lock COMPLIANCE S3 bucket for CloudTrail, VPC Flow Logs, and forensics."
  value       = aws_s3_bucket.security_logs.bucket
}

output "telemetry_data_bucket_name" {
  description = "KMS-encrypted S3 bucket for vehicle telemetry data."
  value       = aws_s3_bucket.telemetry_data.bucket
}

output "rds_endpoint" {
  description = "Private endpoint of Multi-AZ encrypted RDS PostgreSQL."
  value       = aws_db_instance.fleetpay.endpoint
}

output "rds_secret_arn" {
  description = "Secrets Manager ARN storing auto-rotated RDS application credentials."
  value       = aws_secretsmanager_secret.rds_credentials.arn
}

output "ecs_telemetry_task_role_arn" {
  description = "Least-privilege IAM role ARN for ECS telemetry tasks."
  value       = aws_iam_role.ecs_telemetry_task.arn
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID."
  value       = aws_guardduty_detector.main.id
}

output "waf_alb_arn" {
  description = "Regional WAFv2 Web ACL ARN attached to the ALB."
  value       = aws_wafv2_web_acl.alb.arn
}

output "waf_cloudfront_arn" {
  description = "Edge WAFv2 Web ACL ARN for CloudFront."
  value       = aws_wafv2_web_acl.cloudfront.arn
}

output "security_alerts_sns_topic_arn" {
  description = "KMS-encrypted SNS topic ARN receiving GuardDuty HIGH+ and CloudTrail alarms."
  value       = aws_sns_topic.security_alerts.arn
}
