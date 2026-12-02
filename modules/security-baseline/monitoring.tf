# ==============================================================================
# Monitoreo y Cumplimiento:
#   - CloudTrail (multi-region, log file validation, KMS, 4 Metric Filters + Alarms)
#   - AWS Config (recorder + delivery + 7 managed compliance rules)
#   - GuardDuty (S3 Protection, Malware Protection, ThreatIntelSet, SNS HIGH+)
#   - SecurityHub (FSBP + CIS AWS Foundations v1.4)
# ==============================================================================

# --- SNS Topic for Security Alerts (KMS-encrypted) ----------------------------
resource "aws_sns_topic" "security_alerts" {
  name              = "${local.name_prefix}-security-alerts"
  kms_master_key_id = aws_kms_key.service["monitoring"].arn
  tags              = local.common_tags
}

resource "aws_sns_topic_subscription" "soc_email" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.security_alert_email
}

resource "aws_sns_topic_policy" "security_alerts" {
  arn = aws_sns_topic.security_alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowEventBridgeCloudWatchAndCloudTrailPublish"
        Effect = "Allow"
        Principal = {
          Service = ["events.amazonaws.com", "cloudwatch.amazonaws.com", "cloudtrail.amazonaws.com"]
        }
        Action   = "sns:Publish"
        Resource = aws_sns_topic.security_alerts.arn
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
        }
      }
    ]
  })
}

# --- CloudTrail (Multi-Region + Log File Validation + CloudWatch) -------------
resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/aws/cloudtrail/${local.name_prefix}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service["monitoring"].arn
  tags              = local.common_tags
}

resource "aws_iam_role" "cloudtrail_cw" {
  name = "${local.name_prefix}-cloudtrail-cw-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.common_tags
}

resource "aws_iam_role_policy" "cloudtrail_cw" {
  name = "${local.name_prefix}-cloudtrail-cw-policy"
  role = aws_iam_role.cloudtrail_cw.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.cloudtrail.arn}:log-stream:*"
    }]
  })
}

resource "aws_cloudtrail" "org_audit" {
  name                          = "${local.name_prefix}-audit-trail"
  s3_bucket_name                = aws_s3_bucket.security_logs.id
  s3_key_prefix                 = "cloudtrail"
  sns_topic_name                = aws_sns_topic.security_alerts.name
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  enable_logging                = true
  kms_key_id                    = aws_kms_key.service["monitoring"].arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail_cw.arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true

    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.telemetry_data.arn}/"]
    }
  }

  depends_on = [aws_s3_bucket_policy.security_logs]
  tags       = local.common_tags
}

# CIS / Security Metric Filters + CloudWatch Alarms
locals {
  cloudtrail_alarms = {
    root_login = {
      description = "Detect AWS root account console or API usage (CIS 4.3)"
      pattern     = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
      metric_name = "RootAccountUsageCount"
    }
    iam_changes = {
      description = "Detect IAM policy, user, role, or login profile modifications (CIS 4.4)"
      pattern     = "{ ($.eventName = DeleteGroupPolicy) || ($.eventName = DeleteRolePolicy) || ($.eventName = DeleteUserPolicy) || ($.eventName = PutGroupPolicy) || ($.eventName = PutRolePolicy) || ($.eventName = PutUserPolicy) || ($.eventName = CreatePolicy) || ($.eventName = DeletePolicy) || ($.eventName = CreatePolicyVersion) || ($.eventName = DeletePolicyVersion) || ($.eventName = AttachRolePolicy) || ($.eventName = DetachRolePolicy) || ($.eventName = AttachUserPolicy) || ($.eventName = DetachUserPolicy) || ($.eventName = AttachGroupPolicy) || ($.eventName = DetachGroupPolicy) || ($.eventName = CreateLoginProfile) }"
      metric_name = "IAMPolicyChangesCount"
    }
    sg_changes = {
      description = "Detect Security Group ingress/egress modifications (CIS 4.10)"
      pattern     = "{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = AuthorizeSecurityGroupEgress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupEgress) || ($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) }"
      metric_name = "SecurityGroupChangesCount"
    }
    kms_disable_rotation = {
      description = "Detect DisableKeyRotation, DisableKey, or ScheduleKeyDeletion on CMKs (CIS 4.7)"
      pattern     = "{ ($.eventSource = kms.amazonaws.com) && (($.eventName = DisableKeyRotation) || ($.eventName = DisableKey) || ($.eventName = ScheduleKeyDeletion)) }"
      metric_name = "KMSKeyDisablingOrRotationOffCount"
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "security" {
  for_each = local.cloudtrail_alarms

  name           = "${local.name_prefix}-${each.key}"
  pattern        = each.value.pattern
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name

  metric_transformation {
    name      = each.value.metric_name
    namespace = "FleetSec/SecurityAudit"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "security" {
  for_each = local.cloudtrail_alarms

  alarm_name          = "${local.name_prefix}-alarm-${each.key}"
  alarm_description   = each.value.description
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = each.value.metric_name
  namespace           = "FleetSec/SecurityAudit"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.security_alerts.arn]

  tags = local.common_tags
}

# --- AWS Config Recorder + Managed Compliance Rules ---------------------------
resource "aws_iam_role" "aws_config" {
  name = "${local.name_prefix}-aws-config-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.common_tags
}

resource "aws_iam_role_policy_attachment" "aws_config_managed" {
  role       = aws_iam_role.aws_config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_iam_role_policy" "aws_config_s3" {
  name = "${local.name_prefix}-aws-config-s3-delivery"
  role = aws_iam_role.aws_config.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["s3:PutObject", "s3:GetBucketAcl"]
      Resource = [
        aws_s3_bucket.security_logs.arn,
        "${aws_s3_bucket.security_logs.arn}/aws-config/*",
      ]
    }]
  })
}

resource "aws_config_configuration_recorder" "main" {
  name     = "${local.name_prefix}-config-recorder"
  role_arn = aws_iam_role.aws_config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = "${local.name_prefix}-config-delivery"
  s3_bucket_name = aws_s3_bucket.security_logs.id
  s3_key_prefix  = "aws-config"
  s3_kms_key_arn = aws_kms_key.service["monitoring"].arn
  depends_on     = [aws_config_configuration_recorder.main]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

locals {
  config_managed_rules = {
    cloudtrail-enabled               = "CLOUD_TRAIL_ENABLED"
    encrypted-volumes                = "ENCRYPTED_VOLUMES"
    guardduty-enabled-centralized    = "GUARDDUTY_ENABLED_CENTRALIZED"
    s3-bucket-public-read-prohibited = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    iam-password-policy              = "IAM_PASSWORD_POLICY"
    root-account-mfa-enabled         = "ROOT_ACCOUNT_MFA_ENABLED"
    iam-root-access-key-check        = "IAM_ROOT_ACCESS_KEY_CHECK"
  }
}

resource "aws_config_config_rule" "baseline" {
  for_each = local.config_managed_rules

  name = "${local.name_prefix}-${each.key}"

  source {
    owner             = "AWS"
    source_identifier = each.value
  }

  depends_on = [aws_config_configuration_recorder_status.main]
  tags       = local.common_tags
}

# --- GuardDuty (S3 Protection, Malware Protection, ThreatIntelSet, SNS HIGH+) -
# Note: Multi-region enablement across all active regions is orchestrated via
# AWS Organizations GuardDuty Delegated Administrator / Terraform provider aliases.
resource "aws_guardduty_detector" "main" {
  # checkov:skip=CKV2_AWS_3:Single-account baseline module; AWS Organizations delegated admin multi-region orchestration is handled in P3 multi-account landing zone
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  tags                         = local.common_tags
}

resource "aws_guardduty_detector_feature" "s3_protection" {
  detector_id = aws_guardduty_detector.main.id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "malware_protection" {
  detector_id = aws_guardduty_detector.main.id
  name        = "EBS_MALWARE_PROTECTION"
  status      = "ENABLED"
}

resource "aws_guardduty_threatintelset" "fleetsec_ioc_blocklist" {
  activate    = true
  detector_id = aws_guardduty_detector.main.id
  format      = "TXT"
  location    = "https://s3.amazonaws.com/${aws_s3_bucket.security_logs.bucket}/${var.threat_intel_set_s3_key}"
  name        = "${local.name_prefix}-threat-intel-set"
  tags        = local.common_tags
}

resource "aws_cloudwatch_event_rule" "guardduty_high_plus" {
  name        = "${local.name_prefix}-guardduty-high-critical"
  description = "Route GuardDuty HIGH and CRITICAL findings (severity >= 7.0) to Security Alerts SNS"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      severity = [
        { numeric = [">=", 7] }
      ]
    }
  })

  tags = local.common_tags
}

resource "aws_cloudwatch_event_target" "guardduty_to_sns" {
  rule      = aws_cloudwatch_event_rule.guardduty_high_plus.name
  target_id = "SendGuardDutyHighToSNS"
  arn       = aws_sns_topic.security_alerts.arn
}

# --- Security Hub (FSBP + CIS AWS Foundations Benchmark v1.4.0) ---------------
resource "aws_securityhub_account" "main" {
  enable_default_standards  = false
  auto_enable_controls      = true
  control_finding_generator = "SECURITY_CONTROL"
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"
}

resource "aws_securityhub_standards_subscription" "cis_v1_4" {
  depends_on    = [aws_securityhub_account.main]
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/cis-aws-foundations-benchmark/v/1.4.0"
}
