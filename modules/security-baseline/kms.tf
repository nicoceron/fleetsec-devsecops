# ==============================================================================
# KMS — Dedicated Customer Managed Keys (CMK) per service (rds / s3 / ecs / monitoring)
# Controls: annual automatic key rotation, 30-day deletion window, strict key policy
# with ZERO Principal AWS "*".
# ==============================================================================

locals {
  kms_services = {
    rds = {
      description = "FleetSec CMK for RDS PostgreSQL storage, snapshots, Performance Insights, and RDS secrets"
      services    = ["rds.amazonaws.com", "secretsmanager.amazonaws.com"]
    }
    s3 = {
      description = "FleetSec CMK for S3 telemetry and application data buckets"
      services    = ["s3.amazonaws.com"]
    }
    ecs = {
      description = "FleetSec CMK for ECS Fargate ephemeral storage, task logs, and runtime secrets"
      services    = ["ecs.amazonaws.com", "logs.${var.aws_region}.amazonaws.com"]
    }
    monitoring = {
      description = "FleetSec CMK for CloudTrail, CloudWatch Logs, SNS alerts, and Security Logs bucket"
      services = [
        "cloudtrail.amazonaws.com",
        "logs.${var.aws_region}.amazonaws.com",
        "sns.amazonaws.com",
        "events.amazonaws.com",
        "guardduty.amazonaws.com",
        "s3.amazonaws.com",
      ]
    }
  }
}

resource "aws_kms_key" "service" {
  for_each = local.kms_services

  description             = each.value.description
  deletion_window_in_days = 30
  enable_key_rotation     = true
  rotation_period_in_days = 365

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableAccountRootAdministration"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${var.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowScopedAWSServiceUsage"
        Effect = "Allow"
        Principal = {
          Service = each.value.services
        }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:DescribeKey",
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
        }
      },
      {
        Sid    = "AllowScopedGrantCreationForAWSServices"
        Effect = "Allow"
        Principal = {
          Service = each.value.services
        }
        Action = [
          "kms:CreateGrant",
          "kms:ListGrants",
          "kms:RevokeGrant",
        ]
        Resource = "*"
        Condition = {
          Bool = {
            "kms:GrantIsForAWSResource" = "true"
          }
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
        }
      }
    ]
  })

  tags = merge(local.common_tags, {
    Name    = "${local.name_prefix}-kms-${each.key}"
    Service = each.key
  })
}

resource "aws_kms_alias" "service" {
  for_each = aws_kms_key.service

  name          = "alias/${local.name_prefix}-${each.key}"
  target_key_id = each.value.key_id
}
