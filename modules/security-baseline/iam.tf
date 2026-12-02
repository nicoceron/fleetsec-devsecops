# ==============================================================================
# IAM — CIS v1.4 Password Policy + Least-Privilege ECS Roles (no AdministratorAccess,
# no wildcard resources in production policies, no static IAM user keys).
# Root access key prohibition is enforced via AWS Config (iam-root-access-key-check)
# and CloudTrail root login Metric Filter/Alarm.
# ==============================================================================

resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length        = 14
  max_password_age               = 90
  password_reuse_prevention      = 24
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  hard_expiry                    = false
}

# 1. ECS Task Execution Role (pulling pinned images + reading runtime secret + shipping logs)
resource "aws_iam_role" "ecs_task_execution" {
  name = "${local.name_prefix}-ecs-task-execution-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ECSTasksAssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
        Action = "sts:AssumeRole"
        Condition = {
          ArnLike = {
            "aws:SourceArn" = "arn:aws:ecs:${var.aws_region}:${var.account_id}:*"
          }
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
        }
      }
    ]
  })

  tags = local.common_tags
}

resource "aws_iam_role_policy" "ecs_task_execution_least_privilege" {
  name = "${local.name_prefix}-ecs-execution-scoped"
  role = aws_iam_role.ecs_task_execution.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "PullPinnedECRImages"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:GetDownloadUrlForLayer",
          "ecr:BatchGetImage",
        ]
        Resource = "arn:aws:ecr:${var.aws_region}:${var.account_id}:repository/${local.name_prefix}-*"
      },
      {
        Sid    = "WriteECSTaskLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ]
        Resource = "${aws_cloudwatch_log_group.ecs_app.arn}:*"
      },
      {
        Sid    = "ReadRDSCredentialsSecret"
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret",
        ]
        Resource = aws_secretsmanager_secret.rds_credentials.arn
      },
      {
        Sid    = "DecryptScopedKMSKeys"
        Effect = "Allow"
        Action = [
          "kms:Decrypt",
        ]
        Resource = [
          aws_kms_key.service["rds"].arn,
          aws_kms_key.service["ecs"].arn,
        ]
      }
    ]
  })
}

# 2. ECS Telemetry Application Task Role (least-privilege S3 telemetry prefix + Secrets Manager)
resource "aws_iam_role" "ecs_telemetry_task" {
  name = "${local.name_prefix}-ecs-telemetry-task-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ECSTelemetryAssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "ecs-tasks.amazonaws.com"
        }
        Action = "sts:AssumeRole"
        Condition = {
          ArnLike = {
            "aws:SourceArn" = "arn:aws:ecs:${var.aws_region}:${var.account_id}:*"
          }
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
        }
      }
    ]
  })

  tags = local.common_tags
}

resource "aws_iam_role_policy" "ecs_telemetry_least_privilege" {
  name = "${local.name_prefix}-ecs-telemetry-scoped"
  role = aws_iam_role.ecs_telemetry_task.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ScopedTelemetryS3Write"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject",
        ]
        Resource = "${aws_s3_bucket.telemetry_data.arn}/telemetry/*"
      },
      {
        Sid    = "DecryptS3AndRDSSecrets"
        Effect = "Allow"
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:GenerateDataKey",
        ]
        Resource = [
          aws_kms_key.service["s3"].arn,
          aws_kms_key.service["rds"].arn,
        ]
      },
      {
        Sid    = "ReadRDSCredentialsAtRuntime"
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue",
        ]
        Resource = aws_secretsmanager_secret.rds_credentials.arn
      }
    ]
  })
}

# 3. CloudWatch Log Group for ECS application logs (KMS-encrypted, 365-day retention)
resource "aws_cloudwatch_log_group" "ecs_app" {
  name              = "/aws/ecs/${local.name_prefix}-telemetry-api"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service["ecs"].arn
  tags              = local.common_tags
}

# 4. RDS Enhanced Monitoring Role
resource "aws_iam_role" "rds_enhanced_monitoring" {
  name = "${local.name_prefix}-rds-monitoring-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "monitoring.rds.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = local.common_tags
}

resource "aws_iam_role_policy_attachment" "rds_enhanced_monitoring" {
  role       = aws_iam_role.rds_enhanced_monitoring.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}
