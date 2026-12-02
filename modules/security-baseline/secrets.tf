# ==============================================================================
# Secrets Manager — RDS Application Credentials with KMS CMK & 30-day Rotation
# Accessed strictly by ECS tasks via scoped IAM Task Role (no static keys).
# ==============================================================================

resource "aws_secretsmanager_secret" "rds_credentials" {
  name                    = "${local.name_prefix}/rds/fleetpay-app-credentials"
  description             = "Application credentials for FleetSec RDS PostgreSQL (rotated every 30 days)"
  kms_key_id              = aws_kms_key.service["rds"].arn
  recovery_window_in_days = 30

  tags = merge(local.common_tags, {
    Name    = "${local.name_prefix}-rds-credentials"
    Service = "rds"
  })
}

resource "aws_secretsmanager_secret_rotation" "rds_credentials" {
  secret_id           = aws_secretsmanager_secret.rds_credentials.id
  rotation_lambda_arn = var.secret_rotation_lambda_arn

  rotation_rules {
    automatically_after_days = 30
  }
}

resource "aws_secretsmanager_secret_policy" "rds_credentials" {
  secret_arn = aws_secretsmanager_secret.rds_credentials.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowOnlyECSTaskRoles"
        Effect = "Allow"
        Principal = {
          AWS = [
            aws_iam_role.ecs_task_execution.arn,
            aws_iam_role.ecs_telemetry_task.arn,
          ]
        }
        Action = [
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret",
        ]
        Resource = "*"
      }
    ]
  })
}
