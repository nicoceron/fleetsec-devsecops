# ==============================================================================
# RDS PostgreSQL — Multi-AZ, KMS CMK Encrypted, Strictly Private, 7-day Backups,
# Custom Parameter Group enforcing SSL (rds.force_ssl=1) & log_connections=1.
# ==============================================================================

resource "aws_db_subnet_group" "data" {
  name       = "${local.name_prefix}-rds-subnet-group"
  subnet_ids = aws_subnet.data[*].id
  tags       = merge(local.common_tags, { Name = "${local.name_prefix}-rds-subnet-group" })
}

resource "aws_db_parameter_group" "postgres_hardened" {
  name        = "${local.name_prefix}-pg16-hardened"
  family      = "postgres16"
  description = "Hardened PostgreSQL 16 parameter group enforcing TLS and connection auditing"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  parameter {
    name  = "log_connections"
    value = "1"
  }

  parameter {
    name  = "log_disconnections"
    value = "1"
  }

  parameter {
    name  = "log_statement"
    value = "ddl"
  }

  tags = local.common_tags
}

resource "aws_db_instance" "fleetpay" {
  identifier                            = "${local.name_prefix}-postgres"
  engine                                = "postgres"
  engine_version                        = "16.4"
  instance_class                        = var.db_instance_class
  allocated_storage                     = 100
  max_allocated_storage                 = 500
  storage_type                          = "gp3"
  storage_encrypted                     = true
  kms_key_id                            = aws_kms_key.service["rds"].arn
  db_name                               = var.db_name
  username                              = var.db_username
  manage_master_user_password           = true
  master_user_secret_kms_key_id         = aws_kms_key.service["rds"].arn
  multi_az                              = true
  publicly_accessible                   = false
  db_subnet_group_name                  = aws_db_subnet_group.data.name
  vpc_security_group_ids                = [aws_security_group.data.id]
  parameter_group_name                  = aws_db_parameter_group.postgres_hardened.name
  backup_retention_period               = 7
  backup_window                         = "03:00-04:00"
  maintenance_window                    = "sun:05:00-sun:06:00"
  deletion_protection                   = true
  skip_final_snapshot                   = false
  final_snapshot_identifier             = "${local.name_prefix}-postgres-final"
  copy_tags_to_snapshot                 = true
  auto_minor_version_upgrade            = true
  iam_database_authentication_enabled   = true
  enabled_cloudwatch_logs_exports       = ["postgresql", "upgrade"]
  monitoring_interval                   = 60
  monitoring_role_arn                   = aws_iam_role.rds_enhanced_monitoring.arn
  performance_insights_enabled          = true
  performance_insights_kms_key_id       = aws_kms_key.service["rds"].arn
  performance_insights_retention_period = 7

  tags = merge(local.common_tags, {
    Name               = "${local.name_prefix}-postgres"
    DataClassification = "Confidential-PII-Ley1581"
  })
}
