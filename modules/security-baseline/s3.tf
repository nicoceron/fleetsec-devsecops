# ==============================================================================
# S3 — Account Block Public Access + SSE-KMS with CMK + Versioning + Glacier 180d
# Lifecycle + Immutable Security Logs Bucket with Object Lock COMPLIANCE mode.
# ==============================================================================

resource "aws_s3_account_public_access_block" "account" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# 1. Immutable Security & Audit Logs Bucket (Object Lock COMPLIANCE — WORM)
resource "aws_s3_bucket" "security_logs" {
  # checkov:skip=CKV_AWS_144:Single-region baseline; cross-region replication scheduled for P3 multi-region DR
  # checkov:skip=CKV2_AWS_62:Object-level monitoring enforced via CloudTrail S3 Data Events and GuardDuty S3 Protection
  bucket              = "${local.name_prefix}-security-logs-${var.account_id}"
  object_lock_enabled = true
  force_destroy       = false

  tags = merge(local.common_tags, {
    Name               = "${local.name_prefix}-security-logs"
    DataClassification = "Confidential-Audit-WORM"
  })
}

resource "aws_s3_bucket_public_access_block" "security_logs" {
  bucket                  = aws_s3_bucket.security_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "security_logs" {
  bucket = aws_s3_bucket.security_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "security_logs" {
  bucket = aws_s3_bucket.security_logs.id

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 365
    }
  }

  depends_on = [aws_s3_bucket_versioning.security_logs]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "security_logs" {
  bucket = aws_s3_bucket.security_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.service["monitoring"].arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "security_logs" {
  bucket = aws_s3_bucket.security_logs.id

  rule {
    id     = "archive-security-logs-glacier-180d"
    status = "Enabled"

    filter {}

    transition {
      days          = 180
      storage_class = "GLACIER"
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.security_logs]
}

resource "aws_s3_bucket_policy" "security_logs" {
  bucket = aws_s3_bucket.security_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.security_logs.arn,
          "${aws_s3_bucket.security_logs.arn}/*",
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
      {
        Sid    = "AllowCloudTrailAclCheck"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.security_logs.arn
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
        }
      },
      {
        Sid    = "AllowCloudTrailWrite"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.security_logs.arn}/cloudtrail/AWSLogs/${var.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"      = "bucket-owner-full-control"
            "aws:SourceAccount" = var.account_id
          }
        }
      },
      {
        Sid    = "AllowVPCFlowLogsDelivery"
        Effect = "Allow"
        Principal = {
          Service = "delivery.logs.amazonaws.com"
        }
        Action = ["s3:PutObject", "s3:GetBucketAcl"]
        Resource = [
          aws_s3_bucket.security_logs.arn,
          "${aws_s3_bucket.security_logs.arn}/vpc-flow-logs/AWSLogs/${var.account_id}/*",
        ]
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
        }
      },
      {
        Sid    = "AllowAWSConfigDelivery"
        Effect = "Allow"
        Principal = {
          Service = "config.amazonaws.com"
        }
        Action = ["s3:GetBucketAcl", "s3:ListBucket", "s3:PutObject"]
        Resource = [
          aws_s3_bucket.security_logs.arn,
          "${aws_s3_bucket.security_logs.arn}/aws-config/AWSLogs/${var.account_id}/*",
        ]
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
        }
      }
    ]
  })
}

# 2. Telemetry & Driver Data Bucket (SSE-KMS CMK, Versioning, Glacier 180d, Access Logging)
resource "aws_s3_bucket" "telemetry_data" {
  # checkov:skip=CKV_AWS_144:Single-region baseline; cross-region replication scheduled for P3 multi-region DR
  # checkov:skip=CKV2_AWS_62:Object-level monitoring enforced via CloudTrail S3 Data Events and GuardDuty S3 Protection
  bucket        = "${local.name_prefix}-telemetry-data-${var.account_id}"
  force_destroy = false

  tags = merge(local.common_tags, {
    Name               = "${local.name_prefix}-telemetry-data"
    DataClassification = "Confidential-PII-Ley1581"
  })
}

resource "aws_s3_bucket_public_access_block" "telemetry_data" {
  bucket                  = aws_s3_bucket.telemetry_data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "telemetry_data" {
  bucket = aws_s3_bucket.telemetry_data.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "telemetry_data" {
  bucket = aws_s3_bucket.telemetry_data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.service["s3"].arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_logging" "telemetry_data" {
  bucket        = aws_s3_bucket.telemetry_data.id
  target_bucket = aws_s3_bucket.security_logs.id
  target_prefix = "s3-access-logs/telemetry-data/"
}

resource "aws_s3_bucket_lifecycle_configuration" "telemetry_data" {
  bucket = aws_s3_bucket.telemetry_data.id

  rule {
    id     = "telemetry-to-glacier-180d"
    status = "Enabled"

    filter {}

    transition {
      days          = 180
      storage_class = "GLACIER"
    }

    noncurrent_version_transition {
      noncurrent_days = 90
      storage_class   = "GLACIER"
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.telemetry_data]
}

resource "aws_s3_bucket_policy" "telemetry_data" {
  bucket = aws_s3_bucket.telemetry_data.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnforceTLSOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.telemetry_data.arn,
          "${aws_s3_bucket.telemetry_data.arn}/*",
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
      {
        Sid       = "DenyUnencryptedUploads"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.telemetry_data.arn}/*"
        Condition = {
          StringNotEquals = {
            "s3:x-amz-server-side-encryption" = "aws:kms"
          }
        }
      }
    ]
  })
}
