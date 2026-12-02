# ==============================================================================
# VPC — 3-Tier Network (public / app / data) across >= 2 AZs
# Controls: Restrictive NACLs on data subnets, VPC Flow Logs -> S3 + CloudWatch,
# locked-down default SG, NO Security Group with 0.0.0.0/0 except ports 80/443 on ALB.
# ==============================================================================

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-vpc"
  })
}

# Lock down default VPC security group (CIS 5.4 / Checkov CKV2_AWS_12)
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.main.id
  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-default-sg-locked"
  })
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.main.id
  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-igw"
  })
}

# Public Subnets (ALB + NAT Gateways only; map_public_ip_on_launch = false)
resource "aws_subnet" "public" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.main.id
  cidr_block              = var.public_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-public-${var.availability_zones[count.index]}"
    Tier = "public"
  })
}

# Private App Subnets (ECS Fargate tasks)
resource "aws_subnet" "app" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.main.id
  cidr_block              = var.app_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-app-${var.availability_zones[count.index]}"
    Tier = "app"
  })
}

# Isolated Data Subnets (RDS Multi-AZ — NO route to Internet Gateway or NAT)
resource "aws_subnet" "data" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.main.id
  cidr_block              = var.data_subnet_cidrs[count.index]
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-data-${var.availability_zones[count.index]}"
    Tier = "data"
  })
}

# NAT Gateways (1 per AZ for Multi-AZ app egress resilience)
resource "aws_eip" "nat" {
  count  = length(var.availability_zones)
  domain = "vpc"
  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-nat-eip-${count.index}"
  })
}

resource "aws_nat_gateway" "nat" {
  count         = length(var.availability_zones)
  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id
  depends_on    = [aws_internet_gateway.igw]
  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-nat-${count.index}"
  })
}

# Route Tables
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
  tags = merge(local.common_tags, { Name = "${local.name_prefix}-rt-public" })
}

resource "aws_route_table_association" "public" {
  count          = length(var.availability_zones)
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "app" {
  count  = length(var.availability_zones)
  vpc_id = aws_vpc.main.id
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.nat[count.index].id
  }
  tags = merge(local.common_tags, { Name = "${local.name_prefix}-rt-app-${count.index}" })
}

resource "aws_route_table_association" "app" {
  count          = length(var.availability_zones)
  subnet_id      = aws_subnet.app[count.index].id
  route_table_id = aws_route_table.app[count.index].id
}

# Isolated Data Route Table (local VPC traffic ONLY — zero 0.0.0.0/0 route!)
resource "aws_route_table" "data" {
  vpc_id = aws_vpc.main.id
  tags   = merge(local.common_tags, { Name = "${local.name_prefix}-rt-data-isolated" })
}

resource "aws_route_table_association" "data" {
  count          = length(var.availability_zones)
  subnet_id      = aws_subnet.data[count.index].id
  route_table_id = aws_route_table.data.id
}

# Restrictive NACL on Data Subnets (ONLY TCP 5432 ingress from app subnets + ephemeral return)
resource "aws_network_acl" "data_restricted" {
  # checkov:skip=CKV2_AWS_1:Attached to every data subnet via aws_network_acl_association.data_restricted (count = length(var.availability_zones))
  vpc_id = aws_vpc.main.id

  dynamic "ingress" {
    for_each = var.app_subnet_cidrs
    content {
      protocol   = "tcp"
      rule_no    = 100 + ingress.key * 10
      action     = "allow"
      cidr_block = ingress.value
      from_port  = 5432
      to_port    = 5432
    }
  }

  dynamic "egress" {
    for_each = var.app_subnet_cidrs
    content {
      protocol   = "tcp"
      rule_no    = 100 + egress.key * 10
      action     = "allow"
      cidr_block = egress.value
      from_port  = 1024
      to_port    = 65535
    }
  }

  tags = merge(local.common_tags, {
    Name = "${local.name_prefix}-nacl-data-restricted"
  })
}

resource "aws_network_acl_association" "data_restricted" {
  count          = length(var.availability_zones)
  network_acl_id = aws_network_acl.data_restricted.id
  subnet_id      = aws_subnet.data[count.index].id
}

# ==============================================================================
# Security Groups — Zero 0.0.0.0/0 except ALB HTTP/HTTPS (80/443). Zero port 22/3389.
# ==============================================================================

resource "aws_security_group" "alb" {
  name        = "${local.name_prefix}-sg-alb"
  description = "ALB ingress strictly limited to HTTP (redirect) and HTTPS from internet"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, { Name = "${local.name_prefix}-sg-alb" })
}

resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  security_group_id = aws_security_group.alb.id
  description       = "Allow HTTPS 443 from internet to ALB"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "alb_http_redirect" {
  # checkov:skip=CKV_AWS_260:Port 80 on ALB is explicitly required solely for permanent HTTP->HTTPS (301) redirect; no unencrypted application traffic is served
  security_group_id = aws_security_group.alb.id
  description       = "Allow HTTP 80 solely for ALB permanent redirect to HTTPS 443"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "alb_to_app" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Forward traffic from ALB to ECS application security group"
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = 8000
  to_port                      = 8000
  ip_protocol                  = "tcp"
}

resource "aws_security_group" "app" {
  # checkov:skip=CKV2_AWS_5:Attached by downstream ECS Fargate service module consuming output of security-baseline
  name        = "${local.name_prefix}-sg-app"
  description = "ECS application tier accepting traffic solely from ALB"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, { Name = "${local.name_prefix}-sg-app" })
}

resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
  security_group_id            = aws_security_group.app.id
  description                  = "Accept application port 8000 strictly from ALB SG"
  referenced_security_group_id = aws_security_group.alb.id
  from_port                    = 8000
  to_port                      = 8000
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "app_to_rds" {
  security_group_id            = aws_security_group.app.id
  description                  = "Allow PostgreSQL 5432 strictly to RDS data SG"
  referenced_security_group_id = aws_security_group.data.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "app_to_https_apis" {
  security_group_id = aws_security_group.app.id
  description       = "Allow outbound HTTPS 443 to AWS APIs / VPC Endpoints via NAT"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_security_group" "data" {
  name        = "${local.name_prefix}-sg-data"
  description = "RDS PostgreSQL tier accepting TCP 5432 strictly from ECS app SG"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, { Name = "${local.name_prefix}-sg-data" })
}

resource "aws_vpc_security_group_ingress_rule" "data_from_app" {
  security_group_id            = aws_security_group.data.id
  description                  = "Allow PostgreSQL 5432 strictly from ECS application SG"
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

# Incident Response Quarantine Security Group (zero ingress, zero egress)
resource "aws_security_group" "quarantine" {
  # checkov:skip=CKV2_AWS_5:Intentionally unattached standby IR quarantine SG assigned dynamically during EC2 containment playbook
  name        = "${local.name_prefix}-sg-ir-quarantine"
  description = "Forensic isolation Security Group with zero ingress and zero egress rules"
  vpc_id      = aws_vpc.main.id

  tags = merge(local.common_tags, {
    Name    = "${local.name_prefix}-sg-ir-quarantine"
    Purpose = "IncidentResponseIsolation"
  })
}

# Application Load Balancer (paired with WAFv2 Regional ACL)
resource "aws_lb" "app" {
  # checkov:skip=CKV2_AWS_76:ALB is associated with aws_wafv2_web_acl.alb enforcing AWSManagedRulesKnownBadInputsRuleSet (including Log4JRCE) in BLOCK mode
  name                       = "${local.name_prefix}-alb"
  internal                   = false
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.alb.id]
  subnets                    = aws_subnet.public[*].id
  drop_invalid_header_fields = true
  enable_deletion_protection = true

  access_logs {
    bucket  = aws_s3_bucket.security_logs.id
    prefix  = "alb-access-logs"
    enabled = true
  }

  tags = local.common_tags
}

# ==============================================================================
# VPC Flow Logs -> Dual Destination: S3 (WORM archive) + CloudWatch Logs (real-time)
# ==============================================================================

resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/vpc/${local.name_prefix}-flow-logs"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service["monitoring"].arn
  tags              = local.common_tags
}

resource "aws_iam_role" "vpc_flow_logs" {
  name = "${local.name_prefix}-vpc-flow-logs-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.common_tags
}

resource "aws_iam_role_policy" "vpc_flow_logs" {
  name = "${local.name_prefix}-vpc-flow-logs-cw"
  role = aws_iam_role.vpc_flow_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogStreams",
      ]
      Resource = "${aws_cloudwatch_log_group.vpc_flow_logs.arn}:*"
    }]
  })
}

resource "aws_flow_log" "to_cloudwatch" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow_logs.arn
  iam_role_arn         = aws_iam_role.vpc_flow_logs.arn
  tags                 = merge(local.common_tags, { Name = "${local.name_prefix}-flowlog-cw" })
}

resource "aws_flow_log" "to_s3" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "${aws_s3_bucket.security_logs.arn}/vpc-flow-logs/"
  tags                 = merge(local.common_tags, { Name = "${local.name_prefix}-flowlog-s3" })
}
