# ==============================================================================
# AWS WAFv2 — CloudFront (CLOUDFRONT scope) + ALB (REGIONAL scope)
# Controls:
#   - Geo-restriction: allow CO, PE, US (with approved corporate VPN IP exception set)
#   - Rate limiting: 1,000 req / 5 min per IP scoped strictly to /api/v1/auth/login
#   - AWSManagedRulesSQLiRuleSet: BLOCK
#   - AWSManagedRulesKnownBadInputsRuleSet: BLOCK
#   - AWSManagedRulesCommonRuleSet: BLOCK default, with explicitly justified COUNT
#     overrides for telemetry batch payload size (see docs/adr/ADR-002)
# ==============================================================================

resource "aws_wafv2_ip_set" "vpn_exceptions_regional" {
  name               = "${local.name_prefix}-vpn-geo-exceptions-regional"
  description        = "Approved corporate VPN egress IPs exempted from geo-restriction (ALB)"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = var.vpn_exception_cidrs
  tags               = local.common_tags
}

resource "aws_wafv2_ip_set" "vpn_exceptions_cloudfront" {
  provider           = aws.us_east_1
  name               = "${local.name_prefix}-vpn-geo-exceptions-cf"
  description        = "Approved corporate VPN egress IPs exempted from geo-restriction (CloudFront)"
  scope              = "CLOUDFRONT"
  ip_address_version = "IPV4"
  addresses          = var.vpn_exception_cidrs
  tags               = local.common_tags
}

# 1. Regional WAFv2 Web ACL (associated with Production ALB)
resource "aws_wafv2_web_acl" "alb" {
  name        = "${local.name_prefix}-waf-alb"
  description = "FleetSec WAFv2 Regional Web ACL protecting Production ALB"
  scope       = "REGIONAL"

  default_action {
    allow {}
  }

  # Priority 10: Geo-restriction (Allow CO, PE, US OR approved VPN exception set)
  rule {
    name     = "GeoRestrictionAllowCOPeUsWithVpnException"
    priority = 10

    action {
      block {
        custom_response {
          response_code = 403
        }
      }
    }

    statement {
      and_statement {
        statement {
          not_statement {
            statement {
              geo_match_statement {
                country_codes = var.allowed_countries
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              ip_set_reference_statement {
                arn = aws_wafv2_ip_set.vpn_exceptions_regional.arn
              }
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-alb-geo-block"
      sampled_requests_enabled   = true
    }
  }

  # Priority 20: Custom Rate Limit — 1,000 req / 5 min per IP scoped to Auth endpoint
  rule {
    name     = "AuthEndpointRateLimit1000Per5Min"
    priority = 20

    action {
      block {
        custom_response {
          response_code = 429
        }
      }
    }

    statement {
      rate_based_statement {
        limit                 = 1000
        evaluation_window_sec = 300
        aggregate_key_type    = "IP"

        scope_down_statement {
          byte_match_statement {
            positional_constraint = "STARTS_WITH"
            search_string         = "/api/v1/auth/"
            field_to_match {
              uri_path {}
            }
            text_transformation {
              priority = 0
              type     = "LOWERCASE"
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-alb-auth-ratelimit"
      sampled_requests_enabled   = true
    }
  }

  # Priority 30: AWSManagedRulesSQLiRuleSet — FULL BLOCK
  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 30

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-alb-sqli"
      sampled_requests_enabled   = true
    }
  }

  # Priority 40: AWSManagedRulesKnownBadInputsRuleSet — FULL BLOCK
  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 40

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-alb-knownbad"
      sampled_requests_enabled   = true
    }
  }

  # Priority 50: AWSManagedRulesCommonRuleSet — BLOCK default, explicit COUNT overrides
  # Justification in docs/adr/ADR-002-waf-common-ruleset-y-geobloqueo.md:
  # - SizeRestrictions_BODY: COUNT (60k fleet GPS batch payloads routinely exceed 8KB)
  # - GenericRFI_BODY: COUNT (webhook preview payloads legitimately include https:// URLs in JSON)
  # All high-risk rules (EC2MetaDataSSRF_*, CrossSiteScripting_*, GenericLFI_*, NoUserAgent_HEADER) stay BLOCK.
  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 50

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"

        rule_action_override {
          name = "SizeRestrictions_BODY"
          action_to_use {
            count {}
          }
        }

        rule_action_override {
          name = "GenericRFI_BODY"
          action_to_use {
            count {}
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-alb-common"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.name_prefix}-waf-alb"
    sampled_requests_enabled   = true
  }

  tags = local.common_tags
}

resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.app.arn
  web_acl_arn  = aws_wafv2_web_acl.alb.arn
}

resource "aws_cloudwatch_log_group" "waf_alb" {
  name              = "aws-waf-logs-${local.name_prefix}-alb"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service["monitoring"].arn
  tags              = local.common_tags
}

resource "aws_wafv2_web_acl_logging_configuration" "alb" {
  log_destination_configs = [aws_cloudwatch_log_group.waf_alb.arn]
  resource_arn            = aws_wafv2_web_acl.alb.arn
}

# 2. Edge WAFv2 Web ACL for CloudFront (CLOUDFRONT scope in us-east-1)
resource "aws_wafv2_web_acl" "cloudfront" {
  provider    = aws.us_east_1
  name        = "${local.name_prefix}-waf-cloudfront"
  description = "FleetSec WAFv2 CloudFront Edge Web ACL"
  scope       = "CLOUDFRONT"

  default_action {
    allow {}
  }

  rule {
    name     = "GeoRestrictionAllowCOPeUsWithVpnException"
    priority = 10

    action {
      block {
        custom_response {
          response_code = 403
        }
      }
    }

    statement {
      and_statement {
        statement {
          not_statement {
            statement {
              geo_match_statement {
                country_codes = var.allowed_countries
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              ip_set_reference_statement {
                arn = aws_wafv2_ip_set.vpn_exceptions_cloudfront.arn
              }
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-cf-geo-block"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AuthEndpointRateLimit1000Per5Min"
    priority = 20

    action {
      block {
        custom_response {
          response_code = 429
        }
      }
    }

    statement {
      rate_based_statement {
        limit                 = 1000
        evaluation_window_sec = 300
        aggregate_key_type    = "IP"

        scope_down_statement {
          byte_match_statement {
            positional_constraint = "STARTS_WITH"
            search_string         = "/api/v1/auth/"
            field_to_match {
              uri_path {}
            }
            text_transformation {
              priority = 0
              type     = "LOWERCASE"
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-cf-auth-ratelimit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 30
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-cf-sqli"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 40
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-cf-knownbad"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 50
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"

        rule_action_override {
          name = "SizeRestrictions_BODY"
          action_to_use {
            count {}
          }
        }

        rule_action_override {
          name = "GenericRFI_BODY"
          action_to_use {
            count {}
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name_prefix}-waf-cf-common"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.name_prefix}-waf-cloudfront"
    sampled_requests_enabled   = true
  }

  tags = local.common_tags
}

resource "aws_cloudwatch_log_group" "waf_cloudfront" {
  provider          = aws.us_east_1
  name              = "aws-waf-logs-${local.name_prefix}-cloudfront"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service["monitoring"].arn
  tags              = local.common_tags
}

resource "aws_wafv2_web_acl_logging_configuration" "cloudfront" {
  provider                = aws.us_east_1
  log_destination_configs = [aws_cloudwatch_log_group.waf_cloudfront.arn]
  resource_arn            = aws_wafv2_web_acl.cloudfront.arn
}
