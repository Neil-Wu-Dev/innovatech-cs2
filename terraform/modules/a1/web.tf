terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
    archive = {
      source  = "hashicorp/archive"
      version = "2.7.1"
    }
  }
}
variable "lambda_dir" {
  type        = string
  description = "Absolute path to the CS2 Lambda sources."
}
variable "archive_dir" {
  type        = string
  description = "Absolute directory for generated CS2 Lambda ZIP files."
}
variable "unchanged_lambda_packages" {
  type = map(object({
    filename         = string
    source_code_hash = string
    code_sha256      = string
  }))
  default     = {}
  description = "Retained archive inputs for live Lambda functions with verified matching source."
}
locals {
  prefix = "innovatech-cs2"
  sql_rules = [
    "SQLi_QUERYARGUMENTS", "SQLi_BODY", "SQLi_COOKIE", "SQLi_URIPATH",
    "SQLiExtendedPatterns_QUERYARGUMENTS", "SQLiExtendedPatterns_BODY",
    "SQLiExtendedPatterns_HEADER", "SQLiExtendedPatterns_URIPATH"
  ]
  response = jsonencode({ service = local.prefix, status = "ok" })
}
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

resource "aws_api_gateway_rest_api" "mock" {
  name = "${local.prefix}-mock"
  endpoint_configuration {
    types = ["REGIONAL"]
  }
}
resource "aws_api_gateway_method" "mock" {
  rest_api_id   = aws_api_gateway_rest_api.mock.id
  resource_id   = aws_api_gateway_rest_api.mock.root_resource_id
  http_method   = "GET"
  authorization = "NONE"
}
resource "aws_api_gateway_integration" "mock" {
  rest_api_id          = aws_api_gateway_rest_api.mock.id
  resource_id          = aws_api_gateway_rest_api.mock.root_resource_id
  http_method          = aws_api_gateway_method.mock.http_method
  type                 = "MOCK"
  passthrough_behavior = "NEVER"
  request_templates    = { "application/json" = "{\"statusCode\": 200}" }
}
resource "aws_api_gateway_method_response" "ok" {
  rest_api_id = aws_api_gateway_rest_api.mock.id
  resource_id = aws_api_gateway_rest_api.mock.root_resource_id
  http_method = aws_api_gateway_method.mock.http_method
  status_code = "200"
}
resource "aws_api_gateway_integration_response" "ok" {
  rest_api_id        = aws_api_gateway_integration.mock.rest_api_id
  resource_id        = aws_api_gateway_integration.mock.resource_id
  http_method        = aws_api_gateway_integration.mock.http_method
  status_code        = aws_api_gateway_method_response.ok.status_code
  response_templates = { "application/json" = local.response }
}
resource "aws_api_gateway_deployment" "mock" {
  rest_api_id = aws_api_gateway_rest_api.mock.id
  triggers = {
    redeployment = sha1(jsonencode([
      aws_api_gateway_method.mock,
      aws_api_gateway_integration.mock,
      aws_api_gateway_integration_response.ok
    ]))
  }
  lifecycle {
    create_before_destroy = true
  }
}
resource "aws_api_gateway_stage" "mock" {
  rest_api_id   = aws_api_gateway_rest_api.mock.id
  deployment_id = aws_api_gateway_deployment.mock.id
  stage_name    = "cs2"
}
resource "aws_api_gateway_method_settings" "throttle" {
  rest_api_id = aws_api_gateway_rest_api.mock.id
  stage_name  = aws_api_gateway_stage.mock.stage_name
  method_path = "*/*"
  settings {
    throttling_burst_limit = 10
    throttling_rate_limit  = 5
  }
}

resource "aws_wafv2_ip_set" "blocked" {
  name               = "${local.prefix}-blocked-ipv4"
  description        = "IPv4 addresses temporarily blocked by the CS2 responder"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = []
  lifecycle {
    ignore_changes = [addresses]
  }
}
resource "aws_wafv2_web_acl" "mock" {
  name  = "${local.prefix}-mock"
  scope = "REGIONAL"
  default_action {
    allow {}
  }
  rule {
    name     = "TemporaryIPv4Block"
    priority = 0
    action {
      block {}
    }
    statement {
      ip_set_reference_statement {
        arn = aws_wafv2_ip_set.blocked.arn
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.prefix}-temporary-block"
      sampled_requests_enabled   = false
    }
  }
  rule {
    name     = "ManagedSQLi"
    priority = 10
    override_action {
      count {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
        dynamic "rule_action_override" {
          for_each = toset(local.sql_rules)
          content {
            name = rule_action_override.value
            action_to_use {
              count {}
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.prefix}-managed-sqli"
      sampled_requests_enabled   = false
    }
  }
  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.prefix}-web-acl"
    sampled_requests_enabled   = false
  }
}
resource "aws_wafv2_web_acl_association" "mock" {
  resource_arn = aws_api_gateway_stage.mock.arn
  web_acl_arn  = aws_wafv2_web_acl.mock.arn
}
resource "aws_cloudwatch_log_group" "waf" {
  name              = "aws-waf-logs-${local.prefix}"
  retention_in_days = 14
}
resource "aws_wafv2_web_acl_logging_configuration" "mock" {
  resource_arn            = aws_wafv2_web_acl.mock.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]
  redacted_fields {
    single_header {
      name = "authorization"
    }
  }
  redacted_fields {
    single_header {
      name = "cookie"
    }
  }
  redacted_fields {
    query_string {}
  }
}
output "api_url" {
  value = aws_api_gateway_stage.mock.invoke_url
}
output "identifiers" {
  value = {
    ip_set_id   = aws_wafv2_ip_set.blocked.id
    ip_set_name = aws_wafv2_ip_set.blocked.name
    web_acl_arn = aws_wafv2_web_acl.mock.arn
    log_group   = aws_cloudwatch_log_group.waf.name
    bus         = aws_cloudwatch_event_bus.a1.name
    schedules   = aws_scheduler_schedule_group.a1.name
    block       = aws_lambda_function.a1["block-ip"].function_name
    processor   = aws_lambda_function.a1["event-processor"].function_name
    unblock     = aws_lambda_function.a1["unblock-ip"].function_name
  }
}
