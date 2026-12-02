locals {
  functions              = toset(["event-processor", "block-ip", "unblock-ip"])
  account                = data.aws_caller_identity.current.account_id
  partition              = data.aws_partition.current.partition
  lambda_names           = { for fn in local.functions : fn => "${local.prefix}-${fn}" }
  schedule_prefix        = replace(aws_scheduler_schedule_group.a1.arn, ":schedule-group/", ":schedule/")
  execution_boundary_arn = "arn:aws:iam::228755392058:policy/innovatech-cs2-execution-boundary"

  permissions = {
    event-processor = [
      { Action = ["events:PutEvents"], Resource = [aws_cloudwatch_event_bus.a1.arn] }
    ]
    block-ip = [
      { Action = ["wafv2:GetIPSet", "wafv2:UpdateIPSet"], Resource = [aws_wafv2_ip_set.blocked.arn] },
      { Action = ["scheduler:CreateSchedule", "scheduler:GetSchedule"], Resource = ["${local.schedule_prefix}/ip-*"] },
      { Action = ["iam:PassRole"], Resource = [aws_iam_role.scheduler.arn], Condition = { StringEquals = { "iam:PassedToService" = "scheduler.amazonaws.com" } } }
    ]
    unblock-ip = [
      { Action = ["lambda:InvokeFunction"], Resource = ["${local.lambda_arn_prefix}:${local.lambda_names["block-ip"]}"] }
    ]
  }
}

resource "aws_cloudwatch_event_bus" "a1" {
  name = "${local.prefix}-security"
}
resource "aws_scheduler_schedule_group" "a1" {
  name = "${local.prefix}-a1"
}
resource "aws_iam_role" "scheduler" {
  name                 = "${local.prefix}-scheduler"
  permissions_boundary = local.execution_boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "scheduler.amazonaws.com" }
      Condition = {
        StringEquals = { "aws:SourceAccount" = local.account }
        ArnEquals    = { "aws:SourceArn" = aws_scheduler_schedule_group.a1.arn }
      }
    }]
  })
}
resource "aws_iam_role_policy" "scheduler" {
  name = "invoke-cs2-unblock"
  role = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "lambda:InvokeFunction"
      Resource = aws_lambda_function.a1["unblock-ip"].arn
    }]
  })
}
resource "aws_iam_role" "lambda" {
  for_each             = local.functions
  name                 = local.lambda_names[each.key]
  permissions_boundary = local.execution_boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}
resource "aws_cloudwatch_log_group" "functions" {
  for_each          = local.functions
  name              = "/aws/lambda/${local.lambda_names[each.key]}"
  retention_in_days = 14
}
resource "aws_iam_role_policy" "lambda" {
  for_each = local.functions
  name     = "cs2-runtime"
  role     = aws_iam_role.lambda[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = ["${aws_cloudwatch_log_group.functions[each.key].arn}:*"]
    }], [for stmt in local.permissions[each.key] : merge({ Effect = "Allow" }, stmt)])
  })
}
data "archive_file" "a1" {
  for_each    = local.functions
  type        = "zip"
  source_file = "${var.lambda_dir}/${each.key}/handler.py"
  output_path = "${var.archive_dir}/${local.prefix}-${each.key}.zip"
}
locals {
  # The function ARN is formatted before creation to keep IAM and Lambda acyclic.
  lambda_arn_prefix = "arn:${local.partition}:lambda:${data.aws_region.current.region}:${local.account}:function"
  variables = {
    event-processor = {
      BUS_NAME      = aws_cloudwatch_event_bus.a1.name
      WEB_ACL_ARN   = aws_wafv2_web_acl.mock.arn
      WAF_LOG_GROUP = aws_cloudwatch_log_group.waf.name
    }
    block-ip = {
      IP_SET_NAME   = aws_wafv2_ip_set.blocked.name
      IP_SET_ID     = aws_wafv2_ip_set.blocked.id
      GROUP_NAME    = aws_scheduler_schedule_group.a1.name
      SCHEDULE_ROLE = aws_iam_role.scheduler.arn
      UNBLOCK_ARN   = "${local.lambda_arn_prefix}:${local.lambda_names["unblock-ip"]}"
    }
    unblock-ip = {
      MUTATOR_NAME = local.lambda_names["block-ip"]
    }
  }
}
data "aws_region" "current" {}

resource "aws_lambda_function" "a1" {
  for_each                       = local.functions
  function_name                  = local.lambda_names[each.key]
  runtime                        = "python3.12"
  handler                        = "handler.handler"
  role                           = aws_iam_role.lambda[each.key].arn
  filename                       = try(var.unchanged_lambda_packages[each.key].filename, data.archive_file.a1[each.key].output_path)
  source_code_hash               = try(var.unchanged_lambda_packages[each.key].source_code_hash, data.archive_file.a1[each.key].output_base64sha256)
  timeout                        = each.key == "block-ip" ? 120 : 30
  reserved_concurrent_executions = each.key == "block-ip" ? 1 : -1
  environment {
    variables = local.variables[each.key]
  }
  lifecycle {
    postcondition {
      condition     = try(self.code_sha256 == var.unchanged_lambda_packages[each.key].code_sha256, true)
      error_message = "The live Lambda package changed since source equivalence was checked."
    }
  }
  depends_on = [aws_iam_role_policy.lambda]
}
resource "aws_lambda_function_event_invoke_config" "a1" {
  for_each                     = local.functions
  function_name                = aws_lambda_function.a1[each.key].function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 900
}
resource "aws_lambda_permission" "waf_logs" {
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.a1["event-processor"].function_name
  principal      = "logs.amazonaws.com"
  source_account = local.account
  source_arn     = "${aws_cloudwatch_log_group.waf.arn}:*"
}
resource "aws_cloudwatch_log_subscription_filter" "waf" {
  name            = "${local.prefix}-waf-events"
  log_group_name  = aws_cloudwatch_log_group.waf.name
  filter_pattern  = ""
  destination_arn = aws_lambda_function.a1["event-processor"].arn
  depends_on      = [aws_lambda_permission.waf_logs]
}
resource "aws_cloudwatch_event_rule" "sqli" {
  name           = "${local.prefix}-sqli"
  event_bus_name = aws_cloudwatch_event_bus.a1.name
  event_pattern  = file("${path.module}/sqli-pattern.json")
}
resource "aws_lambda_permission" "events" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.a1["block-ip"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sqli.arn
}
resource "aws_cloudwatch_event_target" "block" {
  event_bus_name = aws_cloudwatch_event_bus.a1.name
  rule           = aws_cloudwatch_event_rule.sqli.name
  arn            = aws_lambda_function.a1["block-ip"].arn
  retry_policy {
    maximum_event_age_in_seconds = 120
    maximum_retry_attempts       = 4
  }
  depends_on = [aws_lambda_permission.events, aws_iam_role_policy.scheduler]
}
resource "aws_scheduler_schedule" "reconcile" {
  name                = "${local.prefix}-reconcile"
  group_name          = aws_scheduler_schedule_group.a1.name
  schedule_expression = "rate(2 minutes)"
  flexible_time_window {
    mode = "OFF"
  }
  target {
    arn      = aws_lambda_function.a1["unblock-ip"].arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ operation = "reconcile" })
    retry_policy {
      maximum_event_age_in_seconds = 120
      maximum_retry_attempts       = 2
    }
  }
  depends_on = [aws_iam_role_policy.scheduler]
}
