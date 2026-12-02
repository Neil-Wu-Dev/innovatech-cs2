variable "notification_boundary_arn" {
  type = string
}

resource "aws_sns_topic" "soar" {
  name = "${local.prefix}-soar-notifications"
}

resource "aws_sns_topic_subscription" "soar" {
  topic_arn = aws_sns_topic.soar.arn
  protocol  = "email"
  endpoint  = "dashnotcrash@gmail.com"
}

resource "aws_iam_role" "soar" {
  name                 = "${local.prefix}-soar-sns"
  permissions_boundary = var.notification_boundary_arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "soar" {
  name = "publish-notifications"
  role = aws_iam_role.soar.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "sns:Publish"
      Resource = aws_sns_topic.soar.arn
    }]
  })
}

resource "aws_iam_instance_profile" "soar" {
  name = aws_iam_role.soar.name
  role = aws_iam_role.soar.name
}

output "notification_topic_arn" {
  value = aws_sns_topic.soar.arn
}
