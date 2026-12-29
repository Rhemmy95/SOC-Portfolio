resource "aws_scheduler_schedule_group" "lab" {
  count = var.launch_hosts ? 1 : 0
  name  = "${var.name}-hours"
}

data "aws_caller_identity" "current" {
  count = var.launch_hosts ? 1 : 0
}

resource "aws_iam_role" "hours" {
  count       = var.launch_hosts ? 1 : 0
  name_prefix = "${var.name}-hours-"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "scheduler.amazonaws.com" }
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current[0].account_id }
        ArnEquals    = { "aws:SourceArn" = aws_scheduler_schedule_group.lab[0].arn }
      }
    }]
  })
}

resource "aws_iam_role_policy" "hours" {
  count = var.launch_hosts ? 1 : 0
  name  = "ControlLabInstances"
  role  = aws_iam_role.hours[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow", Action = ["ec2:StartInstances", "ec2:StopInstances"]
      Resource = [for v in aws_instance.node : v.arn]
    }]
  })
}

locals {
  actions = {
    start = { api = "startInstances", cron = "cron(0 8 * * ? *)" }
    stop  = { api = "stopInstances", cron = "cron(0 0 * * ? *)" }
  }
  schedules = merge({}, [for host in keys(local.active) : {
    for action, spec in local.actions : "${host}-${action}" => merge(spec, { host = host })
  }]...)
}

resource "aws_scheduler_schedule" "daily" {
  for_each                     = local.schedules
  name                         = "${var.name}-${each.key}"
  group_name                   = aws_scheduler_schedule_group.lab[0].name
  schedule_expression          = each.value.cron
  schedule_expression_timezone = "Africa/Lagos"
  state                        = "ENABLED"
  flexible_time_window {
    mode = "OFF"
  }
  target {
    arn      = "arn:aws:scheduler:::aws-sdk:ec2:${each.value.api}"
    role_arn = aws_iam_role.hours[0].arn
    input    = jsonencode({ InstanceIds = [aws_instance.node[each.value.host].id] })
    retry_policy {
      maximum_event_age_in_seconds = 600
      maximum_retry_attempts       = 2
    }
  }
  depends_on = [aws_iam_role_policy.hours]
}

output "schedule_group" {
  value = try(aws_scheduler_schedule_group.lab[0].name, null)
}
