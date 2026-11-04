# CloudWatch: a log group for the app and detector, a custom-metric alarm on the
# DDoS flow count the detector publishes, and a small dashboard.

resource "aws_cloudwatch_log_group" "app" {
  name              = "/${local.name}/app"
  retention_in_days = 14
  tags              = { Name = "${local.name}-logs" }
}

# Alarm on the custom metric "DDoSFlowsPerWindow" (published by cloud_sync.py).
resource "aws_cloudwatch_metric_alarm" "ddos_detected" {
  alarm_name          = "${local.name}-ddos-detected"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "DDoSFlowsPerWindow"
  namespace           = "MLDDoS"
  period              = 60
  statistic           = "Maximum"
  threshold           = 5
  alarm_description   = "Detector flagged more than 5 DDoS flows in a capture window."
  treat_missing_data  = "notBreaching"

  dimensions = {
    Project = local.name
  }
}

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = "${local.name}-dashboard"
  dashboard_body = jsonencode({
    widgets = [
      {
        type = "metric"
        x    = 0, y = 0, width = 12, height = 6
        properties = {
          title   = "Flows per window by class"
          region  = var.aws_region
          view    = "timeSeries"
          stacked = false
          metrics = [
            ["MLDDoS", "DDoSFlowsPerWindow", "Project", local.name],
            ["MLDDoS", "SuspiciousFlowsPerWindow", "Project", local.name],
            ["MLDDoS", "BenignFlowsPerWindow", "Project", local.name]
          ]
        }
      },
      {
        type = "metric"
        x    = 12, y = 0, width = 12, height = 6
        properties = {
          title  = "Mean risk score"
          region = var.aws_region
          view   = "timeSeries"
          metrics = [
            ["MLDDoS", "MeanRiskScore", "Project", local.name]
          ]
        }
      },
      {
        type = "metric"
        x    = 0, y = 6, width = 24, height = 6
        properties = {
          title  = "EC2 CPU utilisation"
          region = var.aws_region
          view   = "timeSeries"
          metrics = [
            ["AWS/EC2", "CPUUtilization", "InstanceId", aws_instance.app.id]
          ]
        }
      }
    ]
  })
}
