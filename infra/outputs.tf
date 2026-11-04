output "public_ip" {
  description = "Elastic IP of the demo host."
  value       = aws_eip.app.public_ip
}

output "ssh_command" {
  description = "Ready-to-use SSH command (needs your private key)."
  value       = "ssh -i <your-key>.pem ec2-user@${aws_eip.app.public_ip}"
}

output "web_app_url" {
  description = "Monitored web service."
  value       = "http://${aws_eip.app.public_ip}:8000/"
}

output "dashboard_url" {
  description = "Streamlit detection dashboard."
  value       = "http://${aws_eip.app.public_ip}:8501/"
}

output "s3_bucket" {
  description = "Artifacts / metrics / logs bucket."
  value       = aws_s3_bucket.artifacts.bucket
}

output "cloudwatch_dashboard" {
  description = "CloudWatch dashboard name."
  value       = aws_cloudwatch_dashboard.main.dashboard_name
}

output "deploy_hint" {
  description = "Next step after apply."
  value       = "Run: scripts/deploy_app.sh ${aws_eip.app.public_ip} <your-key>.pem"
}
