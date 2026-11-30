# Security group for the demo host. SSH, the dashboard and the web app are
# locked to admin_cidr. The web app port is where the controlled test traffic
# (from your own second machine) is sent during the demo.

resource "aws_security_group" "app" {
  name        = "${local.name}-sg"
  description = "ML DDoS demo: SSH + web app + dashboard, restricted to admin CIDR"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  ingress {
    description = "Demo web service (target for captured + test traffic)"
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  ingress {
    description = "Detection dashboard"
    from_port   = 8501
    to_port     = 8501
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  egress {
    description = "All outbound (package install, S3, CloudWatch)"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${local.name}-sg" }
}
