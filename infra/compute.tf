# The EC2 instance that hosts the monitored web service, the capture/detection
# pipeline and the dashboard. user_data does OS-level bootstrap; the app code is
# shipped afterwards by scripts/deploy_app.sh.

resource "aws_instance" "app" {
  ami                    = data.aws_ami.al2023.id
  instance_type          = var.instance_type
  key_name               = var.key_name
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = aws_iam_instance_profile.ec2.name

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    region    = var.aws_region
    bucket    = aws_s3_bucket.artifacts.bucket
    log_group = aws_cloudwatch_log_group.app.name
    project   = local.name
  })

  root_block_device {
    # Free Tier includes 30 GB of EBS; keep under it. gp2 is the documented
    # Free Tier volume type.
    volume_size = 20
    volume_type = "gp2"
    encrypted   = true
  }

  tags = { Name = "${local.name}-host" }
}

resource "aws_eip" "app" {
  instance = aws_instance.app.id
  domain   = "vpc"
  tags     = { Name = "${local.name}-eip" }
}
