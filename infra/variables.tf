variable "project" {
  description = "Name prefix for all resources."
  type        = string
  default     = "ml-ddos-detection"
}

variable "aws_region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "ap-southeast-2" # Sydney; change to your nearest region
}

variable "instance_type" {
  description = <<-EOT
    EC2 instance type. Default t3.micro: Free Tier eligible for this account in
    ap-southeast-2 (check the "Free tier eligible" label in the EC2 console).
    It has 1 GB RAM; the bootstrap adds a 2 GB swap file.
  EOT
  type        = string
  default     = "t3.micro"
}

variable "key_name" {
  description = "Name of an EXISTING EC2 key pair for SSH. Create it in the console or with the AWS CLI first."
  type        = string
}

variable "admin_cidr" {
  description = "CIDR allowed to reach SSH (22), the dashboard (8501) and the web app (8000). Default is your current IP only; set it explicitly."
  type        = string
  # Example: "203.0.113.4/32". Do NOT use 0.0.0.0/0 for SSH in a real account.
}

variable "vpc_cidr" {
  description = "CIDR block for the dedicated VPC."
  type        = string
  default     = "10.10.0.0/16"
}

variable "subnet_cidr" {
  description = "CIDR block for the public subnet."
  type        = string
  default     = "10.10.1.0/24"
}

variable "tags" {
  description = "Extra tags applied to every resource."
  type        = map(string)
  default = {
    Project = "ML-Based DDoS Detection"
    Course  = "Cloud Computing ELP"
    Owner   = "RVCE-CSE"
  }
}
