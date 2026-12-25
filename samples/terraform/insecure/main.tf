# Deliberately insecure. For testing the auditor only: do not deploy.

resource "aws_s3_bucket" "data" {
  bucket = "example-insecure-data"
}

resource "aws_security_group" "web" {
  name = "web"

  ingress {
    description = "SSH from a default that is open to the world"
    from_port   = 20
    to_port     = 25
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }
}

resource "aws_security_group" "open" {
  name = "open"

  ingress {
    from_port        = 0
    to_port          = 0
    protocol         = "-1"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_iam_policy" "admin" {
  name = "admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_db_instance" "main" {
  identifier          = "example"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  username            = "app"
  password            = "NotARealPassword-123"
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 10
}

module "network" {
  source = "./modules/network"
}

resource "aws_kms_key" "data" {
  description = "Never rotated, because rotation is off by default"
}

resource "aws_lambda_function_url" "app" {
  function_name      = "app"
  authorization_type = "NONE"
}

resource "aws_sns_topic" "alerts" {
  name = "alerts"
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.alerts.arn
    }]
  })
}

resource "aws_lb" "web" {
  name    = "web"
  subnets = ["subnet-1", "subnet-2"]
}

resource "aws_lb_listener" "web" {
  load_balancer_arn = aws_lb.web.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "fixed-response"

    fixed_response {
      content_type = "text/plain"
      message_body = "Hello"
      status_code  = "200"
    }
  }
}
