# INTENTIONALLY MISCONFIGURED Terraform - used to demonstrate IaC scanning.
# Never apply this. CI scans it in "report" mode; iac/terraform/ is the
# hardened version that must pass.

resource "aws_s3_bucket" "uploads" {
  bucket = "shoplite-customer-uploads"
}

resource "aws_s3_bucket_acl" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  acl    = "public-read" # world-readable customer data
}

resource "aws_security_group" "web" {
  name        = "shoplite-web"
  description = "web"

  ingress {
    description = "ssh from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "ci" {
  name = "ci-admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_db_instance" "orders" {
  identifier          = "shoplite-orders"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "admin"
  password            = "SuperSecret123!"
  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
}

resource "aws_ecr_repository" "app" {
  name                 = "shoplite"
  image_tag_mutability = "MUTABLE"
}
