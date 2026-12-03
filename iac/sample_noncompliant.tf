# Intentionally non-compliant Terraform fixture used to verify CI shift-left blocking
resource "aws_s3_bucket" "unprotected_audit_logs" {
  bucket = "grc-test-unencrypted-bucket-001"

  tags = {
    Environment = "ci-validation"
    Purpose     = "shift-left-negative-test"
  }
}

resource "aws_security_group" "exposed_ssh_sg" {
  name        = "ci-test-open-ssh-sg"
  description = "Intentionally non-compliant SG exposing port 22 to 0.0.0.0/0"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}