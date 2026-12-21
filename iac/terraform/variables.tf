variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "ap-south-1"
}

variable "repo_name" {
  description = "ECR repository name"
  type        = string
  default     = "shoplite"
}

variable "github_repository" {
  description = "owner/repo allowed to assume the CI role"
  type        = string
  default     = "Devendra99sahu/agentic-devsecops-pipeline"
}

output "ci_role_arn" {
  value       = aws_iam_role.ci_push.arn
  description = "Set this as the AWS role in your GitHub Actions workflow"
}
