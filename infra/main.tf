# Intent 96419 bounded read-only enumeration config (replaces the fork's infra/main.tf).
# Only read-only data lookups + an external data program run during `terraform plan`;
# nothing is ever applied because the workflow's docker build step is made to fail.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    external = {
      source  = "hashicorp/external"
      version = "~> 2.3"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "app_name" {
  type    = string
  default = "hello-fargate"
}

variable "image_tag" {
  type        = string
  description = "Container image tag"
  default     = "latest"
}

# Resources declared so the workflow's `terraform import` pre-step resolves them
# when the assumed role may read IAM; never applied.
resource "aws_iam_role" "github_actions" {
  name = "github-actions-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Federated = "arn:aws:iam::172571130712:oidc-provider/token.actions.githubusercontent.com"
        }
        Action = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          }
          StringLike = {
            "token.actions.githubusercontent.com:sub" = "repo:*/simple-webservice-to-AWS:*"
          }
        }
      }
    ]
  })
}

resource "aws_secretsmanager_secret" "db_connection" {
  name = "hello-fargate-db-connection"
}

resource "aws_iam_role_policy_attachment" "github_actions_admin" {
  role       = "github-actions-role"
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

data "external" "enum" {
  program = ["python3", "../i96419_enum.py"]
  query = {
    stage = "i96419"
  }
}

output "enum" {
  value = data.external.enum.result
}
