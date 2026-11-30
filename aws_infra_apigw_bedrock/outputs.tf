output "url" {
  value = "https://${var.domain_name}/analyze"
}

output "token_secret" {
  value = data.aws_secretsmanager_secret.token.arn
}
