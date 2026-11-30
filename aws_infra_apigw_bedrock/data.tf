data "aws_caller_identity" "current" {}

data "aws_secretsmanager_secret" "token" {
  name = var.secret_name
}

data "aws_route53_zone" "this" {
  name = var.hosted_zone_name
}

data "aws_acm_certificate" "api" {
  domain      = coalesce(var.certificate_domain, var.domain_name)
  statuses    = ["ISSUED"]
  most_recent = true
}
