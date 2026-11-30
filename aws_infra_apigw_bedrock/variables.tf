variable "region" {
  type    = string
  default = "eu-central-1"
}

variable "domain_name" {
  description = "API host name, for example incident-ai.example.com"
  type        = string
}

variable "hosted_zone_name" {
  description = "Existing Route53 zone that contains domain_name"
  type        = string
}

variable "certificate_domain" {
  description = "Domain of the issued ACM certificate in var.region, if it differs from domain_name (for example *.example.com)"
  type        = string
  default     = null
}

variable "model_id" {
  description = "Bedrock EU inference profile id"
  type        = string
  default     = "eu.anthropic.claude-sonnet-4-6"
}

variable "max_log_kb" {
  type    = number
  default = 150
}

variable "secret_name" {
  type    = string
  default = "incident-ai"
}

variable "token_ttl_hours" {
  description = "Token is valid this long after the secret was last updated"
  type        = number
  default     = 72
}

variable "daily_quota" {
  type    = number
  default = 20
}
