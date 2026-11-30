# A code change alters the zip hash (source_code_hash below), so `terraform apply` updates the function.
# Local junk files are excluded so that they do not trigger an update.
data "archive_file" "analyzer" {
  type        = "zip"
  source_dir  = "${path.module}/lambda/analyzer"
  excludes    = ["**/__pycache__/**", "**/*.pyc", "**/.DS_Store"]
  output_path = "${path.module}/.build/analyzer.zip"
}

data "archive_file" "authorizer" {
  type        = "zip"
  source_dir  = "${path.module}/lambda/authorizer"
  excludes    = ["**/__pycache__/**", "**/*.pyc", "**/.DS_Store"]
  output_path = "${path.module}/.build/authorizer.zip"
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# ---------- analyzer ----------
resource "aws_iam_role" "analyzer" {
  name               = "${local.name}-analyzer"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy" "analyzer_logs" {
  name = "write-own-logs"
  role = aws_iam_role.analyzer.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.analyzer.arn}:*"
    }]
  })
}

# The EU inference profile routes to foundation models in several EU regions.
data "aws_iam_policy_document" "analyzer_bedrock" {
  statement {
    actions = ["bedrock:InvokeModel"]
    resources = [
      "arn:aws:bedrock:${var.region}:${local.account_id}:inference-profile/${var.model_id}",
      "arn:aws:bedrock:eu-*::foundation-model/${local.model_base}",
    ]
  }
}

resource "aws_iam_role_policy" "analyzer_bedrock" {
  name   = "bedrock-invoke"
  role   = aws_iam_role.analyzer.id
  policy = data.aws_iam_policy_document.analyzer_bedrock.json
}

resource "aws_cloudwatch_log_group" "analyzer" {
  name              = "/aws/lambda/${local.name}-analyzer"
  retention_in_days = 7
}

resource "aws_lambda_function" "analyzer" {
  function_name    = "${local.name}-analyzer"
  role             = aws_iam_role.analyzer.arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  filename         = data.archive_file.analyzer.output_path
  source_code_hash = data.archive_file.analyzer.output_base64sha256
  timeout          = 60
  memory_size      = 256

  environment {
    variables = {
      MODEL_ID      = var.model_id
      MAX_LOG_BYTES = tostring(var.max_log_kb * 1024)
    }
  }
  depends_on = [aws_cloudwatch_log_group.analyzer]
}

# ---------- authorizer ----------
resource "aws_iam_role" "authorizer" {
  name               = "${local.name}-authorizer"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy" "authorizer_logs" {
  name = "write-own-logs"
  role = aws_iam_role.authorizer.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.authorizer.arn}:*"
    }]
  })
}

data "aws_iam_policy_document" "authorizer_secret" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [data.aws_secretsmanager_secret.token.arn]
  }
}

resource "aws_iam_role_policy" "authorizer_secret" {
  name   = "read-token"
  role   = aws_iam_role.authorizer.id
  policy = data.aws_iam_policy_document.authorizer_secret.json
}

resource "aws_cloudwatch_log_group" "authorizer" {
  name              = "/aws/lambda/${local.name}-authorizer"
  retention_in_days = 7
}

resource "aws_lambda_function" "authorizer" {
  function_name    = "${local.name}-authorizer"
  role             = aws_iam_role.authorizer.arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  filename         = data.archive_file.authorizer.output_path
  source_code_hash = data.archive_file.authorizer.output_base64sha256
  timeout          = 5
  memory_size      = 128

  environment {
    variables = {
      SECRET_ID       = data.aws_secretsmanager_secret.token.arn
      TOKEN_TTL_HOURS = tostring(var.token_ttl_hours)
      USAGE_API_KEY   = aws_api_gateway_api_key.this.value
    }
  }
  depends_on = [aws_cloudwatch_log_group.authorizer]
}
