data "aws_iam_policy_document" "api_task" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "api_task" {
  name   = "fieldsync-api-task"
  role   = aws_iam_role.api_task.id
  policy = data.aws_iam_policy_document.api_task.json
}

# The release workflow publishes installers to a single prefix and nothing else.
data "aws_iam_policy_document" "release_publisher" {
  statement {
    effect    = "Allow"
    actions   = ["s3:PutObject", "s3:GetObject"]
    resources = ["${aws_s3_bucket.releases.arn}/desktop/*"]
  }
  statement {
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.releases.arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["desktop/*"]
    }
  }
}

resource "aws_iam_role_policy" "release_publisher" {
  name   = "fieldsync-release-publisher"
  role   = aws_iam_role.release_publisher.id
  policy = data.aws_iam_policy_document.release_publisher.json
}

resource "aws_iam_role" "api_task" {
  name = "fieldsync-api-task"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "pods.eks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role" "release_publisher" {
  name = "fieldsync-release-publisher"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = { StringEquals = { "token.actions.githubusercontent.com:sub" = "repo:example-org/fieldsync:ref:refs/tags/v*" } }
    }]
  })
}
