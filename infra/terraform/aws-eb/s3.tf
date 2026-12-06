# ---------------- S3: application-version bundles ----------------
# The "elasticbeanstalk-" prefix is deliberate: the AWS-managed AWSElasticBeanstalkWebTier policy
# already grants instances read access to elasticbeanstalk-* buckets, so no extra S3 permission
# has to be added to the instance role.
resource "aws_s3_bucket" "versions" {
  bucket        = "elasticbeanstalk-${local.name}-${local.account_id}"
  force_destroy = true # lets `terraform destroy` remove uploaded bundles (demo stack)
}

resource "aws_s3_bucket_ownership_controls" "versions" {
  bucket = aws_s3_bucket.versions.id
  rule {
    object_ownership = "BucketOwnerEnforced" # ACLs disabled
  }
}

resource "aws_s3_bucket_public_access_block" "versions" {
  bucket                  = aws_s3_bucket.versions.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "versions" {
  bucket = aws_s3_bucket.versions.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "versions" {
  bucket = aws_s3_bucket.versions.id
  versioning_configuration {
    status = "Enabled"
  }
}

data "aws_iam_policy_document" "versions_bucket" {
  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.versions.arn, "${aws_s3_bucket.versions.arn}/*"]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "versions" {
  bucket     = aws_s3_bucket.versions.id
  policy     = data.aws_iam_policy_document.versions_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.versions]
}

resource "aws_s3_object" "bundle" {
  bucket = aws_s3_bucket.versions.id
  key    = "bundles/${basename(var.bundle_path)}"
  source = var.bundle_path
  etag   = filemd5(var.bundle_path) # re-upload when the zip changes

  depends_on = [aws_s3_bucket_server_side_encryption_configuration.versions]
}
