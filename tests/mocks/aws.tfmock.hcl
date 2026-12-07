mock_resource "aws_kms_key" {
  defaults = {
    id     = "00000000-0000-0000-0000-000000000000"
    arn    = "arn:aws:kms:ap-south-1:111122223333:key/00000000-0000-0000-0000-000000000000"
    key_id = "00000000-0000-0000-0000-000000000000"
  }
}
mock_resource "aws_kms_alias" {
  defaults = {
    id             = "alias/mock-key"
    arn            = "arn:aws:kms:ap-south-1:111122223333:alias/mock-key"
    target_key_arn = "arn:aws:kms:ap-south-1:111122223333:key/00000000-0000-0000-0000-000000000000"
  }
}
mock_data "aws_caller_identity" {
  defaults = {
    account_id = "111122223333"
    arn        = "arn:aws:iam::111122223333:root"
    user_id    = "111122223333"
  }
}
# The module reads `region` (provider v6); `name` is kept for completeness.
mock_data "aws_region" {
  defaults = {
    region      = "ap-south-1"
    name        = "ap-south-1"
    description = "Asia Pacific (Mumbai)"
  }
}
mock_data "aws_partition" {
  defaults = { partition = "aws" }
}
mock_data "aws_iam_policy_document" {
  defaults = {
    json = "{}"
  }
}
