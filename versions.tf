terraform {
  # Library standard: mock_provider tests need >= 1.7, test overrides >= 1.11.
  required_version = ">= 1.11.0"

  # Modules never declare a backend block.

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.44, < 7.0"
    }
  }
}
