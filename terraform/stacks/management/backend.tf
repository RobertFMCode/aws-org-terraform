terraform {
  backend "s3" {
    key = "management.tfstate"
  }
}
