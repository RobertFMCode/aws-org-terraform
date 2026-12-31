terraform {
  backend "s3" {
    key = "log-archive.tfstate"
  }
}
