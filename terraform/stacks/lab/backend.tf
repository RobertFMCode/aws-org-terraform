terraform {
  backend "s3" {
    key = "lab.tfstate"
  }
}
