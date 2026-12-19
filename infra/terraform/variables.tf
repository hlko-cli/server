variable "region" {
  description = "AWS region."
  type        = string
  default     = "us-east-1"
}

variable "app_name" {
  description = "Name prefix for every resource."
  type        = string
  default     = "fc-accounts"
}

variable "domain_name" {
  description = "Public host name of the account server, e.g. accounts.example.com. Clients use https://<this>."
  type        = string
}

variable "route53_zone_id" {
  description = "ID of the Route 53 hosted zone that contains domain_name (used for the certificate and the DNS record)."
  type        = string
}

variable "container_image_tag" {
  description = "Image tag in ECR that the service runs."
  type        = string
  default     = "latest"
}

variable "desired_count" {
  description = "Number of running tasks. Keep 0 for the first apply (before an image is pushed), then 1 or more."
  type        = number
  default     = 1
}

variable "task_cpu" {
  description = "Fargate task CPU units."
  type        = number
  default     = 256
}

variable "task_memory" {
  description = "Fargate task memory in MiB."
  type        = number
  default     = 512
}

variable "db_instance_class" {
  description = "RDS instance class."
  type        = string
  default     = "db.t4g.micro"
}

variable "db_allocated_storage" {
  description = "RDS storage in GiB."
  type        = number
  default     = 20
}

variable "db_multi_az" {
  description = "Run a standby database in a second availability zone."
  type        = bool
  default     = false
}

variable "db_deletion_protection" {
  description = "Prevent accidental deletion of the database."
  type        = bool
  default     = true
}

variable "allow_signup" {
  description = "Allow new accounts to register. Set false to close registration."
  type        = bool
  default     = true
}

variable "log_retention_days" {
  description = "CloudWatch log retention."
  type        = number
  default     = 30
}

variable "vpc_cidr" {
  description = "CIDR block of the VPC."
  type        = string
  default     = "10.20.0.0/16"
}
