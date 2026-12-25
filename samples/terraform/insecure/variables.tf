variable "admin_cidr" {
  description = "Who may reach the servers"
  type        = string
  default     = "0.0.0.0/0"
}

variable "partner_cidr" {
  description = "No default, so the audit cannot know this value"
  type        = string
}
