output "vpc_id" {
  value = aws_vpc.main.id
}

output "eks_cluster_name" {
  value = aws_eks_cluster.main.name
}

output "eks_endpoint" {
  value = aws_eks_cluster.main.endpoint
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "rds_endpoint" {
  value = aws_db_instance.mysql.address
}

output "rds_secret_arn" {
  description = "Secrets Manager ARN holding the DB master password (consumed by External Secrets in k8s)"
  value       = aws_db_instance.mysql.master_user_secret[0].secret_arn
}
