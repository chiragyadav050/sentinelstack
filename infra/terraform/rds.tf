# MySQL on RDS - private subnets only, encrypted, password managed by Secrets Manager
resource "aws_security_group" "db" {
  name        = "${local.name}-db"
  description = "MySQL reachable only from EKS nodes"
  vpc_id      = aws_vpc.main.id

  ingress {
    description     = "MySQL from EKS cluster"
    from_port       = 3306
    to_port         = 3306
    protocol        = "tcp"
    security_groups = [aws_eks_cluster.main.vpc_config[0].cluster_security_group_id]
  }

  egress {
    description = "No outbound needed beyond VPC"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_db_subnet_group" "db" {
  name       = "${local.name}-db"
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_db_instance" "mysql" {
  identifier                      = "${local.name}-mysql"
  engine                          = "mysql"
  engine_version                  = "8.0"
  instance_class                  = var.db_instance_class
  allocated_storage               = 20
  db_name                         = "sentinelstack"
  username                        = "sentinel"
  manage_master_user_password     = true # stored & rotated in AWS Secrets Manager - never in code
  db_subnet_group_name            = aws_db_subnet_group.db.name
  vpc_security_group_ids          = [aws_security_group.db.id]
  storage_encrypted               = true
  publicly_accessible             = false
  backup_retention_period         = 7
  deletion_protection             = var.environment == "prod"
  skip_final_snapshot             = var.environment != "prod"
  enabled_cloudwatch_logs_exports = ["error", "slowquery"]
}
