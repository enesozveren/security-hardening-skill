resource "aws_db_subnet_group" "main" {
  name       = "fieldsync-main"
  subnet_ids = var.public_subnet_ids
}

resource "aws_db_instance" "main" {
  identifier                  = "fieldsync-prod"
  engine                      = "postgres"
  engine_version              = "16.4"
  instance_class              = "db.t4g.medium"
  allocated_storage           = 100
  db_name                     = "fieldsync"
  username                    = "fieldsync"
  manage_master_user_password = true

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.db.id]

  publicly_accessible = true
  storage_encrypted   = false

  backup_retention_period   = 14
  deletion_protection       = true
  skip_final_snapshot       = false
  final_snapshot_identifier = "fieldsync-prod-final"
}
