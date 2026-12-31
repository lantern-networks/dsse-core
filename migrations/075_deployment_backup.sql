-- When the deployment was last backed up. dsse-install -backup writes the one row after the backup file is whole;
-- the operator's Overview reads it. The installer creates the table when a control plane has not yet, with the
-- same statement (backupRecordSQL).
CREATE TABLE IF NOT EXISTS deployment_backup (
  only_row  boolean PRIMARY KEY DEFAULT true CHECK (only_row),
  taken_at  timestamptz NOT NULL
);
