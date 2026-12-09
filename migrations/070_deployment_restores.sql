-- A deployment restored from a backup is recorded here, and the control plane finishes what a restore leaves
-- undone before it serves again.
--
-- The restore writes the row after the database is back, naming the time the backup was taken. A migration
-- cannot be that signal: the record of applied migrations comes back with the backup, so a migration that had
-- run before the backup would not run again.
--
-- Each stage records when it was done, so a control plane that stops part-way continues where it stopped, and
-- several control planes starting together do each stage once.
CREATE TABLE IF NOT EXISTS deployment_restores (
  restore_id           text PRIMARY KEY,
  backup_taken_at      timestamptz NOT NULL,
  recorded_at          timestamptz NOT NULL DEFAULT now(),
  first_stage_done_at  timestamptz,
  first_stage_counts   jsonb NOT NULL DEFAULT '{}'::jsonb,
  completed_at         timestamptz,
  completed_counts     jsonb NOT NULL DEFAULT '{}'::jsonb,
  CHECK (restore_id <> ''),
  CHECK (backup_taken_at <= recorded_at),
  CHECK (completed_at IS NULL OR first_stage_done_at IS NOT NULL)
);
