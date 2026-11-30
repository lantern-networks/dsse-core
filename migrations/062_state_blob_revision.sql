-- A revision stamped at the shared write boundary lets a control plane learn that a
-- stored snapshot has not changed without transferring it. The trigger also sees
-- writes by a release that does not know the column. A sequence, rather than a
-- per-row counter or updated_at, prevents delete/reinsert ABA. Zero means the row
-- has not been written since the column was added, and is never treated as known.
CREATE SEQUENCE IF NOT EXISTS dsse_state_blob_revision_seq AS bigint;
ALTER TABLE cp_state_blobs
  ADD COLUMN IF NOT EXISTS blob_revision bigint NOT NULL DEFAULT 0;

CREATE OR REPLACE FUNCTION dsse_stamp_state_blob_revision() RETURNS trigger
LANGUAGE plpgsql AS $state_revision$
BEGIN
  NEW.blob_revision := nextval('dsse_state_blob_revision_seq');
  RETURN NEW;
END;
$state_revision$;

DROP TRIGGER IF EXISTS dsse_state_blob_revision_stamp ON cp_state_blobs;
CREATE TRIGGER dsse_state_blob_revision_stamp
  BEFORE INSERT OR UPDATE ON cp_state_blobs
  FOR EACH ROW EXECUTE FUNCTION dsse_stamp_state_blob_revision();
