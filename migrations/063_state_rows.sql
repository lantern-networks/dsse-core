-- A store kept as one row for each record, beside the snapshot it was kept as before.
-- cp_state_row_stores says, for a store, which of the two is in force, the version of its rows, and
-- the version before which removed rows are no longer remembered. cp_state_rows holds the records;
-- a removed record stays, marked, so that a reader holding an earlier version learns of the removal.
CREATE TABLE IF NOT EXISTS cp_state_row_stores (
  store_key text PRIMARY KEY,
  authority text NOT NULL DEFAULT 'snapshot' CHECK (authority IN ('snapshot', 'rows')),
  version bigint NOT NULL DEFAULT 0 CHECK (version >= 0),
  floor bigint NOT NULL DEFAULT 0 CHECK (floor >= 0),
  meta text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS cp_state_rows (
  store_key text NOT NULL,
  kind text NOT NULL,
  tenant_id text NOT NULL,
  id text NOT NULL,
  record jsonb NOT NULL DEFAULT 'null',
  version bigint NOT NULL,
  deleted boolean NOT NULL DEFAULT false,
  PRIMARY KEY (store_key, kind, tenant_id, id)
);

CREATE INDEX IF NOT EXISTS cp_state_rows_changed_idx ON cp_state_rows (store_key, version);
