-- A claim names the incarnation of the organization it was taken in, and an erasure takes the claims of the
-- incarnation it is of: nothing is decided by when a claim was taken. A claim taken before this column existed
-- names none, and no erasure takes it.
ALTER TABLE enrolled_identity_claims ADD COLUMN IF NOT EXISTS incarnation text;
-- One row for each incarnation claims were taken in. A claim holds its row shared while it is written; an erasure
-- closes the row, waiting for those writes, and then takes the incarnation's claims — so a claim either lands
-- before the erasure takes it, or finds the incarnation closed and is refused. The row stays when the erasure
-- is done: it is what refuses a claim in an erased incarnation that arrives late.
CREATE TABLE IF NOT EXISTS enrolled_identity_claim_incarnations (
  tenant_id   text NOT NULL,
  incarnation text NOT NULL,
  closed_at   timestamptz,
  PRIMARY KEY (tenant_id, incarnation)
);
