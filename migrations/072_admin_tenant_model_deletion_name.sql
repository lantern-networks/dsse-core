-- The display name an organization had when an operator deleted it, kept with the record of its deletion so the
-- organizations whose records await erasure can be listed by name rather than by id. Removed when the erasure of
-- that lifetime is ordered: the record of a deletion is kept after the erasure, and then holds none of the
-- organization's data. A deletion recorded before this column existed names none.
ALTER TABLE admin_tenant_model_deletions ADD COLUMN IF NOT EXISTS display_name text;
