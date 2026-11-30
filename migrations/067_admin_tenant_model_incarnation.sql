-- An organization's incarnation: one value for each lifetime of an organization, made where the organization is
-- made, kept by every change to it, and kept with the record of its deletion. An organization deleted and made
-- again under the same id is another incarnation, so whatever was taken in one lifetime is told from what is
-- taken in the next by the value, not by when it was taken. Organizations made before this column existed are
-- given one when the store is next opened.
ALTER TABLE admin_tenant_models ADD COLUMN IF NOT EXISTS incarnation text;
ALTER TABLE admin_tenant_model_deletions ADD COLUMN IF NOT EXISTS incarnation text;
