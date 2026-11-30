-- An erasure order names the lifetime of the organization an operator approved erasing, and is one order for
-- each such lifetime. An order kept by the organization's id alone was read, on a node, as an approval to erase
-- whichever lifetime the id was deleted in next: an organization made again under the same id and deleted
-- without an erasure had its retained records erased under the earlier lifetime's order. An order recorded
-- before this column existed names none, and erases nothing on a node that holds a lifetime of the organization.
ALTER TABLE admin_tenant_model_purge_orders ADD COLUMN IF NOT EXISTS incarnation text NOT NULL DEFAULT '';
ALTER TABLE admin_tenant_model_purge_orders DROP CONSTRAINT IF EXISTS admin_tenant_model_purge_orders_pkey;
ALTER TABLE admin_tenant_model_purge_orders ADD PRIMARY KEY (tenant_id, incarnation);
