-- Accounts created before this migration have no recorded sign-in time.
ALTER TABLE admin_local_credentials ADD COLUMN IF NOT EXISTS last_login_at timestamptz;
