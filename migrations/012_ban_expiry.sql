-- Shared production schemas already carry this column. Standalone auth schemas
-- need it too so login can explain the duration of a blocked account.
ALTER TABLE users ADD COLUMN IF NOT EXISTS banned_until timestamptz;
