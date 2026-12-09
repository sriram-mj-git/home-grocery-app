-- 1. Users & Admin Table
CREATE TABLE IF NOT EXISTS app_users (
  username TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
  password_hash TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Seed default admin (username: asdw1234, password: asdw1234)
-- Automatically upgrades to scrypt password hash on first login
INSERT INTO app_users (username, role, password_hash)
VALUES ('admin', 'admin', 'admin@1234')
ON CONFLICT (username) DO NOTHING;

-- 2. Master Grocery Items Table
CREATE TABLE IF NOT EXISTS grocery_items (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  unit TEXT DEFAULT '',
  price NUMERIC(10, 2) DEFAULT 0,
  default_qty INTEGER DEFAULT 1,
  image TEXT DEFAULT '',
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 3. Shared Cart Table (Synced across all phones)
CREATE TABLE IF NOT EXISTS cart_items (
  item_id TEXT PRIMARY KEY REFERENCES grocery_items(id) ON DELETE CASCADE,
  cart_qty INTEGER NOT NULL DEFAULT 1,
  checked BOOLEAN NOT NULL DEFAULT FALSE,
  updated_by TEXT,
  updated_at TIMESTAMPTZ DEFAULT NOW()
);