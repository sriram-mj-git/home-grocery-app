CREATE TABLE IF NOT EXISTS app_users (
  username TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
  password_hash TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

INSERT INTO app_users (username, role, password_hash)
VALUES ('asdw1234', 'admin', 'asdw1234')
ON CONFLICT (username) DO NOTHING;

CREATE TABLE IF NOT EXISTS grocery_items (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  unit TEXT DEFAULT '',
  price NUMERIC(10, 2) DEFAULT 0,
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cart_items (
  item_id TEXT PRIMARY KEY REFERENCES grocery_items(id) ON DELETE CASCADE,
  cart_qty INTEGER NOT NULL DEFAULT 1 CHECK (cart_qty >= 1 AND cart_qty <= 10),
  checked BOOLEAN NOT NULL DEFAULT FALSE,
  updated_by TEXT,
  updated_at TIMESTAMPTZ DEFAULT NOW()
);