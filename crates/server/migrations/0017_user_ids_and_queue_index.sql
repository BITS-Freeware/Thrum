-- A deleted account's id was given to the next account registered, because
-- INTEGER PRIMARY KEY alone reuses the highest rowid. AUTOINCREMENT never
-- does, which matches PostgreSQL's identity column. SQLite cannot change a
-- primary key in place, so the table is rebuilt; `db::connect` runs
-- migrations with foreign keys off, so dropping the old table cascades to
-- nothing, and checks every reference afterwards.
CREATE TABLE users_rebuilt (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);
INSERT INTO users_rebuilt (id, username, password_hash, created_at)
SELECT id, username, password_hash, created_at FROM users ORDER BY id;
DROP TABLE users;
ALTER TABLE users_rebuilt RENAME TO users;

-- Every name lookup compares lower(username) (decision 0009), which the
-- NOCASE index above cannot serve.
CREATE INDEX idx_users_username_lower ON users(lower(username));

-- The sweep for expired messages looks only at what is still queued.
CREATE INDEX idx_deliveries_queued ON deliveries(queued_at) WHERE delivered_at IS NULL;
