import sqlite3

DB_PATH = "oprec.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash BLOB NOT NULL,          -- bcrypt
    public_key    TEXT,                   -- RSA public key (PEM), for key sharing
    sign_public_key      TEXT,            -- RSA public key (PEM), for digital signatures only
    sign_key_fingerprint TEXT,            -- SHA-256 of that key's DER form, used to find the signer
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS items (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id),
    kind          TEXT NOT NULL CHECK (kind IN ('PROFILE','KTM','DOCUMENT','VIDEO')),
    original_name TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS item_copies (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id   INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    algorithm TEXT NOT NULL CHECK (algorithm IN ('AES','DES','RC4')),
    mode      TEXT NOT NULL,              -- OFB / CFB / NONE
    enc_path  TEXT NOT NULL,              -- lokasi file .enc di storage/
    UNIQUE (item_id, algorithm)
);

CREATE TABLE IF NOT EXISTS access_requests (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    requester_id INTEGER NOT NULL REFERENCES users(id),
    owner_id     INTEGER NOT NULL REFERENCES users(id),
    status       TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending','approved','rejected')),
    created_at   TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (requester_id, owner_id),
    CHECK (requester_id <> owner_id)
);

CREATE TABLE IF NOT EXISTS shares (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id   INTEGER NOT NULL UNIQUE REFERENCES access_requests(id),
    owner_id     INTEGER NOT NULL REFERENCES users(id),
    requester_id INTEGER NOT NULL REFERENCES users(id),
    sealed_key   BLOB NOT NULL,           -- the share key, AES-256-GCM under the master key
    fingerprint  TEXT NOT NULL,           -- SHA-256 of the share key, never the key itself
    created_at   TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS share_items (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    share_id INTEGER NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    item_id  INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    enc_path TEXT NOT NULL,               -- copy of the item encrypted under the share key
    UNIQUE (share_id, item_id)
);

CREATE TABLE IF NOT EXISTS stored_keys (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    item_id     INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    algorithm   TEXT NOT NULL CHECK (algorithm IN ('AES','DES','RC4')),
    sealed_key  BLOB NOT NULL,            -- nonce||tag||ciphertext (AES-256-GCM under the master key)
    fingerprint TEXT NOT NULL,            -- SHA-256 of the key, never the key itself
    created_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (item_id, algorithm)
);

CREATE TABLE IF NOT EXISTS signatures (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    signer_id          INTEGER NOT NULL REFERENCES users(id),
    source_item_id     INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,  -- the PDF that was signed
    signed_item_id     INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,  -- the signed copy
    key_fingerprint    TEXT NOT NULL,     -- fingerprint of the signing public key used
    doc_sha256         TEXT NOT NULL,     -- hash of the signed byte ranges
    signed_at          TEXT NOT NULL      -- UTC, as written into the PDF
);
"""

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with get_conn() as conn:
        conn.executescript(SCHEMA)
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
        if "public_key" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN public_key TEXT")
        if "sign_public_key" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN sign_public_key TEXT")
        if "sign_key_fingerprint" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN sign_key_fingerprint TEXT")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_sign_fp "
                     "ON users(sign_key_fingerprint) WHERE sign_key_fingerprint IS NOT NULL")