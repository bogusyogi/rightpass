-- RightPass directory database (Cloudflare D1, SQLite dialect).
--
-- STARTER SCHEMA, version 2. Unreviewed and untested against D1.
-- Not production-ready.
--
-- ROUTING ONLY. This database answers one question: which account's Durable
-- Object should handle this request? It holds no vault contents, no wrapped
-- keys, no credentials and no sessions. Those live in the per-account
-- Durable Object (see account-do.sql), which re-verifies everything.
--
-- A stale or forged row here can misroute or reject a request. It can never
-- grant one.

PRAGMA foreign_keys = ON;

CREATE TABLE accounts (
    id               TEXT PRIMARY KEY,        -- opaque random ID; also names the Durable Object
    -- The Worker MUST canonicalise before insert and before lookup:
    -- trim, Unicode-normalise, then lowercase. The CHECK below catches only
    -- ASCII slips, because SQLite's lower() is ASCII-only by default.
    email_canonical  TEXT NOT NULL UNIQUE
                     CHECK (email_canonical = lower(trim(email_canonical))),
    email_display    TEXT NOT NULL,           -- as the owner typed it
    status           TEXT NOT NULL DEFAULT 'active'
                     CHECK (status IN ('pending', 'active', 'suspended', 'closed')),
    suite_version    INTEGER NOT NULL,        -- cipher suite the account was created under
    created_at       INTEGER NOT NULL,        -- unix seconds
    updated_at       INTEGER NOT NULL
);

-- WebAuthn credential ID to account, so a discoverable-credential sign-in
-- can be routed before the account is known. The public key and the
-- signature check live in the Durable Object.
CREATE TABLE credential_index (
    webauthn_credential_id  BLOB PRIMARY KEY,
    account_id              TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE
);
CREATE INDEX idx_credential_index_account ON credential_index(account_id);

-- Device ID to account. No key and no status: the roster is authoritative.
CREATE TABLE device_index (
    device_id   TEXT PRIMARY KEY,
    account_id  TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE
);
CREATE INDEX idx_device_index_account ON device_index(account_id);

-- Machine principal to account, for unattended workloads
-- (lane 3 in 04_Agent_Access.md). The principal's key and status live in the
-- Durable Object. expires_at allows an early reject without waking it.
CREATE TABLE machine_index (
    principal_id  TEXT PRIMARY KEY,
    account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expires_at    INTEGER NOT NULL
);
CREATE INDEX idx_machine_index_account ON machine_index(account_id);

-- Owner-issued invites, so account bootstrap is not open to the internet.
CREATE TABLE bootstrap_invites (
    code_hash   BLOB PRIMARY KEY,
    created_by  TEXT REFERENCES accounts(id) ON DELETE SET NULL,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER,
    CHECK (used_at IS NULL OR used_at <= expires_at)
);
