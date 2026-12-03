-- RightPass account store: SQLite inside one Durable Object per account.
--
-- STARTER SCHEMA, version 2. Unreviewed and untested on Cloudflare.
-- Not production-ready.
--
-- Everything stored here is ciphertext, a signature, or public metadata.
-- The object orders writes and enforces the roster. It never holds a key
-- that can decrypt anything.
--
-- The canonical signed bytes of each statement are the authoritative record.
-- Other columns are indexes over those bytes, and the object must reject a
-- write whose columns disagree with them.
--
-- Every data table is keyed by vault_id, so a shared vault can later move
-- into its own Durable Object without a wire-format change (decision D8).

PRAGMA foreign_keys = ON;

-- Small key-value facts about this account:
--   'account_id', 'protocol_version', 'account_signing_public_key',
--   'head_seq', 'chain_head', 'recovery_generation'
CREATE TABLE meta (
    key    TEXT PRIMARY KEY,
    value  BLOB NOT NULL
) WITHOUT ROWID;

-- ---------------------------------------------------------------------------
-- Recovery generations (02_Architecture.md section D.9)
-- ---------------------------------------------------------------------------

-- Every change to how the account is reached or unlocked is one signed
-- statement with a counter that only goes up. Clients pin the highest
-- generation they have seen and refuse anything older.
CREATE TABLE recovery_generations (
    generation         INTEGER PRIMARY KEY CHECK (generation >= 1),
    reason             TEXT NOT NULL CHECK (reason IN (
                           'bootstrap', 'password_change', 'secret_key_reissue',
                           'compromise_rotation', 'authenticator_change',
                           'recovery_code_used', 'transport_reset')),
    statement          BLOB NOT NULL,         -- canonical signed bytes: generation, reason,
                                              -- envelope hashes, credential-list hash
    prev_hash          BLOB,                  -- hash of the previous statement
    account_signature  BLOB NOT NULL,         -- by the account signing key
    signer_device_id   TEXT NOT NULL,
    created_at         INTEGER NOT NULL,
    CHECK ((generation = 1) = (prev_hash IS NULL))
);

-- Server-side copies of the wrapped account keys, one set per generation.
--   root_key: the Account Root Key wrapped under the Account Unlock Key.
--   keyset:   the account keyset wrapped under the Account Root Key.
-- kdf_params is JSON holding memory, passes and lanes ONLY. It never holds
-- a salt: the client derives the salt from the Secret Key and the account
-- ID, so the server chooses nothing the first derivation depends on. The
-- client also bounds these parameters between a floor and a ceiling.
CREATE TABLE account_envelopes (
    kind           TEXT NOT NULL CHECK (kind IN ('root_key', 'keyset')),
    generation     INTEGER NOT NULL REFERENCES recovery_generations(generation),
    suite_version  INTEGER NOT NULL,
    kdf_params     TEXT,
    nonce          BLOB NOT NULL,
    ciphertext     BLOB NOT NULL,
    PRIMARY KEY (kind, generation),
    CHECK ((kind = 'root_key') = (kdf_params IS NOT NULL))
);

-- ---------------------------------------------------------------------------
-- Roster and devices
-- ---------------------------------------------------------------------------

-- The signed, monotonically versioned roster of devices (later: members).
-- A malicious server cannot forge a row, because clients verify both
-- signatures against the pinned account signing key.
CREATE TABLE roster_versions (
    version            INTEGER PRIMARY KEY CHECK (version >= 1),
    roster             BLOB NOT NULL,         -- canonical encoding of the full list
    prev_hash          BLOB,
    account_signature  BLOB NOT NULL,
    signer_device_id   TEXT NOT NULL,         -- which trusted device acted
    device_signature   BLOB NOT NULL,         -- countersignature by that device
    created_at         INTEGER NOT NULL,
    CHECK ((version = 1) = (prev_hash IS NULL))
);

-- The current roster, materialised for fast checks on every request.
CREATE TABLE devices (
    id                     TEXT PRIMARY KEY,
    platform               TEXT NOT NULL CHECK (platform IN
                           ('ios', 'android', 'macos', 'windows', 'linux', 'web', 'extension', 'workload')),
    signing_public_key     BLOB NOT NULL,
    encryption_public_key  BLOB NOT NULL,
    status                 TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    enrolled_version       INTEGER NOT NULL REFERENCES roster_versions(version),
    revoked_version        INTEGER REFERENCES roster_versions(version),
    last_device_seq        INTEGER NOT NULL DEFAULT 0,  -- highest device_seq accepted; rejects replays
    last_seen_at           INTEGER,
    CHECK ((status = 'revoked') = (revoked_version IS NOT NULL))
);

-- ---------------------------------------------------------------------------
-- Transport sign-in. Independent of vault decryption (decision D3).
-- Nothing here can decrypt anything, and nothing here is derived from the
-- account password or the Secret Key.
-- ---------------------------------------------------------------------------

--   device_key:    an enrolled device signs a challenge. The key is in devices.
--   webauthn:      an independent authenticator, never one stored in RightPass.
--   recovery_code: a one-use code from the Emergency Kit, stored hashed.
CREATE TABLE transport_credentials (
    id                      TEXT PRIMARY KEY,
    kind                    TEXT NOT NULL CHECK (kind IN ('device_key', 'webauthn', 'recovery_code')),
    device_id               TEXT REFERENCES devices(id),
    webauthn_credential_id  BLOB UNIQUE,
    public_key              BLOB,              -- webauthn only: COSE key
    sign_count              INTEGER NOT NULL DEFAULT 0,
    secret_hash             BLOB,              -- recovery_code only
    label                   TEXT,
    added_generation        INTEGER NOT NULL REFERENCES recovery_generations(generation),
    removed_generation      INTEGER REFERENCES recovery_generations(generation),
    consumed_at             INTEGER,           -- recovery_code only; set once
    created_at              INTEGER NOT NULL,
    CHECK ((kind = 'device_key') = (device_id IS NOT NULL)),
    CHECK ((kind = 'webauthn') = (webauthn_credential_id IS NOT NULL)),
    CHECK ((kind = 'webauthn') = (public_key IS NOT NULL)),
    CHECK ((kind = 'recovery_code') = (secret_hash IS NOT NULL)),
    CHECK (consumed_at IS NULL OR kind = 'recovery_code'),
    CHECK (removed_generation IS NULL OR removed_generation >= added_generation)
);

-- Short-lived sessions. The token itself is never stored.
--   sync:     normal use by an enrolled device.
--   recovery: opened by a recovery code or an authenticator on a device that
--             is not enrolled yet. May fetch the wrapped root key and enroll
--             one device. Nothing else.
--   enroll:   a pairing in progress.
CREATE TABLE sessions (
    id             TEXT PRIMARY KEY,
    token_hash     BLOB NOT NULL UNIQUE,
    credential_id  TEXT NOT NULL REFERENCES transport_credentials(id),
    device_id      TEXT REFERENCES devices(id),
    scope          TEXT NOT NULL CHECK (scope IN ('sync', 'recovery', 'enroll')),
    generation     INTEGER NOT NULL REFERENCES recovery_generations(generation),
    audience       TEXT NOT NULL,
    issued_at      INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    revoked_at     INTEGER,
    CHECK (expires_at > issued_at),
    CHECK (scope <> 'sync' OR device_id IS NOT NULL)
);
CREATE INDEX idx_sessions_credential ON sessions(credential_id);
CREATE INDEX idx_sessions_device ON sessions(device_id);

-- One-use challenges. Login, enrollment and approval never share one.
CREATE TABLE auth_challenges (
    nonce       BLOB PRIMARY KEY,
    purpose     TEXT NOT NULL CHECK (purpose IN ('login', 'enroll', 'approve', 'recover')),
    device_id   TEXT,
    expires_at  INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- Vaults and key epochs
-- ---------------------------------------------------------------------------

CREATE TABLE vaults (
    id                  TEXT PRIMARY KEY,
    encrypted_metadata  BLOB NOT NULL,        -- name, icon and kind, as ciphertext
    created_seq         INTEGER NOT NULL,
    deleted_seq         INTEGER
);

-- Each vault key has an epoch. A new epoch follows a device revocation, a
-- member removal or a suspected compromise. Mutations and wrapped keys can
-- only name an epoch that exists.
CREATE TABLE vault_key_epochs (
    vault_id          TEXT NOT NULL REFERENCES vaults(id),
    key_epoch         INTEGER NOT NULL CHECK (key_epoch >= 1),
    reason            TEXT NOT NULL CHECK (reason IN (
                          'created', 'device_revoked', 'member_removed',
                          'compromise_rotation', 'scheduled')),
    signer_device_id  TEXT NOT NULL REFERENCES devices(id),
    signature         BLOB NOT NULL,
    created_seq       INTEGER NOT NULL,
    retired_seq       INTEGER,
    PRIMARY KEY (vault_id, key_epoch)
);

-- One vault key wrapped for one recipient at one key epoch.
--   owner:   symmetric wrap under the Account Root Key.
--   machine: HPKE to an enrolled workload's public key. An agent vault only.
--   member:  HPKE to another account's signed public key (P2 sharing).
-- There is no recipient kind for a remote agent or a vendor-hosted
-- extension. No personal key is wrapped to one (decision D10).
CREATE TABLE vault_key_envelopes (
    vault_id          TEXT NOT NULL,
    key_epoch         INTEGER NOT NULL,
    recipient_kind    TEXT NOT NULL CHECK (recipient_kind IN ('owner', 'machine', 'member')),
    recipient_id      TEXT NOT NULL,
    wrapped_key       BLOB NOT NULL,
    signer_device_id  TEXT NOT NULL REFERENCES devices(id),
    signature         BLOB NOT NULL,
    created_seq       INTEGER NOT NULL,
    PRIMARY KEY (vault_id, key_epoch, recipient_kind, recipient_id),
    FOREIGN KEY (vault_id, key_epoch) REFERENCES vault_key_epochs(vault_id, key_epoch)
);

-- ---------------------------------------------------------------------------
-- The mutation log
-- ---------------------------------------------------------------------------

-- Append-only log of signed, encrypted mutations.
--
-- envelope      The canonical signed bytes. AUTHORITATIVE. The wrapped item
--               key, nonce and ciphertext live inside it.
-- envelope_hash SHA-256 over envelope. Defined for a tombstone too.
-- chain_hash    H(previous chain_hash || server_seq || envelope_hash).
--               The position is bound into the chain.
-- payload_bytes Length of the ciphertext inside the envelope. A tombstone
--               carries no item key and no ciphertext, so it is zero exactly
--               when is_tombstone is 1.
-- is_tombstone  Public on purpose: garbage collection needs it.
CREATE TABLE ops (
    server_seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    op_id             TEXT NOT NULL UNIQUE,   -- idempotency key chosen by the client
    envelope          BLOB NOT NULL,
    envelope_hash     BLOB NOT NULL UNIQUE,
    vault_id          TEXT NOT NULL,
    item_id           TEXT NOT NULL,          -- opaque
    key_epoch         INTEGER NOT NULL,
    device_id         TEXT NOT NULL REFERENCES devices(id),
    device_seq        INTEGER NOT NULL CHECK (device_seq >= 1),
    is_tombstone      INTEGER NOT NULL CHECK (is_tombstone IN (0, 1)),
    payload_bytes     INTEGER NOT NULL CHECK (payload_bytes >= 0),
    protocol_version  INTEGER NOT NULL,
    chain_hash        BLOB NOT NULL UNIQUE,
    received_at       INTEGER NOT NULL,
    UNIQUE (device_id, device_seq),
    FOREIGN KEY (vault_id, key_epoch) REFERENCES vault_key_epochs(vault_id, key_epoch),
    CHECK ((is_tombstone = 1) = (payload_bytes = 0))
);
CREATE INDEX idx_ops_vault_seq ON ops(vault_id, server_seq);
CREATE INDEX idx_ops_item ON ops(vault_id, item_id, server_seq);

-- The parents each mutation builds on, one row per parent. A mutation
-- cannot name a parent the object has not accepted.
CREATE TABLE mutation_parents (
    child_seq     INTEGER NOT NULL REFERENCES ops(server_seq),
    parent_op_id  TEXT NOT NULL REFERENCES ops(op_id),
    PRIMARY KEY (child_seq, parent_op_id)
) WITHOUT ROWID;
CREATE INDEX idx_parents_parent ON mutation_parents(parent_op_id);

-- The current head or heads of each item. One row is the normal case.
-- More than one row is a conflict that a client must resolve by writing a
-- mutation that names every head as a parent.
CREATE TABLE current_heads (
    vault_id  TEXT NOT NULL,
    item_id   TEXT NOT NULL,
    head_seq  INTEGER NOT NULL UNIQUE REFERENCES ops(server_seq),
    PRIMARY KEY (vault_id, item_id, head_seq)
) WITHOUT ROWID;

-- Checkpoints of the chain, signed by clients. A client pins the highest
-- checkpoint it has witnessed and rejects a history that contradicts it.
CREATE TABLE checkpoints (
    server_seq  INTEGER NOT NULL REFERENCES ops(server_seq),
    device_id   TEXT NOT NULL REFERENCES devices(id),
    chain_hash  BLOB NOT NULL,
    signature   BLOB NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (server_seq, device_id)
);

-- Encrypted attachments and snapshots held in R2.
CREATE TABLE blobs (
    id               TEXT PRIMARY KEY,        -- opaque
    vault_id         TEXT NOT NULL REFERENCES vaults(id),
    item_id          TEXT,
    r2_key           TEXT NOT NULL UNIQUE,
    size_bytes       INTEGER NOT NULL CHECK (size_bytes >= 0),
    ciphertext_hash  BLOB NOT NULL,
    state            TEXT NOT NULL CHECK (state IN ('pending', 'linked', 'deleted')),
    created_at       INTEGER NOT NULL,
    linked_seq       INTEGER REFERENCES ops(server_seq),
    CHECK ((state = 'pending') = (linked_seq IS NULL) OR state = 'deleted')
);
CREATE INDEX idx_blobs_state ON blobs(state, created_at);

-- ---------------------------------------------------------------------------
-- Agents
-- ---------------------------------------------------------------------------

-- Agent and machine principals: public halves only.
-- Pairing is signed by an owner device. No principal registers itself.
CREATE TABLE principals (
    id               TEXT PRIMARY KEY,
    type             TEXT NOT NULL CHECK (type IN ('local_agent', 'workload', 'remote_agent')),
    public_key       BLOB NOT NULL,
    harness          TEXT,
    status           TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    owner_signature  BLOB NOT NULL,
    created_at       INTEGER NOT NULL,
    revoked_at       INTEGER,
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);

-- Relay queue for approval requests from agents.
-- The server can route these. It cannot read or approve them.
CREATE TABLE approval_requests (
    id            TEXT PRIMARY KEY,
    principal_id  TEXT NOT NULL REFERENCES principals(id),
    request_hash  BLOB NOT NULL,
    ciphertext    BLOB NOT NULL,              -- encrypted to the owner's devices
    state         TEXT NOT NULL CHECK (state IN ('pending', 'answered', 'expired', 'cancelled')),
    response      BLOB,                       -- encrypted, signed answer from an owner device
    expires_at    INTEGER NOT NULL,
    created_at    INTEGER NOT NULL,
    CHECK ((state = 'answered') = (response IS NOT NULL))
);
CREATE INDEX idx_approvals_state ON approval_requests(state, expires_at);

-- Encrypted, hash-linked audit events, synced between the owner's devices.
CREATE TABLE audit_events (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   TEXT NOT NULL REFERENCES devices(id),
    prev_hash   BLOB,
    ciphertext  BLOB NOT NULL,
    signature   BLOB NOT NULL,
    created_at  INTEGER NOT NULL
);
