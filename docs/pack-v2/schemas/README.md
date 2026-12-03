# Starter schemas

Four starter files that match the consolidated design, version 2. They are unreviewed and none is production-ready. Treat each as a first draft for the work order named beside it.

| File | What it is | Work order |
| --- | --- | --- |
| `directory-d1.sql` | The D1 directory. Routing only: which account's Durable Object handles a request. No vault data, credentials or sessions | W3-02 |
| `account-do.sql` | The SQLite schema inside each account's Durable Object: recovery generations, signed roster, transport credentials, sessions, key epochs, the append-only mutation log with parents and heads, checkpoints, blobs, the approval relay queue, audit events | W3-01, W3-02, W3-04 |
| `core-types.rs` | Rust shapes for envelopes, associated data, items, the mutation envelope and the policy objects, with a pure `authorize` function, a path-template matcher and tests. No cryptography | W1-01, W1-02, W4-01 |
| `mcp-tools.json` | The eight agent-facing tools, in the shape of an MCP `tools/list` result. Typed actions only | W4-04 |

## What was checked

- Both SQL files load into SQLite 3.53. With foreign keys on, 25 deliberately invalid writes were each rejected by the constraint meant to stop them. Neither file was run on D1 or inside a Durable Object.
- `core-types.rs` compiles with `serde` and `zeroize` on Rust 1.97, with no compiler or Clippy warnings, and its 15 tests pass. The tests cover the policy function, path matching, the tombstone rule and the KDF bounds. They prove nothing about cryptography, because the file contains none.
- `mcp-tools.json` parses. Every tool has a name, a description and a closed object input schema, and no tool name contains a forbidden word. It was not loaded into an MCP client.

## What changed in version 2

Fixes for defects in version 1:

- **Path templates are enforced.** `Grant` had a `path_templates` field that `authorize` never read, so a grant for one path covered every path on that host. `Request` now carries `canonical_path`, a connector call with no method or no path is refused, and three negative tests cover it.
- **Tombstones are consistent.** Version 1 let a tombstone's item key, nonce and ciphertext be null while `ciphertext_hash` stayed mandatory, with no rule for what it hashed. The log now stores the canonical signed envelope whole. `envelope_hash` is the hash of those bytes, so it exists for a tombstone, and a `CHECK` ties `is_tombstone` to an empty payload. `Mutation::is_well_formed` enforces the same rule in Rust.
- **The chain binds position.** `chain_hash` is `H(previous chain_hash || server_seq || envelope_hash)`.
- **Email is canonical.** `accounts.email_canonical` is unique and checked, with the display form kept beside it.
- **No server-chosen salt.** A comment and a constraint on `account_envelopes.kdf_params` record that it holds memory, passes and lanes only.

Structures added after comparison with the R3 pack, written from that review's description and not copied from R3:

- `mutation_parents` and `current_heads`, replacing the JSON `base_heads` column.
- `transport_credentials` and `sessions`, held in the Durable Object so revocation is transactional.
- `recovery_generations`, with every account envelope and credential tied to a generation.
- `vault_key_epochs`, so a mutation or a wrapped key can only name an epoch that exists.
- `PRAGMA foreign_keys = ON` in both files.

Boundary changes:

- The MCP file lost `http_request` and `run_profile`. Agents get typed actions through `service_call`.
- `vault_key_envelopes` has no recipient kind for a remote agent. A personal key is never wrapped to one.
- D1 became routing-only. Sign-in records moved into the Durable Object, and the OPAQUE table is gone because OPAQUE is now the alternative under decision D3.

## The result every tool returns

Each tool, and each `rp` CLI call, returns the same structure:

```text
{ version, request_id, status, error_code?, result?, receipt_id?, expires_at? }
```

`status` is one of `ok`, `approval_required`, `denied`, `unavailable`, `expired` or `invalid_request`. No secret ever appears in `error_code` or in an error message.

## Before using any of this

1. Fix the canonical encoding and the associated-data layout in the crypto design review (G0-02).
2. Set the real KDF floor and ceiling. The values in `core-types.rs` are placeholders.
3. Confirm D1 and Durable Object SQLite behaviour for foreign keys, `WITHOUT ROWID`, composite foreign keys and `AUTOINCREMENT` during G0-07.
4. Decide D3, D8 and D10 in `06_Decisions_and_Risks.md`. Each changes these files.
5. If the R3 pack's own table definitions differ from the ones here, reconcile them before W3-02 starts.
