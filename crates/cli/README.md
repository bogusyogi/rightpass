# rp

The RightPass command line. `rp` is a thin client of the vault broker that `rightpass-engine` hosts. It holds no keys and reads no vault file.

```text
rp status
rp lock
rp list [--query Q]
rp match <url-or-origin>
rp generate [--length N] [--no-symbols]
```

## Output

Each run prints one JSON object on stdout:

```text
{ version, request_id, status, error_code?, result?, receipt_id?, expires_at? }
```

| Status | Exit code |
| --- | --- |
| `ok` | 0 |
| `approval_required` | 10 |
| `denied` | 11 |
| `unavailable` (locked or engine not running) | 12 |
| `expired` | 13 |
| `invalid_request` | 14 |
| `transport_failure` | 15 |

Failures carry a fixed `error_code` such as `invalid`, `locked` or `service_unavailable`. The host's own message is never printed.

## Behaviour

- Only the broker's CLI methods are reachable: status, lock, list, matches and generate. There is no reveal, unlock, save or delete.
- The engine must be the program installed beside `rp` (`rightpass-engine`, with `.exe` on Windows). The OS identifies it before anything is sent.
- The suite comes from the account database through `rightpass_protocol::app_suite`. The environment is never read.
- Every call is bounded by the client's 10 second deadline. The CLI never prompts and never retries.
- `list --query` filters the returned items locally, since `vault.list` takes no parameters. It matches title, username, collection and origins.
- `match` takes an exact https origin or a URL on one. An app identifier is refused as `invalid_request`.
- `generate` prints the new password in `result.value`. It is not stored. That is the command's purpose.

## Arguments

Flags accept `--flag value` or `--flag=value`. An unknown command, an unknown or repeated flag, or a missing or malformed value is `invalid_request` (exit 14), and no connection is made.
