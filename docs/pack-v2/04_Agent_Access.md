# 04 — Agent access: CLI, MCP, broker and headless bots

Agents use RightPass as a credential authority, not as a secret search engine. By default an agent can use a credential and can never read it. One deterministic policy engine makes every decision, and no model output can grant a privilege.

This file merges the three packs: the grades and approval flow from the single guide, the daemon from the v2 blueprint, and the lanes, policy objects and limits from the R2 pack. Version 2 tightens three boundaries after review: no personal key leaves the owner's devices, agents get typed actions only, and process injection is a CLI feature for the owner.

## 1. The contract

- The same policy engine owns every decision. A classifier may suggest a service or account. It never authorises one.
- Default deny. Deny overrides allow. A failed policy reload denies.
- No agent registers itself into a trusted role.
- No graph, memory or log stores a password, one-time code, private key, access token, session cookie, secret-bearing output or raw vault payload. Agents hold opaque handles and redacted receipts.
- The `reason` an agent gives is shown to the owner. It is never used as authority.
- An agent can never approve its own request.

No claim is made that any named external bot has a compatible interface until an integration spike proves it.

## 2. Four trust lanes

A lane says who is asking and where the work runs.

| Lane | Who | Where keys live | What it can do |
| --- | --- | --- | --- |
| 1. Human, interactive | The owner in a trusted native UI | The unlocked personal vault on the owner's device | Everything. Only this lane reads plaintext by default |
| 2. Local agent, interactive | A paired agent identity, bound to an OS peer and a task session | The desktop daemon. The agent holds none | Use-only requests inside a grant. The broker executes |
| 3. Unattended workload | An enrolled machine identity on a designated node | An agent-only vault, encrypted to the machine's key. Never the personal vault | Narrow, pre-authorised, expiring operations with no prompt |
| 4. Remote agent, supervised | A cloud or remote agent | The owner's trusted device, or an isolated browser broker | One permitted operation result, or a redacted status |

Lane rules:

- Lane 3 runs under a dedicated service OS identity, with a protected machine key and restricted network and filesystem. It cannot unlock the personal vault.
- In lane 4 no personal vault key sits on a cloud relay. If the owner's device is offline, the request fails or queues until it expires. Nothing escalates automatically.
- For a browser login in lane 4, the owner or a trusted execution environment performs the fill. Credentials are not sent to an untrusted agent host.

## 3. Three levels of exposure

An exposure level says what the agent's side ends up holding.

| Level | Mechanism | Does the model see the secret? | Default |
| --- | --- | --- | --- |
| 1. Use without seeing | The broker calls the API, the extension fills the login form, the SSH agent signs | No | Yes, for every lane |
| 2. Reveal with approval | One item, released to the agent for a set time after the owner approves | Yes, one item, time-boxed | Not offered. It is the alternative under decision D9 |
| 3. Standing token | A token scoped to one agent vault, read-only by default, expiring, fully logged | Yes, inside that vault | Lane 3 only |

- Level 2 is not offered to agents. The owner can reveal a value to themselves with `rp reveal` in a trusted terminal. That is lane 1, not an agent grant.
- Any agent able to receive raw secrets is labelled a trusted workload. It is never advertised as use-only.
- Injecting a secret into a child process sits between levels. The model does not see it, but the process does. Section 6 keeps it in the owner's CLI and out of every agent surface.

## 4. Operations and default permissions

| Operation | Default for an agent | Notes |
| --- | --- | --- |
| Discover service aliases | Granted aliases only | No global vault listing. Aliases can leak metadata |
| Typed connector action | Use-only, scoped | The connector injects the credential outside the agent and filters the response. Agents have no generic HTTP tool |
| OAuth delegation | Preferred | A least-scope, short-lived token held by the connector |
| SSH sign | Explicit approval or a limited policy | Bind to session and host where possible. No key export |
| Browser login | Fresh owner approval | Isolated browser, origin and target validation |
| WebAuthn passkey | Fresh human verification | No fake presence or verification, no headless biometric emulation |
| Run a command with injected environment | Not available to agents | A CLI feature for the owner in a trusted terminal, with owner-defined profiles. Never an MCP tool |
| Read plaintext | Denied | Not on any agent surface. The owner's `rp reveal` is a separate human command |
| Grant, revoke or write a credential | Denied | The owner does this in a trusted UI, or through a constrained creation flow |
| Emergency Kit, admin and root credentials | Never available | Held separately |

## 5. Policy objects

```text
Principal { id, type, device_key, harness, tenant, status }

Grant { principal_id, resource_id, operation, audience,
        allowed_methods, path_templates, expires_at, use_budget,
        approval_mode, policy_version, max_response_bytes,
        network_profile }

Request { request_id, task_id, principal_id, operation,
          resource_alias, canonical_target, method?, canonical_path?,
          params, reason, nonce, deadline }
```

The broker resolves `resource_alias` to a `resource_id` before the policy check. The agent never names a resource ID directly.

- A grant names an exact target, operation and account. No wildcard admin.
- A grant is time-bound, signed by an owner-controlled key, bound to a principal and a job, and carries an unguessable ID. No reusable bearer credential ever appears in a prompt.
- A grant for a resource does not authorise arbitrary requests to that service. The host, the method and the path must all match the grant. A connector call with no method or no path is refused.
- For high-impact providers, expose narrow first-class actions such as "list pull requests", "create pull request" or "read order", not unrestricted HTTP.
- Revocation stops future uses. Leases are short and rechecked on every call.
- Sensitive operations need fresh interactive verification whatever is cached.
- Rate and budget caps, session cancellation and explicit revocation are always available.

`authorize(context, request, policy) -> Decision` is a pure function with no model in the loop. `schemas/core-types.rs` holds starter types.

## 6. The CLI

`rp` is a thin native binary that talks to `rightpassd`, or to the workload broker on a headless machine. It does no independent decryption of the personal vault. The syntax below is proposed.

```sh
rp status --json
rp auth request --service github --operation pr.read --task CR-42
rp call github pr.list --repo owner/example --json
rp call stripe invoice.list --limit 10 --json
rp ssh sign --key deploy --request-id <id>
rp browser login --service github --session <opaque-browser-session>
rp run --profile trusted-deploy -- /usr/local/bin/deploy
rp grants list --mine --json
rp grants revoke <id>        # owner only
rp vault lock                # owner only
rp doctor --json             # redacted diagnostics
```

**Secret references.** `rp://vault/item/field` strings are identifiers, never values. Config files that agents can see contain references only.

**What does not exist.** No default `rp read`, no `--show-secrets`, no environment-wide session token. `rp reveal` is an optional owner command for a dedicated interactive terminal, with fresh verification, no machine-readable plaintext output and no MCP exposure.

**`rp run` is a compatibility mode for the owner.** It is a CLI command for a trusted terminal. It is not exposed through MCP or the SDK. The child process receives plaintext and can leak it through its environment, logs and crash reports. So:

- It runs owner-approved profiles only: a measured executable with fixed, sanitised arguments and environment.
- It spawns directly with no shell expansion, minimal inherited file descriptors and no debug dumps where the OS allows, and it cleans up on exit.
- It is never used for agent-generated shell.
- Masking of standard output is supplemental. It is not a guarantee.
- Prefer a connector call, OAuth delegation or the SSH signer.

**Output contract.**

```text
{ version, request_id, status, error_code?, result?, receipt_id?, expires_at? }
```

| Status | Exit code |
| --- | --- |
| `ok` | 0 |
| `approval_required` | 10 |
| `denied` | 11 |
| `unavailable` (locked or unreachable) | 12 |
| `expired` | 13 |
| `invalid_request` | 14 |
| transport failure | 15 |

- No secret appears in an error.
- `--non-interactive` never opens a surprise prompt and never hangs. It returns a structured approval status.
- Every wait is bounded. A denial is never retried automatically.
- Mutating calls are idempotent only where the upstream connector can guarantee it. Otherwise an ambiguous outcome goes to the owner.
- JSON everywhere, stable exit codes, and a short Markdown guide written for agents.

## 7. The daemon and local IPC

- A background process holds unlocked keys in memory, as `ssh-agent` does. The desktop app's OS prompt unlocks it for the owner. A machine token unlocks the workload broker.
- **macOS and Linux:** a Unix domain socket in a private per-user runtime directory, mode 0600, with peer UID and PID validation.
- **Windows:** a named pipe with an explicit DACL and impersonation and peer checks.
- No TCP on localhost by default. Messages are framed and versioned, with a maximum length, a replay nonce and timeouts. Agents pair mutually.
- The desktop UI endpoint and the agent endpoint have different permission scopes.
- For arbitrary agents running as the same user, use a dedicated OS user or sandbox and a separate socket. Peer PID and code signature alone are not reliable containment.
- The daemon does not evaluate arbitrary shell or plugin code.
- The SSH agent speaks the standard protocol on a constrained endpoint. No agent forwarding by default. Use host constraints where OpenSSH session binding is available, and do not pretend a bare signing request proves the target.

## 8. MCP and SDK

The MCP server is a facade over the same broker. Every access check runs on the broker side. Agents get typed actions and nothing more general.

| Tool | Purpose |
| --- | --- |
| `list_services` | Aliases this principal has been granted. Never secret values |
| `auth_request` | Ask for a grant, naming the service, operation, target and reason |
| `auth_status` | Poll a pending request |
| `service_call` | Run a typed connector action |
| `browser_login` | Ask the trusted browser broker to sign in to a site |
| `cancel_request` | Withdraw a pending request |
| `receipt_get` | Fetch a redacted audit receipt |
| `ssh_sign` | Optional, for vetted clients only |

- There is no `vault.search`, `get_password`, `get_totp`, `export_key`, `read_clipboard` or bulk data tool.
- There is no generic HTTP tool and no process-execution tool. Version 1 of this pack exposed both, and both were removed after review as unnecessary attack surface.
- Tool annotations describe. They are not policy.
- Local transport is stdio over the daemon. A remote MCP endpoint on Workers is a relay only: it authenticates a scoped principal, carries the request to the owner's device or workload broker, and returns the result. It holds no key.
- Never log a tool payload that contains a sensitive response.
- Return allow-listed response fields. Service responses are untrusted and may contain secrets or prompt injections.
- Suppress token-bearing headers and cookies, redact known sensitive structures, and fail closed on an unknown schema for a sensitive connector. For arbitrary response bodies, make no claim of guaranteed redaction.
- Harness hooks may route commands through the broker and detect leaks. Hooks are not enforcement. Enforce the network and process boundary independently.

**When a service has no typed connector.** The owner defines a custom connector action in a trusted UI: one fixed host, one method, one path template and a response allow-list. The owner approves that action separately, and it then runs through `service_call` like any other. An agent never composes a URL.

`schemas/mcp-tools.json` holds the tool definitions.

**First integrations.** CodeRight and Prana, through a shared auth client crate and an optional stdio MCP wrapper, with task ID, repository ID, declared operation and receipt in their logs and no ingestion of values into memory. Any MCP-capable desktop agent can use the same server. The README says what each of these names refers to.

## 9. Connector execution

```text
agent -> capability check -> validate service template and params
      -> broker reads one item field in memory
      -> connector opens TLS to the pinned, approved origin
      -> inject header or token -> send -> filter response
      -> audit receipt -> agent
```

Defences against request forgery and credential forwarding:

- Canonical HTTPS URLs only. Reject userinfo, fragments and ambiguous encodings.
- Enforce the method, path and query schema.
- Check DNS resolution and block private, link-local and loopback addresses unless a connector is explicitly isolated. Handle DNS rebinding.
- Do not follow redirects by default. If a connector supports them, revalidate the destination and strip credentials.
- No arbitrary proxy override, no credentials in URLs, normal certificate verification always.
- Bounded request and response sizes, timeouts, retries only for safe idempotent calls.
- Restrict the agent sandbox's egress to permitted connector endpoints and deny it direct access to the secret-bearing process.
- No transparent interception with a root certificate by default. A per-process isolated proxy is optional, after separate review.
- Prefer short-lived OAuth tokens or service-native workload identity to static API keys. Rotate upstream when anything leaks.

## 10. Browser login and passkeys

What the owner sees: a trusted RightPass dialog with the real origin, the requesting agent, the account alias, the operation and the grant duration. The owner verifies with the OS. RightPass fills into the approved browser context and returns only "signed in". It never posts a password or code into a chat.

The limit to state plainly: an ordinary browser-automation agent with DOM, debugger, screenshot, script or cookie access can observe the login and the session. So:

- Use a trusted browser broker with an isolated profile and process.
- Disable the agent's raw DOM and network access during the fill. No remote debugging and no screenshots at that moment.
- Clear the fields if sign-in fails.
- Keep session cookies in the broker and expose constrained actions. Do not move cookies to an untrusted host.
- A cooperative pause by the agent is not a security boundary.
- If the harness cannot provide isolation, require an owner handoff and label the session as visible to the agent. Do not claim the secret was invisible.

Passkeys use the OS ceremony with real user verification and a relying-party-bound assertion. Never return the raw key and never fabricate user presence. For unattended API access use OAuth or a service account.

A one-time code stored in the same vault is convenient. It is not an independent second factor against vault compromise. High-risk accounts keep a separate hardware key.

## 11. One approval flow

1. The owner pairs the agent once in a trusted UI. The principal gets its own key pair.
2. The agent sends a request naming the operation, the service alias, the exact target, the task and a reason.
3. The policy engine decides. An existing grant runs the request. No grant means approval is required. A forbidden operation is denied.
4. The relay carries the encrypted, authenticated request to the owner's devices. It can route. It cannot approve.
5. A native app shows the agent, the operation, the target, the item alias and the duration. The owner approves with OS verification, and the approval is bound to the request hash, the expiry and a one-time nonce.
6. The owner's device issues a grant with scope, expiry and a use budget. The grant is a capability. It contains no key.
7. The owner-controlled broker reads the one field it needs, calls the API, fills the form or signs, and returns the result with a receipt.
8. The request and each use land in the owner's audit log.

**No personal key leaves the owner's devices.** No vault key and no item key is wrapped to a remote agent, a remote broker or an extension in someone else's browser. A key that has been handed over cannot be taken back, so an expiry on such a grant would be a promise the design could not keep. A remote agent gets an execution capability and a result.

Approval is not a generic unlock. Lock or revocation cancels queued requests. The web vault can show status and revoke, and cannot approve in the first release.

## 12. Headless workloads

- A trusted `rp-broker` on the owner's server, or under a separate OS service account, receives a vault subset encrypted to the machine's public key during owner provisioning.
- The agent-vault key and the machine's device key are distinct from the personal account. Keep the machine key in a TPM, an OS secret store or an external secret manager. No plaintext key in an environment variable or a repository.
- If the machine has no hardware protection, document the host trust and the limits of the encryption.
- There is no fictitious biometric prompt for routine pre-authorised actions. The owner's authorisation at enrollment and the bounded policy are the basis.
- A Cloudflare Worker that injects a plaintext service secret becomes a separate trusted secret processor. That needs explicit opt-in and its own machine credentials, and it is never the same Worker or account as the sync authority. Prefer the owner's local or VPS broker for the first release.

## 13. Vendor-hosted agents such as Instinct and Grok Bot

The route in depends on what each vendor allows. The source packs describe both agents as running on their vendors' infrastructure. 1Password's guide for Grok Bot also asks for the 1Password app on the same device as the Grok Bot app, so confirm where each agent's browser really runs.

| Route | Works with | What the agent's side receives | What it needs |
| --- | --- | --- | --- |
| Remote MCP relay to the owner's broker | Any agent that accepts custom MCP connectors | Results of typed actions. Never a key or a credential | Nothing from the vendor. An owner device or home broker online |
| Owner-run browser broker (milestone M4) | Agents that can hand a sign-in step to an external session | "Signed in", then constrained actions | An isolated browser on the owner's hardware |
| CLI with a machine token | Coding agents and self-hosted agents with a shell | Typed calls through the workload broker | Permission to install software on the agent's machine |
| Dedicated agent vault on an enrolled machine | Self-hosted agents, and a vendor runtime only if it is enrolled as a machine identity | Credentials the owner has deliberately moved out of the personal boundary | Owner provisioning. Low-risk logins only |
| Vendor connector partnership: our extension in the vendor's hosted browser | Instinct, Grok Bot and others, if their programmes allow | Fills from a dedicated agent vault only. Personal-vault items are never sent | An agreement with each vendor |

How the benchmark works, summarised from 1Password's agent security page as read on 2026-12-04. Read the page itself before relying on any detail:

- The owner connects through the agent's app with OAuth.
- Each new request opens the owner's 1Password app, which must be unlocked. The owner picks the exact items. An agent cannot approve its own request.
- Decryption happens in a confidential computing enclave. Only approved items leave it, encrypted to the 1Password extension in the agent developer's hosted browser, and the extension fills the site.
- Approved items can be reused for a limited time without a new prompt.
- Scope is Login items, including one-time codes, in the Personal or Private vault. Passkeys are not mentioned.
- 1Password states the limits: once a form is submitted the website controls the values, and what the agent does after a fill depends on the developer.

The difference to decide on: 1Password sends approved personal items to an extension in the vendor's hosted browser. This design does not. A personal credential never leaves owner-controlled devices, so a vendor-hosted browser can fill only from a dedicated agent vault. The cost is convenience. To let a vendor-hosted agent sign in to a personal account, the owner either moves that login into an agent vault, accepting that it has left the personal boundary, or does the sign-in step on their own hardware. That is decision D10 in `06_Decisions_and_Risks.md`.

1Password publishes connection guides for [Grok Bot](https://support.1password.com/1password-grok-bot/) and [Instinct](https://support.1password.com/1password-instinct/). The source packs found no public documentation that either agent accepts custom connectors from other password managers. Confirm with Instinct and with SpaceXSI before promising either integration (work order G0-10). SpaceXSI is the SpaceX division that makes Grok Bot. It was named SpaceXAI until October 2026, so confirm the contracting legal entity too.

## 14. One credential authority for the suite

RightPass is the shared credential authority for CodeRight, Prana and the rest of the suite. No app in the suite keeps its own secret store or its own approval flow.

- Each app integrates through the shared auth client crate or the MCP wrapper, as a paired principal with its own grants.
- Where one app runs several agents with different boundaries, as Prana's specialists do, each agent is its own principal with its own grants.
- Memory and graph layers never ingest a secret-bearing payload. That covers Membrane, GraphRight and any persistent agent memory. They receive opaque `rp://` references and sanitised receipts only.
- Ingestion schemas enforce this with an allow-list of fields. It is not left to each caller's care.
- Tests plant canary secrets and assert that none reaches memory, graph, logs or model context. `08_Deterministic_Gates.md` lists the checks.
- Receipts carry the app, the principal and the task ID, so one audit trail covers the suite.

## 15. Audit and incident response

- An event records: principal, operation, opaque resource ID, target alias or encrypted details, timestamp, decision, policy version, request and receipt IDs, approval actor, expiry and a safe outcome category.
- An event never records a raw secret, headers, a command environment, a body, a one-time code or a passkey key.
- The log is encrypted locally, with signed, hash-linked events. Default retention is 90 days. Export is for the owner only.
- It is tamper-evident within verified checkpoints. It is not tamper-proof against full host compromise.
- The owner's kill switch revokes agent grants, halts the workload broker and invalidates sessions. Rotate upstream tokens as needed.
- Revoking a device and revoking a service credential are separate acts.
- Tests plant secret canaries and assert that none appears in logs, IPC metadata, MCP responses or model context.

## 16. What remains whatever the design

- A signed-in agent can do anything the session allows.
- A submitted password belongs to the website.
- A hostile page can steer an agent that is already logged in.
- Same-user malware on the owner's machine is outside what the broker can contain.

Keep bank, payment and health logins out of agent reach by default.

## References

- 1Password: [agents](https://1password.com/blog/1password-for-ai-agents); [agent security](https://support.1password.com/1password-for-agents-security/); [where MCP fits](https://1password.com/blog/where-mcp-fits-and-where-it-doesnt).
- Bitwarden: [Agent Access SDK](https://bitwarden.com/blog/introducing-agent-access-sdk/).
- Infisical: [machine identities](https://github.com/Infisical/infisical/blob/main/docs/documentation/platform/identities/machine-identities.mdx); [Agent Vault proxy protocol](https://github.com/infisical/agent-vault/blob/main/docs/agents/protocol.mdx).
- OpenBao: [leases](https://github.com/openbao/openbao/blob/main/website/content/docs/concepts/lease.mdx).
- Agents: [Grok Bot launch](https://x.ai/news/introducing-grok-bot); [Instinct overview](https://builtin.com/articles/instinct-ai).

These patterns are adapted. None is a claim of a compatible endpoint.
