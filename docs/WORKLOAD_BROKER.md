# Workload broker (W4-08)

An unattended machine that runs agents (a build server, a scheduled job host, a bot) cannot ask the owner to approve every
call, and must not hold the owner's vault. The workload broker is the lane 3 of `docs/pack-v2/04_Agent_Access.md`: a small
program, `rp-broker`, that runs on that machine under a dedicated unprivileged operating system user, holds only a key
generated on that machine and the credentials the owner chose to share with it, and serves the same agent methods as the
desktop's local broker. An agent there can use a credential through a typed action and can never read it: `vault.agent.call`
runs the connector inside the broker, so the secret never leaves the process.

Nothing in this document has been built or run yet. The code is in `crates/workload-broker` (the broker and the shared
library) and `crates/engine/src/workload.rs` (the owner's side); the interface is in `src/views/WorkloadsPanel.tsx`.

## What is decided, and why

| Question | Decision | Why |
| --- | --- | --- |
| Is the machine a roster device? | No. A workload is a separate identity with its own credential. | Every roster device receives the account root key and the collection keys (`rightkit-vault-sync` key wraps, and the enrollment bundle seals the root key). `04_Agent_Access.md` section 11: "no personal key leaves the owner's devices". A workload that is revoked cannot give a key back, and a roster entry is permanent and visible to every device. The credential here is signed, expiring and revocable on its own terms. |
| What is reused from device pairing? | The `rk-pair/1` short-code ceremony (`ApproverSession`, `NewDeviceSession`) and the Ed25519 plus X25519 key pair type (`DeviceKeys`). | The ceremony authenticates keys and nothing else: it adds no roster entry and shares no key. The pairing account name is `rightpass-workload`, which no roster account can have, so a request made for one purpose is refused by the other. |
| Where does the workload's key come from? | `rp-broker enroll` generates it on the machine (two random 32-byte seeds). | It is never derived from the owner's vault, Secret Key or any roster key (`02_Architecture.md`: an agent vault's key never derives from the personal root). |
| What does the machine receive? | A signed credential and individual shares: single secrets the owner named, each sealed to the machine's own X25519 key. | The least that makes an agent useful. No vault key, no item key, no collection key. |
| How do the shares reach the machine? | In the enrollment package, carried by the owner, as the last of four pasted messages. Not through the sync worker and not as a new record type. | It adds no server surface, no network client, and no account token on the workload. Giving the machine the sync bearer token would let a compromised workload delete or roll back the owner's ciphertext. The worker's record store is not visible from this repository, so a client for it would be written blind. A later release can add a worker route; the package format does not change. |
| How are revocations delivered? | A signed list with a rising sequence number. The owner's desktop returns it; the broker reads it from a file (`rp-broker apply-revocations`) or from one HTTPS address the operator names (`--revocation-url`). | Same reasons. The list is signed, so the host that serves it is not trusted: it can withhold a newer list but cannot forge or roll one back. |
| What is the transport on the machine? | The `rightkit-daemon` local service: an owner-only socket or pipe, the peer's user checked on every accept, the peer's executable checked on every call. | It is the transport the desktop broker uses. See "The agent and the broker share a user" below for the consequence. |

### The agent and the broker share a user

`rightkit-daemon` accepts only connections from the same operating system user as the service. So the agents that talk to
the broker run as the broker's user, and the user boundary protects the machine's owner and every other user from the
workload, not the broker from its own agents. Between the two, the boundary is the process and the file system:

* the key file and the vault are readable by the broker only (Linux: a credential loaded for the broker's unit, and
  `InaccessiblePaths=` in the agent's unit; see below);
* on Linux, `kernel.yama.ptrace_scope` of 1 or higher (the default on most distributions) stops one process of a user
  reading another's memory, and `ProtectProc=invisible` hides it;
* the broker names the agent by the program the operating system sees on the connection (the credential's `executable`, and
  optionally `user`). Any process of the broker's user that can run that program is, for the broker, that agent. Run only
  the harnesses you mean to trust as that user.

A second user for the agents needs a peer-allowance in `rightkit-daemon` (an allowed uid or group on the socket). That is a
change to a published crate and is not made here.

## Threat model

| Asset | Threat | What stops it | What does not |
| --- | --- | --- | --- |
| The owner's vault keys | A compromised workload | They never leave the owner's devices. The machine holds none and no method wraps one to it. | Nothing to stop: there is nothing to steal. |
| A shared credential | An agent or prompt injection reads it | Agents have no read method. The connector runs in the broker, the response is allow-listed and redacted and searched for the secret before it leaves. | A shared credential sits decrypted in the broker's memory and in its vault file, under a key derived from the key file. Anything that can read the key file and the vault can read it. Rotate upstream credentials after a revoke. |
| A shared credential | A copy of the vault file or the package | The vault is sealed under a key derived from the workload's seed; the package holds ciphertext sealed to the workload's key. | The key file. Protect it (below). |
| The credential | Forgery or substitution on the way | Ed25519 signature checked against the owner key pinned at enrollment; each share's SHA-256 is inside the signed credential, so a blob that opens (anyone can seal to a public key) is still refused if it is not the owner's. | A package that is not delivered at all. |
| Enrollment | A person in the middle of the copy and paste | The six-digit short code is bound to the machine's keys and the owner's issuer id, with commit and reveal, so keys cannot be swapped without the codes differing. Three wrong codes end it. | Someone who can show the owner a matching code on a screen the owner trusts. |
| Revocation | A host serves an old list | The list's sequence number never goes down; the signature is checked. | A host that withholds the newer list: bounded by the offline grace, or by expiry when no online source is configured. |
| Time | A long-lived credential | At most 90 days, signed. It is the one bound no network failure removes. | A machine clock set far back. Check the clock on the machine (`chrony`, `w32time`). |
| Unattended use | An agent escalates | Only the standing grants the credential names run without an approval. Everything else answers `approval_required` and cannot be approved on the machine, which has no owner endpoint. | An authorised action can still do damage. |
| Process memory | Same-user malware or an administrator | Out of scope, as in `04_Agent_Access.md` section 16. | |
| The audit trail | Tampering by the workload | Receipts are written by the agent module into the sealed vault. | They are on the machine; copy them out if the machine is not trusted. |

## The credential

`rp-broker enroll` and the Workloads view exchange four messages (JSON, one line each) and the machine ends up with these
files under its state directory:

```text
<state>/workload.key        rightpass-workload-key/1 \n <sign seed hex> \n <enc seed hex>      owner-only (or --key-file)
<state>/issuer.json         the owner issuer's public keys, pinned by the short code
<state>/package.json        the enrollment package (its presence means enrolled)
<state>/revocations.json    {"verified_at", "document"}: the last revocation list that verified
<state>/vault/              the agent-only vault and the wrapped Secret Key
<state>/suite/              the local service endpoint
```

**Signed envelope** (`signed.rs`): `{"format", "body", "issuer_sign_key", "signature"}`. `body` is the JSON text of the
document, signed as written. The message is `Enc("rightpass-workload/signed/1", format, body)`, where `Enc` is 8-byte
big-endian length prefixes, and the signature is Ed25519 verified strictly. The signer key in the envelope is a claim: the
verifier compares it with the key it pinned.

**Credential body** (`rightpass-workload-credential/1`, `credential.rs`):

```text
id                    wl_ + 32 hex: the revocation id
label                 the owner's name for the machine
workload              the machine's device id (SHA-256 of both public keys, first 16 bytes), and its two public keys
issuer                the owner issuer's device id
issued_at, expires_at Unix seconds; at most 90 days apart
offline_grace_secs    at most 24 hours
principals[]          { name, harness, executable (absolute), user?,
                        aliases[]  { alias, connector, share, secret_field },
                        grants[]   { alias, operation, uses } }       at most 8 agents, 16 grants each
shares[]              { id, sealed_sha256 }                           at most 32
```

**Package** (`rightpass-workload-package/1`): `{format, credential, issuer_sign_key, issuer_enc_key, shares: [{id,
sealed}]}`. Each share is `ephemeral X25519 public key (32) | nonce (24) | XChaCha20-Poly1305 ciphertext`, with the key
`HKDF-SHA256(salt = SHA-256(aad), ikm = X25519(ephemeral, workload key))` and `aad = Enc("rightpass-workload/share/1",
credential id, share id, workload device id)`. The plaintext is `{"field", "value"}`.

**Revocation list** (`rightpass-workload-revocations/1`): `{issuer, seq, issued_at, revoked: [{id, at, until}]}`, signed.
`seq` only rises; a broker refuses a list below the one it holds.

**The owner's issuer key** is a random Ed25519 and X25519 pair in the operating system credential store of the desktop
(`com.orthiclabs.rightpass.workload`, account `issuer-keys`). It signs credentials and revocation lists and nothing else. If
it is lost, existing credentials still verify on the machines that pinned it and run until they expire, and no further
revocation can be signed for them.

## Enrolling a machine

1. On the machine, as the broker user: `rp-broker enroll --state-dir /var/lib/rp-workload --label "Build machine 01"`. It
   prints a request.
2. On the desktop: Agents, Workloads, Enroll a machine. Paste the request. Copy the reply into the machine.
3. The machine prints a reveal and six digits. Paste the reveal into the desktop. The desktop shows six digits. They must be
   identical. The owner types the machine's digits into the desktop, and the desktop's digits into the machine.
4. On the desktop, choose the agents (name, program path, optional user), for each the services (a name the agent sees, a
   connector, one of the owner's API credential items and its secret field) and the actions it may run on its own, how many
   days, and the offline grace. The desktop checks the digits first, then reads each chosen secret from the unlocked vault,
   seals it, signs the credential and shows the package.
5. Paste the package into the machine. It is checked against the owner the digits authenticated, the machine's own keys, every
   share's hash and every share's decryption, then written. The package last, so a half-finished enrollment leaves a machine
   that is not enrolled.
6. If the broker will use `--revocation-url`, publish the owner's current revocation list there (Workloads, Show the list).
   `rp-broker run --state-dir /var/lib/rp-workload` (the unit files below). It prints the principal id of each agent. Start the
   agent's MCP server with it: `rp-mcp --principal <id> --broker /var/lib/rp-workload`.

Enrolling an enrolled machine again means removing its state directory first. That makes new keys, so a new credential: this is
also how a credential is renewed.

## What the broker serves

The same nine agent methods as the desktop broker (`vault.agent.hello`, `services`, `call`, `request`, `request.status`,
`request.cancel`, `receipt`, `browser_login`, `ssh_sign`), from `rightkit-vault-agent` over an agent-only vault file. The window
methods (`approvals`, `decide`, `principals`, `pair`, `revoke`, `receipts`) are not served: no endpoint on the machine reaches
them. The broker uses them in its own process, with the owner's credential as the authority, to pair the agents the credential
names and to renew their standing grants.

A standing grant is the credential's `grants[]` entry: one typed action on one alias, for the action's whole path template.
The broker keeps it alive: before an agent call, at most every 30 seconds, it looks at the agent's grants and, for a service
that is missing one, files the request as that agent and approves it bound to the plan hash the agent module built. A renewal
lasts at most 6 hours and never past the credential's expiry; `uses` is the budget of each renewal. The agent module still
decides every call. A budget that runs out is refilled at the next renewal, up to 30 seconds later; calls in between answer
`approval_required`.

## Expiry, revocation and the owner being offline

On every agent call, before anything else, the broker decides (`gate.rs`):

| In this order | Answer to the agent |
| --- | --- |
| The credential is on the revocation list the broker holds | `status: denied`, `error_code: denied`, exit 11 |
| `now >= expires_at` | `status: expired`, `error_code: expired`, exit 13 |
| An online source is configured, it did not answer, and the last list that verified is older than `offline_grace_secs` | `status: unavailable`, `error_code: unavailable`, exit 12 |
| Otherwise | the call goes to the agent module |

On the first revoked or expired answer the broker also revokes every agent in its vault, deletes the shared credentials from it,
locks it, and removes the vault file, the wrapped Secret Key and the package (removed, not overwritten: a file system keeps no
promise about that). A revoked or expired credential is also refused at start, with the same removal, and the broker exits with
status 3: starting it again would not help.

**Online.** With `--revocation-url https://host/path`, the broker fetches the list on a call when its last attempt is at
least 5 seconds old (3 seconds at most per fetch, 256 KiB at most). With the host reachable a revocation therefore takes effect
within about 5 seconds of the owner publishing it. A list that does not verify, is for another owner, or has a lower `seq`
counts as the host not answering.

**Publish a list first.** With an online source the broker counts only a list it fetched and verified as proof that nothing is
revoked: a 404, a timeout and a bad signature all count as the host not answering. After enrolling, and before the offline
grace runs out, put the owner's current list at the address (Workloads, Show the list, even when it holds no entry).

**Offline.** When the host does not answer, the last list that verified is used for `offline_grace_secs` (the owner's choice,
one hour by default, a day at most). Past that the broker fails closed. A broker started with no list uses the time the owner
signed its credential as the time it last knew the list to be current.

**No online source.** With no `--revocation-url` there is no staleness rule: the operator applies lists with `rp-broker
apply-revocations` and the credential's expiry is the only bound. This is a choice the operator makes, and it is why credentials are short.

**The owner being offline** is not a state the broker has. It never talks to the owner's desktop:

* standing grants keep working until the credential expires, is revoked, or the revocation list goes stale as above;
* an operation with no standing grant answers `approval_required` and files a request that nothing on the machine can approve;
  it expires after 10 minutes (`request.status` then answers `expired`). An agent must not wait on it;
* nothing escalates: no grant is created except from the credential, no approval path exists on the machine, and a failed
  check never falls back to allowing;
* the owner revokes from the desktop while online. If the owner is offline when revocation is needed, nothing can be revoked
  until they are: this is why the credential is short and the grants are narrow.

Approvals for a workload delivered to the owner's phone or desktop are not built (they need a relay that carries a request and
a decision with the plan hash, and the web vault cannot approve in the first release). Until then every workload operation is
either a standing grant or a refusal.

## Setting up the isolated user

The state directory must be owned by the broker user, mode 0700 (the broker creates it that way). Run `enroll` as that user so
the key file belongs to it. A first-time operator can check what a machine is enrolled for, without reading any secret, with
`rp-broker status --state-dir <dir>`.

The unit files below are starting points. None has been run.

### Linux (systemd)

Create a system user with a home directory and no login (`systemd-sysusers`):

```text
# /usr/lib/sysusers.d/rp-workload.conf
u rp-workload - "RightPass workload broker" /var/lib/rp-workload /usr/sbin/nologin
```

`DynamicUser=yes` is not used. It would give the broker a user no other unit can have, and agents must run as the broker's
user to reach its socket (see "The agent and the broker share a user"). Use a static user and let the units share it.

```ini
# /etc/systemd/system/rp-broker.service
[Unit]
Description=RightPass workload broker
After=network-online.target
Wants=network-online.target

[Service]
User=rp-workload
Group=rp-workload
StateDirectory=rp-workload
StateDirectoryMode=0700
UMask=0077
# Optional and recommended: keep the key encrypted at rest, to this machine's TPM, and decrypted only for this unit:
#   systemd-creds encrypt --with-key=host+tpm2 /var/lib/rp-workload/workload.key /etc/rp-workload/workload.key.cred
#   then shred the plaintext key file.
# LoadCredentialEncrypted=workload.key:/etc/rp-workload/workload.key.cred
ExecStart=/usr/local/bin/rp-broker run --state-dir /var/lib/rp-workload --revocation-url https://revocations.example.com/rp/build-01.json
# add: --key-file %d/workload.key   when LoadCredentialEncrypted is used
Restart=on-failure
RestartSec=5
# Exit status 3 means the credential is revoked, expired or not this machine's: starting again cannot cure it.
RestartPreventExitStatus=3

NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/rp-workload
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
# Egress: the connectors' hosts and the revocation host only. Set IPAddressDeny=any and IPAddressAllow= their addresses, or
# filter on this user's uid in the host firewall (nftables: meta skuid "rp-workload").

[Install]
WantedBy=multi-user.target
```

An agent unit runs as the same user and is kept out of the broker's files:

```ini
# /etc/systemd/system/build-agent.service  (example)
[Service]
User=rp-workload
Group=rp-workload
ExecStart=/usr/local/bin/rp-mcp --principal ag_0123456789abcdef01234567 --broker /var/lib/rp-workload
InaccessiblePaths=/var/lib/rp-workload/workload.key /var/lib/rp-workload/package.json /var/lib/rp-workload/vault /var/lib/rp-workload/issuer.json /var/lib/rp-workload/revocations.json /run/credentials
ProtectProc=invisible
ProcSubset=pid
NoNewPrivileges=yes
PrivateTmp=yes
```

Check `sysctl kernel.yama.ptrace_scope` is 1 or higher. The program in the credential's `executable` is what the broker
expects on the connection (`/usr/local/bin/rp-mcp` here).

### macOS (launchd)

Create a standard, non-admin user for the broker (a role account with no password login, hidden from the login window), and a
state directory it owns, mode 0700. Run `rp-broker enroll` as that user (`sudo -u rpworkload ...`). Then a daemon:

```xml
<!-- /Library/LaunchDaemons/com.example.rp-broker.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.example.rp-broker</string>
  <key>UserName</key><string>rpworkload</string>
  <key>GroupName</key><string>rpworkload</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/rp-broker</string>
    <string>run</string>
    <string>--state-dir</string><string>/var/lib/rp-workload</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>Umask</key><integer>63</integer>
  <key>StandardErrorPath</key><string>/var/log/rp-broker.log</string>
</dict>
</plist>
```

macOS has no per-unit mount namespace for the agent, so the separation between the broker and its agents is the file mode of
the key file and the vault (0600, owned by the broker user) and the platform's process protections. The key is held in a file;
a Keychain-held key is not built.

### Windows

Create a local account for the broker (`rp-workload`, not an administrator, no password expiry), deny it interactive and Remote
Desktop logon and grant it "Log on as a service" in local security policy. Give it a state directory only it and SYSTEM can
open. Run `rp-broker enroll` as that account (for example `runas /user:rp-workload`). `rp-broker` does not speak the service
control protocol, so run it through a service wrapper (WinSW or NSSM) configured to start it as that account:

```xml
<!-- rp-broker.xml for WinSW -->
<service>
  <id>rp-broker</id>
  <name>RightPass workload broker</name>
  <executable>C:\Program Files\RightPass\rp-broker.exe</executable>
  <arguments>run --state-dir C:\ProgramData\rp-workload</arguments>
  <serviceaccount><username>.\rp-workload</username><allowservicelogon>true</allowservicelogon></serviceaccount>
  <onfailure action="restart" delay="5 sec"/>
</service>
```

Agents run as the same account (a scheduled task or a second service with that account). The state files are written with the
owner-only ACL of the creating account. A Windows-protected key (DPAPI or a TPM key) is not built.

## What is not built

* **A user for the agents distinct from the broker's.** Needs a peer allowance in `rightkit-daemon`.
* **Approvals for a workload from the owner's devices** (the relay), and anything that makes `approval_required` approvable.
* **Publishing the revocation list from the desktop.** The desktop returns the signed list; the owner puts it where the machine
  fetches it, or applies it on the machine. A worker route for it, and a client for that route, are not written.
* **Protecting the key with a TPM, DPAPI or the Keychain.** On Linux, `LoadCredentialEncrypted=` does it from outside; the broker
  reads a file.
* **A service-control-manager entry point** for Windows, and signal handling: the broker ends when it is stopped and holds nothing it must flush (every write is atomic).
* **Renewal without re-enrolling.** A credential is replaced by enrolling the machine again.
* **Rotating or revoking one share** without revoking the whole credential.
* **Browser login and SSH signing** on a workload (`browser_login` and `ssh_sign` answer `unavailable`, as on the desktop).
* **A crash report.** The broker installs no crash hook: a report could capture memory that holds a secret.
* **Tests that have run.** Unit tests exist for the credential, the signed envelope, the sealed share, the revocation list and the
  admission rule. Nothing has been compiled.
