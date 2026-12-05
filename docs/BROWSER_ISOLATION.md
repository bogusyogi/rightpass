# Browser isolation for agents (W4-07)

What RightPass protects when an agent works in a browser, what it does not, and what the owner must set up. It is written to be read literally: where a protection depends on the owner's setup, it says so.

## The rule

**An agent signs in through the engine, never through the browser extension.** An agent that needs a service uses `vault.agent.call` with a connector: the engine holds the credential, makes the request itself, and returns a result. The secret never reaches the agent, its process, its DOM or its cookie jar. The extension is for the owner, in the owner's browser profile, on the owner's gesture. It is never a route for an agent.

`vault.agent.browser_login` (a sign-in step handed to a trusted browser broker) is **not built**: the agent module answers `{status: "unavailable"}`. It fails closed: no browser login happens for an agent, and nothing is faked. When it is built it needs an isolated browser profile and process owned by the broker (see "What isolation needs"); until then the only honest options for a login an agent cannot do through a connector are an owner handoff, labelled as visible to the agent, or an API or service-account credential in a connector.

## What the extension does while an agent session is active

The engine tells the extension (through the native messaging host) whether an agent session is active. While one is, the extension in that profile refuses every list, fill, reveal, capture and save, drops any pending captured login, and shows a lock banner and a toolbar badge. If it cannot get an answer it refuses the same way. See `extension/README.md` for the protocol and the state machine, and `crates/engine/src/browser.rs` for what counts as a session.

What is protected by this:

* The owner's RightPass extension will not hand a stored credential to a page, or keep a newly typed one, while an agent that RightPass can see is connected. An agent that takes over the owner's own browser (through its tabs, remote debugging, or an automation extension) does not get a fill from RightPass, and cannot use the extension as a way to a saved login.
* No stored secret is persisted by the extension, in any state.

What is **not** protected by this:

* **The engine can only see agents that connect to RightPass.** An automation harness that drives a browser and never talks to the engine is invisible to it. The extension in a profile that such a harness drives is not locked. This is why a separate profile (below) is required, not optional.
* **DOM.** An agent with DOM, script, debugger or screenshot access to a page sees everything on it: what the owner typed, what any filler put in, what the page shows after sign-in.
* **Cookies and sessions.** An agent with cookie or storage access to a profile has the sessions of every site signed in to in that profile. Signing in to a site in a profile an agent can drive hands the agent that session, whoever typed the password.
* **Autofill that is not RightPass.** The browser's own password manager, its autofill, its sync, a passkey provider, and any other extension fill pages without asking RightPass. Lockdown does not reach them.
* **A race at the edge.** The check is a point in time. The extension asks again after the host answers, and drops the secret if the set of sessions changed, but a session that starts after delivery can read the page that was filled.
* **The banner.** The page can remove it. Refusal does not depend on it.

## What isolation needs

For an agent that drives a browser, the owner provides a browser that the agent can drive and the owner's secrets cannot reach:

1. **A separate browser profile at least, a separate OS user or a separate machine or container better.** A fresh `--user-data-dir` for the agent, never the owner's daily profile. The agent's profile and the owner's share no cookies, storage, extensions, saved passwords or sync account.
2. **The RightPass extension is not installed in the agent's profile**, and the agent's harness is given no way to install it. (Where it is installed, lockdown is a second line, not the first.)
3. **No password manager, autofill, passkey provider or browser sync in the agent's profile.** Turn them off in the profile's policy, not just its settings, where the browser allows it.
4. **The agent's debugging or automation channel reaches the agent's browser only.** Remote debugging on the owner's browser is never enabled. A debugging port is bound to loopback of the agent's own user or container and is not reachable by the owner's profile.
5. **Credentials the agent needs go through connectors in the engine** (`vault.agent.call`), scoped, approved and receipted, or are agent-vault items the owner has chosen to give up. Personal-vault items are never copied into the agent's profile.
6. **Fail closed without isolation.** If the harness cannot give 1 to 4, there is no browser login for the agent. The owner does the sign-in step themselves and the session is labelled as visible to the agent, or the task waits.

None of this is checked by RightPass today. The engine cannot see how a harness launched a browser. The lockdown is a safety net for the owner's profile, not an isolation proof for the agent's.

## The decision to review

The engine counts every agent connection that has completed `vault.agent.hello`, and every `vault.agent.browser_login` call (for 15 minutes), because it cannot tell which agents drive a browser. The consequence: while an agent (for example an MCP client) holds a connection, the owner's extension is locked, whether or not that agent touches a browser. The narrower rule, counting only `browser_login` leases, would leave a locked-out owner alone, and would leave the extension open while a browser-driving agent that never called `browser_login` works. The wider rule is built because the first failure is a nuisance and the second is a leak. Revisit it when the broker (W4-07 proper) exists and a browser session has an identity.

## Where things are

* Engine: `crates/engine/src/browser.rs` (session tracking and the `vault.browser.lockdown` endpoint, on its own local service), constants in `crates/protocol/src/lib.rs` (`BROWSER_*`).
* Extension: `extension/` (`lockdown.ts` the state machine, `background.ts` the checks).
* Host: `rightkit-vault-native-host` 0.1.1 answers `lockdown` from the upstream its manifests name (see `extension/README.md`); any failure reads as locked.
