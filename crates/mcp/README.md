# rp-mcp

The RightPass MCP server for coding agents. An agent can use a credential through it; it can never read one. `rp-mcp` is
a thin client of the engine's agent endpoint (app label `rp-agent`, the nine `vault.agent.*` agent methods only). The
engine runs the connector gateway, holds the keys and the approval queue, and answers with redacted results.

```
rp-mcp --principal <id> [--harness <name>]
```

`<id>` is the principal id shown when the owner pairs the agent in the RightPass window (Agents). It is a claim: the
engine accepts it only if that principal is paired, active and its OS peer matches the pairing. Pair each agent to its
own OS user where possible, because the peer check names the program, not the agent running it.

`rp-mcp` must sit beside `rightpass-engine` (the OS identifies that executable before any byte is sent) and must carry
the RightPass signing identity. It reads no environment variables.

On a workload machine the host is the workload broker instead: `rp-mcp --principal <id> --broker <state-dir>`, where
`<state-dir>` is the `--state-dir` of `rp-broker run` and `rp-broker` sits beside `rp-mcp`. See `docs/WORKLOAD_BROKER.md`.

## Claude Code

```json
{
  "mcpServers": {
    "rightpass": {
      "command": "C:\\Program Files\\RightPass\\rp-mcp.exe",
      "args": ["--principal", "<id>", "--harness", "claude-code"]
    }
  }
}
```

Or: `claude mcp add rightpass -- "C:\Program Files\RightPass\rp-mcp.exe" --principal <id> --harness claude-code`

## Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.rightpass]
command = "C:\\Program Files\\RightPass\\rp-mcp.exe"
args = ["--principal", "<id>", "--harness", "codex"]
```

On macOS use the path of the installed binary (inside the app bundle's `Contents/MacOS`).
