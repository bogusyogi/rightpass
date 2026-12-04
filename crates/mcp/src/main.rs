//! `rp-mcp`: the RightPass MCP server for coding agents (Claude Code, Codex). A thin client of the engine's agent
//! endpoint.
//!
//!   rp-mcp --principal <id> [--harness <name>]
//!
//! It serves typed tools over stdio (stdout carries only the MCP protocol). It holds no credential and has no way to
//! read one: every tool is one engine call on the agent endpoint, `hello` label `rp-agent`, which may call the nine
//! agent methods and nothing else. The principal is a claim; the engine binds it to this executable's OS identity and
//! to the owner's pairing, or refuses. The environment is never read.
use std::process::ExitCode;

use rightkit_daemon::HostExpectation;
use rightkit_vault_mcp::{
    serve_stdio, AgentServerConfig, DaemonEngine, EngineOptions, SessionDeclaration,
};
use rightpass_protocol::{app_suite, ENGINE_NAME, VAULT_AGENT_APP, VAULT_SERVICE};
use std::sync::Arc;

const USAGE: &str = "usage: rp-mcp --principal <id> [--harness <name>]";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            // stderr only: stdout belongs to the MCP protocol.
            eprintln!("rp-mcp: {message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<(), &'static str> {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().ok())
        .collect::<Option<Vec<String>>>()
        .ok_or(USAGE)?;
    let declaration = SessionDeclaration::from_args(&args).map_err(|_| USAGE)?;
    let suite = app_suite().map_err(|_| "the RightPass suite could not be resolved")?;
    // The engine is the program installed beside `rp-mcp`. The OS must identify that executable before any byte is sent.
    let expect = HostExpectation::sibling_executable(engine_file())
        .map_err(|_| "the engine executable could not be located")?;
    let options = EngineOptions::new(VAULT_SERVICE, VAULT_AGENT_APP, expect).suite(suite);
    let engine = Arc::new(DaemonEngine::new(options));
    serve_stdio(AgentServerConfig::new(engine, declaration))
        .map_err(|_| "the MCP server stopped with an error")
}

fn engine_file() -> String {
    if cfg!(windows) {
        format!("{ENGINE_NAME}.exe")
    } else {
        ENGINE_NAME.to_string()
    }
}
