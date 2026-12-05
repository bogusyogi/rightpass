//! `rp-mcp`: the RightPass MCP server for coding agents (Claude Code, Codex). A thin client of the engine's agent
//! endpoint.
//!
//!   rp-mcp --principal <id> [--harness <name>] [--broker <state-dir>]
//!
//! It serves typed tools over stdio (stdout carries only the MCP protocol). It holds no credential and has no way to
//! read one: every tool is one engine call on the agent endpoint, `hello` label `rp-agent`, which may call the nine
//! agent methods and nothing else. The principal is a claim; the engine binds it to this executable's OS identity and
//! to the owner's pairing, or refuses. The environment is never read.
//!
//! On a workload machine (W4-08) the host is the workload broker instead of the desktop engine: `--broker` names the
//! broker's state directory (the `--state-dir` of `rp-broker run`), and the OS must identify the `rp-broker` installed
//! beside this program before any byte is sent. The broker serves the same agent methods; see `docs/WORKLOAD_BROKER.md`.
use std::path::PathBuf;
use std::process::ExitCode;

use rightkit_daemon::{HostExpectation, Suite};
use rightkit_vault_mcp::{
    serve_stdio, AgentServerConfig, DaemonEngine, EngineOptions, SessionDeclaration,
};
use rightpass_protocol::{app_suite, ENGINE_NAME, VAULT_AGENT_APP, VAULT_SERVICE};
use std::sync::Arc;

const USAGE: &str = "usage: rp-mcp --principal <id> [--harness <name>] [--broker <state-dir>]";
/// The workload broker's executable, installed beside this program on a workload machine.
const BROKER_NAME: &str = "rp-broker";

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
    let mut args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().ok())
        .collect::<Option<Vec<String>>>()
        .ok_or(USAGE)?;
    let broker = take_flag(&mut args, "--broker")?;
    let declaration = SessionDeclaration::from_args(&args).map_err(|_| USAGE)?;
    // The host is the program installed beside `rp-mcp`: the desktop engine, or on a workload machine the workload broker.
    // The OS must identify that executable before any byte is sent.
    let (suite, host_file) = match &broker {
        None => (
            app_suite().map_err(|_| "the RightPass suite could not be resolved")?,
            engine_file(),
        ),
        Some(state_dir) => (
            Suite::at(PathBuf::from(state_dir).join("suite"))
                .map_err(|_| "--broker must be the absolute state directory of rp-broker")?,
            broker_file(),
        ),
    };
    let expect = HostExpectation::sibling_executable(host_file)
        .map_err(|_| "the host executable could not be located")?;
    let options = EngineOptions::new(VAULT_SERVICE, VAULT_AGENT_APP, expect).suite(suite);
    let engine = Arc::new(DaemonEngine::new(options));
    serve_stdio(AgentServerConfig::new(engine, declaration))
        .map_err(|_| "the MCP server stopped with an error")
}

/// Removes `--name value` from `args` and returns the value. A name without a value is a usage error.
fn take_flag(args: &mut Vec<String>, name: &str) -> Result<Option<String>, &'static str> {
    let Some(at) = args.iter().position(|a| a == name) else {
        return Ok(None);
    };
    if at + 1 >= args.len() {
        return Err(USAGE);
    }
    let value = args.remove(at + 1);
    args.remove(at);
    Ok(Some(value))
}

fn broker_file() -> String {
    if cfg!(windows) {
        format!("{BROKER_NAME}.exe")
    } else {
        BROKER_NAME.to_string()
    }
}

fn engine_file() -> String {
    if cfg!(windows) {
        format!("{ENGINE_NAME}.exe")
    } else {
        ENGINE_NAME.to_string()
    }
}
