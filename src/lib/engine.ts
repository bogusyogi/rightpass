// The one door from the webview to the engine. The Tauri side exposes a single `engine_call(cmd, input)` command;
// this module is the only place in the UI that names it, and it accepts only the commands listed here. There is no
// generic passthrough: a new call means a new entry in `EngineCommand` and a typed wrapper next to it.
import { invoke } from "./host";

export type EngineCommand =
  | "doctor"
  | "vault.status"
  | "vault.create"
  | "vault.unlock"
  | "vault.unlock_device"
  | "vault.enroll_device"
  | "vault.unenroll_device"
  | "vault.lock"
  | "vault.change_password"
  | "vault.collections"
  | "vault.collection.add"
  | "vault.list"
  | "vault.get"
  | "vault.matches"
  | "vault.reveal"
  | "vault.totp"
  | "vault.capture.take"
  | "vault.save"
  | "vault.delete"
  | "vault.generate"
  | "vault.conflicts"
  | "vault.resolve"
  | "vault.import.preview"
  | "vault.import.commit"
  | "vault.export.sealed"
  | "vault.import.sealed"
  | "vault.health.report"
  | "vault.health.breach_check"
  | "vault.sync.status"
  | "vault.sync.now"
  | "vault.sync.devices"
  | "vault.sync.pair_begin"
  | "vault.sync.pair_confirm"
  | "vault.sync.revoke"
  | "vault.sync.configure"
  | "vault.sync.set_token"
  | "vault.sync.join_begin"
  | "vault.sync.join_offer"
  | "vault.sync.join_confirm"
  | "vault.sync.join_countersign"
  | "vault.sync.join_finish"
  | "vault.recovery.kit"
  | "vault.recovery.status"
  | "vault.recovery.setup"
  | "vault.recovery.rotate"
  | "vault.backup.export"
  | "vault.backup.restore"
  | "vault.agent.approvals"
  | "vault.agent.decide"
  | "vault.agent.principals"
  | "vault.agent.pair"
  | "vault.agent.revoke"
  | "vault.agent.receipts"
  | "vault.workload.catalog"
  | "vault.workload.list"
  | "vault.workload.begin"
  | "vault.workload.reveal"
  | "vault.workload.issue"
  | "vault.workload.revoke"
  | "vault.workload.revocations";

/** An engine refusal. `code` is the engine's own (`locked`, `unlock_failed`, `secret_key_needed`, `invalid`, ...). The message is the engine's and never carries a secret or the request. */
export class EngineError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = "EngineError";
  }
}

/** The engine formats a refusal as `code: message`. */
function toEngineError(thrown: unknown): EngineError {
  if (thrown instanceof EngineError) return thrown;
  const text = thrown instanceof Error ? thrown.message : String(thrown);
  const code = /^([a-z_]+): /.exec(text)?.[1] ?? "engine";
  return new EngineError(code, text);
}

export const isLocked = (e: unknown): boolean => e instanceof EngineError && e.code === "locked";

/** Internal to the typed wrappers (`vault.ts`). Nothing is logged here: inputs and results may hold secrets. */
export async function engineCall<T>(cmd: EngineCommand, input: Record<string, unknown> = {}): Promise<T> {
  try {
    return await invoke<T>("engine_call", { cmd, input });
  } catch (e) {
    throw toEngineError(e);
  }
}

/** Engine health check behind the status footer. Returns the engine's reply as text. */
export async function engineDoctor(): Promise<string> {
  return JSON.stringify(await engineCall<unknown>("doctor"));
}
