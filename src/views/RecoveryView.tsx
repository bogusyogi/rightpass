import { useCallback, useEffect, useState } from "react";
import { Button, Checkbox, ConfirmDialog, DescriptionList, Field, FormStack, Input, Notice, SectionTitle } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { EngineError } from "../lib/engine";
import { recovery, type BackupWritten, type EmergencyKit, type IssuedCode, type RecoveryStatus } from "../lib/recovery";
import { useTimedSecret } from "../lib/reveal";
import { useVaultGuard } from "../lib/session";
import RestoreForm from "./RestoreForm";

const T = COPY.recovery;

const stamp = (unix: number) => new Date(unix * 1000).toLocaleString();
const codeText = (status: RecoveryStatus): string => (T.codes as Record<string, string>)[status.code] ?? status.code;
const stateText = (status: RecoveryStatus): string => (T.states as Record<string, string>)[status.state] ?? status.state;
const reasonText = (reason: string): string => (T.reasons as Record<string, string>)[reason] ?? reason;

/** The refusals of the recovery calls that have wording of their own. */
function refusalText(e: unknown): string {
  if (e instanceof EngineError && e.code === "offline") return T.offline;
  if (e instanceof EngineError && e.code === "recovery_server_newer") return T.serverNewer;
  if (e instanceof EngineError && e.code === "not_configured") return T.needServer;
  return e instanceof Error && e.message ? e.message : T.failed;
}

/**
 * The recovery view: the access recovery code, the Emergency Kit, the encrypted backup and the restore. The engine holds
 * every key and makes every check. A code or a Secret Key is in this window's state only while it is shown, and is
 * gone when the person confirms, when the timer ends, when the window is hidden and when the view unmounts.
 */
export default function RecoveryView() {
  return (
    <div className="h-full overflow-y-auto p-6" data-testid="recovery-view">
      <div className="mx-auto flex max-w-3xl flex-col gap-4">
        <Code />
        <Kit />
        <Backup />
        <SectionTitle>{T.restoreTitle}</SectionTitle>
        <RestoreForm />
      </div>
    </div>
  );
}

function Code() {
  const guard = useVaultGuard();
  const [status, setStatus] = useState<RecoveryStatus | undefined>();
  const [issued, setIssued] = useState<IssuedCode | undefined>();
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    const next = await guard(() => recovery.status(), (m) => setNotice(m || T.failed));
    if (next) setStatus(next);
  }, [guard]);
  useEffect(() => { void load(); }, [load]);

  const issue = async (rotate: boolean) => {
    setBusy(true); setNotice(""); setConfirm(false);
    let refused = "";
    const done = await guard(
      async () => {
        try {
          return await (rotate ? recovery.rotate() : recovery.setup());
        } catch (e) {
          refused = refusalText(e);
          throw e;
        }
      },
      () => setNotice(refused || T.failed),
    );
    setBusy(false);
    if (done) setIssued(done);
    // A refused or lost call changes the status too (`unconfirmed`), so it is read again either way.
    await load();
  };

  const rows = status ? [
    { label: T.generation, value: String(status.generation) },
    { label: T.confirmedAt, value: status.registered_at ? stamp(status.registered_at) : <span className="rp-muted">{T.never}</span> },
  ] : [];
  const ready = status?.configured === true && status.token_present;

  if (issued) {
    return (
      <>
        <SectionTitle>{T.shownTitle}</SectionTitle>
        <section className="rp-panel flex flex-col gap-3 p-5" data-testid="recovery-issued">
          <p className="rp-muted m-0 text-sm">{T.shownBody}</p>
          <div className="rp-mono break-all text-lg" data-testid="recovery-code">{issued.code}</div>
          {issued.state_saved ? null : <Notice tone="warn" data-testid="recovery-not-saved">{T.notSaved}</Notice>}
          <div><Button variant="primary" data-testid="recovery-written" onClick={() => setIssued(undefined)}>{T.shownDone}</Button></div>
        </section>
      </>
    );
  }

  return (
    <>
      <SectionTitle>{T.codeTitle}</SectionTitle>
      <section className="rp-panel flex flex-col gap-4 p-5" data-testid="recovery-status" data-code={status?.code} aria-label={T.codeTitle}>
        <p className="rp-muted m-0 text-sm">{T.codeIntro}</p>
        {notice ? <Notice tone="bad" data-testid="recovery-notice">{notice}</Notice> : null}
        {status ? (
          <>
            <header className="flex items-center gap-3">
              <span className="rp-tag" data-tone={status.state === "stale" ? "bad" : status.state === "active" ? undefined : "idle"} data-testid="recovery-state">{stateText(status)}</span>
              <div className="min-w-0 flex-1" role="status" aria-live="polite" data-testid="recovery-code-text">{codeText(status)}</div>
            </header>
            {status.state === "stale" ? status.reasons.map((r) => <Notice key={r} tone="warn" data-testid="recovery-reason">{reasonText(r)}</Notice>) : null}
            {rows.length ? <DescriptionList dense items={rows} /> : null}
            {ready ? null : <Notice tone="info" data-testid="recovery-need-server">{T.needServer}</Notice>}
            <div className="flex gap-2">
              {status.state === "not_set" ? (
                <Button variant="primary" data-testid="recovery-setup" disabled={busy || !ready} onClick={() => void issue(false)}>{busy ? T.working : T.setup}</Button>
              ) : (
                <Button variant={status.state === "stale" ? "primary" : "secondary"} data-testid="recovery-rotate" disabled={busy || !ready} onClick={() => setConfirm(true)}>{busy ? T.working : T.rotate}</Button>
              )}
            </div>
          </>
        ) : null}
      </section>
      {confirm ? <ConfirmDialog title={T.rotateTitle} description={T.rotateBody} confirmLabel={T.confirm} cancelLabel={T.cancel} onConfirm={() => void issue(true)} onCancel={() => setConfirm(false)} /> : null}
    </>
  );
}

function Kit() {
  const guard = useVaultGuard();
  const { value, secondsLeft, show, hide } = useTimedSecret();
  const [kit, setKit] = useState<EmergencyKit | undefined>();
  const [notice, setNotice] = useState("");
  const revealed = value !== undefined;

  useEffect(() => {
    let live = true;
    void guard(() => recovery.kit(false), setNotice).then((next) => { if (live && next) setKit(next); });
    return () => { live = false; };
  }, [guard]);

  const toggle = () => {
    setNotice("");
    if (revealed) { hide(); return; }
    void guard(() => show(async () => (await recovery.kit(true)).secret_key ?? ""), setNotice);
  };

  return (
    <>
      <SectionTitle>{T.kitTitle}</SectionTitle>
      <section className="rp-panel flex flex-col gap-3 p-5" data-testid="recovery-kit" aria-label={T.kitTitle}>
        <p className="rp-muted m-0 text-sm">{T.kitBody}</p>
        {notice ? <Notice tone="bad" data-testid="kit-notice">{notice}</Notice> : null}
        {kit ? (
          <>
            <div><div className="rp-muted text-xs">{T.kitAccount}</div><div className="rp-mono break-all" data-testid="kit-account">{kit.account}</div></div>
            <div><div className="rp-muted text-xs">{T.kitGeneration}</div><div className="rp-mono" data-testid="kit-generation">{kit.generation}</div></div>
            {kit.has_secret_key ? (
              <div className="flex items-center gap-3">
                <div className="min-w-0 flex-1">
                  <div className="rp-muted text-xs">{T.kitSecretKey}</div>
                  <div className="rp-mono break-all" data-testid="kit-secret-key" data-state={revealed ? "revealed" : "hidden"}>{revealed ? value : T.kitHidden}</div>
                  {revealed ? <div className="rp-faint text-xs" data-testid="kit-timer">{T.kitHidesIn} {secondsLeft}{T.seconds}</div> : null}
                </div>
                <Button variant="ghost" size="sm" data-testid="kit-reveal" aria-pressed={revealed} onClick={toggle}>{revealed ? T.kitHide : T.kitReveal}</Button>
              </div>
            ) : <Notice tone="info" data-testid="kit-missing">{T.kitMissing}</Notice>}
          </>
        ) : null}
      </section>
    </>
  );
}

function Backup() {
  const guard = useVaultGuard();
  const [path, setPath] = useState("");
  const [overwrite, setOverwrite] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [written, setWritten] = useState<BackupWritten | undefined>();

  const run = async () => {
    setBusy(true); setNotice(""); setWritten(undefined);
    let refused = "";
    const done = await guard(
      async () => {
        try {
          return await recovery.exportBackup(path.trim(), overwrite);
        } catch (e) {
          refused = e instanceof EngineError && e.code === "exists" ? T.backupExists : e instanceof Error ? e.message : "";
          throw e;
        }
      },
      () => setNotice(refused || T.failed),
    );
    setBusy(false);
    if (done) setWritten(done);
  };

  return (
    <>
      <SectionTitle>{T.backupTitle}</SectionTitle>
      <section className="rp-panel flex flex-col gap-4 p-5" data-testid="recovery-backup" aria-label={T.backupTitle}>
        <p className="rp-muted m-0 text-sm">{T.backupBody}</p>
        {notice ? <Notice tone="bad" data-testid="backup-notice">{notice}</Notice> : null}
        {written ? <Notice tone="info" data-testid="backup-done">{T.backupDone} {T.backupBytes(written.bytes)}</Notice> : null}
        <FormStack>
          <Field label={T.backupPath} note={T.backupPathNote}>{(f) => (<Input {...f} data-testid="backup-path" className="rp-mono" autoComplete="off" spellCheck={false} value={path} onChange={(e) => setPath(e.target.value)} />)}</Field>
          <Checkbox label={T.backupOverwrite} checked={overwrite} onChange={setOverwrite} />
        </FormStack>
        <div><Button variant="primary" data-testid="backup-export" disabled={busy || path.trim() === ""} onClick={() => void run()}>{T.backupExport}</Button></div>
      </section>
    </>
  );
}
