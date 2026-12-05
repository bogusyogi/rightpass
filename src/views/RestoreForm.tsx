import { useState } from "react";
import { Button, Field, FormStack, Input, Notice } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { EngineError } from "../lib/engine";
import { recovery } from "../lib/recovery";

const T = COPY.recovery;

/** What the person sees for a refusal of a restore. The engine's own text is shown for anything else. */
function restoreMessage(e: unknown): string {
  if (e instanceof EngineError && e.code === "unlock_failed") return T.restoreWrong;
  if (e instanceof EngineError && e.code === "vault_exists") return T.restoreExists;
  return e instanceof Error && e.message ? e.message : T.failed;
}

/**
 * Restore a backup file into an empty vault slot. The engine opens the backup in memory with the password and Secret
 * Key first and writes nothing unless they open it. The password and Secret Key are dropped here as soon as the call
 * returns, whatever it answers.
 */
export default function RestoreForm({ onRestored }: { onRestored?: () => void }) {
  const [path, setPath] = useState("");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [done, setDone] = useState(false);

  const run = async () => {
    setBusy(true); setNotice(""); setDone(false);
    try {
      await recovery.restoreBackup(path.trim(), password, secretKey.trim());
      setDone(true); setPath("");
      onRestored?.();
    } catch (e) {
      setNotice(restoreMessage(e));
    } finally {
      setPassword(""); setSecretKey("");
      setBusy(false);
    }
  };

  return (
    <section className="rp-panel flex flex-col gap-4 p-5" data-testid="restore-form" aria-label={T.restoreTitle}>
      <p className="rp-muted m-0 text-sm">{T.restoreBody}</p>
      {notice ? <Notice tone="bad" data-testid="restore-notice">{notice}</Notice> : null}
      {done ? <Notice tone="info" data-testid="restore-done">{T.restoreDone}</Notice> : null}
      <FormStack>
        <Field label={T.restorePath} note={T.restorePathNote}>{(f) => (<Input {...f} data-testid="restore-path" className="rp-mono" autoComplete="off" spellCheck={false} value={path} onChange={(e) => setPath(e.target.value)} />)}</Field>
        <Field label={T.restorePassword}>{(f) => (<Input {...f} data-testid="restore-password" type="password" autoComplete="off" value={password} onChange={(e) => setPassword(e.target.value)} />)}</Field>
        <Field label={T.restoreSecretKey}>{(f) => (<Input {...f} data-testid="restore-secret-key" className="rp-mono" autoComplete="off" spellCheck={false} value={secretKey} onChange={(e) => setSecretKey(e.target.value)} />)}</Field>
      </FormStack>
      <div className="flex items-center gap-3">
        <Button variant="primary" data-testid="restore-run" disabled={busy || path.trim() === "" || password === "" || secretKey.trim() === ""} onClick={() => void run()}>{busy ? T.restoreBusy : T.restoreRun}</Button>
      </div>
    </section>
  );
}
