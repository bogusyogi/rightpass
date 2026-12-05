import { useState } from "react";
import { Button, Field, FormStack, Input, Notice } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { vault, VaultError, type VaultStatus } from "../lib/vault";
import JoinView from "./JoinView";
import RestoreForm from "./RestoreForm";

const T = COPY.unlock;

/** Create or unlock. The password goes straight to the engine and is dropped here as soon as the call returns. */
export default function UnlockView({ status, onUnlocked }: { status: VaultStatus; onUnlocked: () => void }) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [needKey, setNeedKey] = useState(status.exists && !status.has_secret_key);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [kit, setKit] = useState<{ account: string; secret_key: string } | undefined>();
  const [joining, setJoining] = useState(false);
  const [restoring, setRestoring] = useState(false);
  const creating = !status.exists;

  if (kit) {
    return (
      <div className="mx-auto flex max-w-xl flex-col gap-4 p-8" data-testid="emergency-kit">
        <h1 className="m-0 text-xl font-semibold">{T.kitTitle}</h1>
        <p className="rp-muted m-0">{T.kitBody}</p>
        <div className="rp-panel flex flex-col gap-3 p-4">
          <div><div className="rp-muted text-xs">{T.kitAccount}</div><div className="rp-mono">{kit.account}</div></div>
          <div><div className="rp-muted text-xs">{T.secretKey}</div><div className="rp-mono break-all" data-testid="secret-key">{kit.secret_key}</div></div>
        </div>
        <div><Button variant="primary" data-testid="kit-done" onClick={() => { setKit(undefined); onUnlocked(); }}>{T.kitDone}</Button></div>
      </div>
    );
  }

  if (joining) return <JoinView onJoined={onUnlocked} onCancel={() => setJoining(false)} />;

  if (restoring) {
    return (
      <div className="mx-auto flex max-w-xl flex-col gap-4 p-8" data-testid="restore-view">
        <h1 className="m-0 text-xl font-semibold">{COPY.recovery.restoreTitle}</h1>
        <RestoreForm onRestored={onUnlocked} />
        <div><Button variant="secondary" data-testid="restore-back" onClick={() => setRestoring(false)}>{COPY.recovery.back}</Button></div>
      </div>
    );
  }

  const submit = async () => {
    setError("");
    if (creating && password !== confirm) { setError(T.mismatch); return; }
    setBusy(true);
    try {
      if (creating) {
        setKit(await vault.create(password));
      } else {
        await vault.unlock(password, needKey ? secretKey.trim() : undefined);
        onUnlocked();
      }
      setPassword(""); setConfirm(""); setSecretKey("");
    } catch (e) {
      if (e instanceof VaultError && e.code === "secret_key_needed") setNeedKey(true);
      setError(e instanceof VaultError && e.code === "unlock_failed" ? T.wrong : e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="mx-auto flex max-w-md flex-col gap-4 p-8" data-testid="unlock-view" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
      <h1 className="m-0 text-xl font-semibold">{creating ? T.createTitle : T.unlockTitle}</h1>
      <p className="rp-muted m-0">{creating ? T.createBody : T.unlockBody}</p>
      <FormStack>
        <Field label={T.password}>{(f) => (<Input {...f} data-testid="unlock-password" type="password" autoFocus autoComplete={creating ? "new-password" : "current-password"} value={password} onChange={(e) => setPassword(e.target.value)} />)}</Field>
        {creating ? (
          <Field label={T.confirm}>{(f) => (<Input {...f} data-testid="unlock-confirm" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />)}</Field>
        ) : null}
        {needKey ? (
          <Field label={T.secretKey} note={T.secretKeyNote}>{(f) => (<Input {...f} data-testid="unlock-secret-key" className="rp-mono" autoComplete="off" spellCheck={false} value={secretKey} onChange={(e) => setSecretKey(e.target.value)} />)}</Field>
        ) : null}
      </FormStack>
      {error ? <Notice tone="bad" data-testid="unlock-error">{error}</Notice> : null}
      <div><Button variant="primary" type="submit" data-testid="unlock-submit" disabled={busy || password.length === 0}>{creating ? T.create : T.unlock}</Button></div>
      {creating ? <div className="flex flex-wrap gap-2"><Button variant="secondary" type="button" data-testid="join-link" onClick={() => setJoining(true)}>{COPY.join.link}</Button><Button variant="secondary" type="button" data-testid="restore-link" onClick={() => setRestoring(true)}>{COPY.recovery.restoreLink}</Button></div> : null}
      <p className="rp-faint m-0 text-xs">{T.review}</p>
    </form>
  );
}
