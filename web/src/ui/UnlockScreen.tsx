import { useState, type FormEvent } from "react";
import { COPY } from "./copy";
import { messageOf, useSession } from "./session";
import { VaultCallError } from "../crypto/client";
import PrfUnlockButton from "../enroll/PrfUnlockButton";

const T = COPY.unlock;

/**
 * Create (first run), or unlock. The password goes to the worker and is dropped from component state as soon as the
 * call returns. The Secret Key kit is shown once, held in state only until the person confirms they saved it.
 */
export default function UnlockScreen({ creating }: { creating: boolean }) {
  const { call, opened, notice } = useSession();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [secretKey, setSecretKey] = useState("");
  // A temporary web session never stores the Secret Key, so every unlock asks for it (03_Web_Vault.md section 5.5).
  const [needKey, setNeedKey] = useState(!creating);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [kit, setKit] = useState<{ account: string; kit: string } | undefined>();

  if (kit) {
    return (
      <main className="rp-center" data-testid="emergency-kit">
        <h1>{T.kitTitle}</h1>
        <p className="rp-muted">{T.kitBody}</p>
        <div className="rp-panel rp-stack">
          <div><div className="rp-muted rp-small">{T.kitAccount}</div><div className="rp-mono">{kit.account}</div></div>
          <div><div className="rp-muted rp-small">{T.secretKey}</div><div className="rp-mono rp-break" data-testid="secret-key">{kit.kit}</div></div>
        </div>
        <div><button className="rp-btn" data-variant="primary" data-testid="kit-done" onClick={() => { const id = kit.account; setKit(undefined); opened(id); }}>{T.kitDone}</button></div>
      </main>
    );
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    if (creating && password !== confirm) { setError(T.mismatch); return; }
    setBusy(true);
    try {
      if (creating) {
        const made = await call("enroll", { password });
        setKit({ account: made.account, kit: made.kit });
      } else {
        const status = await call("unlock", needKey ? { password, secretKey: secretKey.trim() } : { password });
        opened(status.account);
      }
      setPassword(""); setConfirm(""); setSecretKey("");
    } catch (err) {
      if (err instanceof VaultCallError && err.code === "secret_key_needed") setNeedKey(true);
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="rp-center">
      <form className="rp-stack" data-testid="unlock-view" onSubmit={(e) => void submit(e)}>
        <h1>{creating ? COPY.web.enrollTitle : T.unlockTitle}</h1>
        <p className="rp-muted">{creating ? `${COPY.web.enrollBody} ${T.createBody}` : T.unlockBody}</p>
        {notice ? <p className="rp-notice" role="status">{notice}</p> : null}
        <label className="rp-field">{T.password}
          <input data-testid="unlock-password" type="password" autoFocus autoComplete={creating ? "new-password" : "current-password"} value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        {creating ? (
          <label className="rp-field">{T.confirm}
            <input data-testid="unlock-confirm" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
          </label>
        ) : null}
        {needKey ? (
          <label className="rp-field">{T.secretKey}
            <input data-testid="unlock-secret-key" className="rp-mono" autoComplete="off" spellCheck={false} value={secretKey} onChange={(e) => setSecretKey(e.target.value)} />
            <span className="rp-muted rp-small">{T.secretKeyNote}</span>
          </label>
        ) : null}
        {error ? <p className="rp-notice" data-tone="bad" role="alert" data-testid="unlock-error">{error}</p> : null}
        <div><button className="rp-btn" data-variant="primary" type="submit" data-testid="unlock-submit" disabled={busy || password.length === 0}>{creating ? T.create : T.unlock}</button></div>
        {creating ? null : <PrfUnlockButton onError={setError} />}
        <p className="rp-faint rp-small">{COPY.web.sessionNote}</p>
        {creating ? <p className="rp-faint rp-small">{COPY.web.recoverHint}</p> : null}
        <p className="rp-faint rp-small">{T.review}</p>
      </form>
    </main>
  );
}
