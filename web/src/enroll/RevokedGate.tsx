import { useEffect, useState, type ReactNode } from "react";
import { COPY } from "../ui/copy";
import { enrollClient } from "./client";
import { E } from "./copy";
import { onRevoked } from "./revocation";

/**
 * Wraps the whole app. If this browser carries a revocation marker, the unlock and create screens are never rendered:
 * the only thing offered is to set the browser up again, which first completes the erase. The status call also finishes
 * an erase that a crash interrupted. If the status cannot be read the app renders as before; the vault worker still
 * refuses to unlock a vault whose ciphertext is gone.
 */
export default function RevokedGate({ children }: { children: ReactNode }) {
  const [revoked, setRevoked] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    enrollClient.call("status", {}).then((s) => { if (live && s.revoked) setRevoked(true); }, () => undefined);
    const off = onRevoked(() => setRevoked(true));
    return () => { live = false; off(); };
  }, []);

  if (!revoked) return <>{children}</>;
  return (
    <main className="rp-center">
      <div className="rp-stack" data-testid="revoked">
        <h1>{E.revokedTitle}</h1>
        <p className="rp-notice" data-tone="bad" role="alert">{E.revokedBody}</p>
        <p className="rp-faint rp-small">{COPY.web.sessionNote}</p>
        <div>
          <button className="rp-btn" data-variant="primary" disabled={busy} data-testid="revoked-again" onClick={() => {
            setBusy(true);
            enrollClient.call("ack_revoked", {}).then(() => { enrollClient.stop(); window.location.reload(); }, () => setBusy(false));
          }}>{E.revokedAgain}</button>
        </div>
      </div>
    </main>
  );
}
