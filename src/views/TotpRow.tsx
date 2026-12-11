import { useCallback, useEffect, useState } from "react";
import { Button } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { copySecret } from "../lib/clipboard";
import { useVaultGuard } from "../lib/session";
import { vault, type TotpCode } from "../lib/vault";

const T = COPY.vault;

function formatCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

/**
 * Live RFC 6238 TOTP row (RP-C21). The seed never leaves the engine: only the time-limited
 * code and remaining validity seconds cross the IPC boundary, and copying uses concealed clipboard.
 */
export default function TotpRow({ id }: { id: string }) {
  const guard = useVaultGuard();
  const [totp, setTotp] = useState<TotpCode | undefined>();
  const [remaining, setRemaining] = useState(0);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    setError("");
    const next = await guard(() => vault.totp(id), () => setError(T.totpUnavailable));
    if (next) {
      setTotp(next);
      setRemaining(next.valid_for_seconds);
    }
  }, [guard, id]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (!totp) return;
    const timer = window.setInterval(() => {
      setRemaining((prev) => {
        if (prev <= 1) {
          void refresh();
          return totp.period;
        }
        return prev - 1;
      });
    }, 1_000);
    return () => window.clearInterval(timer);
  }, [totp, refresh]);

  const copy = async () => {
    if (!totp) return;
    try {
      await copySecret(totp.code);
      setNote(T.copySecretNote);
    } catch (e) {
      setNote(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div className="rp-line flex items-center gap-3 px-4 py-3" data-testid="totp-row">
      <div className="min-w-0 flex-1">
        <div className="rp-muted text-xs">{T.totp}</div>
        <div className="flex items-center gap-2">
          <span className="rp-mono text-base font-medium" data-testid="totp-code">
            {totp ? formatCode(totp.code) : "··· ···"}
          </span>
          {totp ? (
            <span className="rp-tag" data-tone={remaining <= 5 ? "bad" : "idle"} data-testid="totp-remaining">
              {T.totpValidFor(remaining)}
            </span>
          ) : null}
        </div>
        {error ? <div className="rp-muted text-xs" role="alert">{error}</div> : null}
        {note ? <div className="rp-muted text-xs" role="status">{note}</div> : null}
      </div>
      <Button variant="ghost" size="sm" data-testid="copy-totp" disabled={!totp} onClick={() => void copy()}>
        {T.copy}
      </Button>
    </div>
  );
}
