import { useEffect, useState } from "react";
import { messageOf, useSession } from "../ui/session";
import { enrollClient } from "./client";
import { E } from "./copy";
import { enrollMessage } from "./messages";
import { PRF_UNLOCK_WIRED } from "./types";
import { assertPrf, webauthnAvailable } from "./webauthn";
import type { WorkerStatus } from "../crypto/protocol";

type RawCall = (command: string, params: unknown) => Promise<WorkerStatus>;

/**
 * "Unlock with a passkey" for the unlock screen. Rendered only when a passkey record exists, the browser can do WebAuthn
 * and the vault worker has the `unlock_prf` command (PRF_UNLOCK_WIRED). On any failure nothing weaker is offered: the
 * password and Secret Key form stays where it is. The PRF output goes to the vault worker once and is zeroed here.
 */
export default function PrfUnlockButton({ onError }: { onError: (message: string) => void }) {
  const { call, opened } = useSession();
  const [info, setInfo] = useState<{ credentialId: string; prfSalt: string } | undefined>();
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!PRF_UNLOCK_WIRED || !webauthnAvailable()) return;
    enrollClient.call("status", {}).then((s) => { if (s.prf.present && s.prf.credentialId && s.prf.prfSalt) setInfo({ credentialId: s.prf.credentialId, prfSalt: s.prf.prfSalt }); }, () => undefined);
  }, []);

  if (!info) return null;
  const go = () => {
    setBusy(true);
    onError("");
    void (async () => {
      let output: Uint8Array | undefined;
      try {
        output = await assertPrf(info.credentialId, info.prfSalt);
        const status = await (call as unknown as RawCall)("unlock_prf", { output });
        opened(status.account);
      } catch (err) {
        const code = (err as { code?: string }).code;
        onError(code === "stale_prf" ? enrollMessage({ code }) : code === "unlock_failed" ? enrollMessage({ code: "stale_prf" }) : (err as { name?: string }).name === "EnrollError" ? enrollMessage(err) : messageOf(err));
      } finally {
        output?.fill(0);
        setBusy(false);
      }
    })();
  };
  return <div><button className="rp-btn" type="button" data-testid="unlock-prf" disabled={busy} onClick={go}>{E.prfUnlock}</button></div>;
}
