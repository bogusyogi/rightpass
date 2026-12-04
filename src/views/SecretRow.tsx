import { useState } from "react";
import { Button } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { copySecret } from "../lib/clipboard";
import { secretLabel } from "../lib/items";
import { useTimedSecret } from "../lib/reveal";
import { useVaultGuard } from "../lib/session";
import { vault } from "../lib/vault";

const T = COPY.vault;

/**
 * One secret field of one item. Masked until the user presses Reveal, which asks the engine for this one field.
 * The value is in this component's state only while shown (20 s, Hide, window hidden, unmount), and Copy fetches it,
 * hands it to the clipboard and drops it without ever rendering it.
 */
export default function SecretRow({ id, field }: { id: string; field: string }) {
  const guard = useVaultGuard();
  const { value, secondsLeft, show, hide } = useTimedSecret();
  const [note, setNote] = useState("");
  const revealed = value !== undefined;

  const toggle = () => {
    setNote("");
    if (revealed) { hide(); return; }
    void guard(() => show(() => vault.reveal(id, field)), setNote);
  };
  const copy = () => {
    setNote("");
    void guard(async () => {
      await copySecret(await vault.reveal(id, field));
      setNote(T.copySecretNote);
    }, setNote);
  };

  return (
    <div className="rp-line flex items-center gap-3 px-4 py-3" data-testid={`secret-row-${field}`}>
      <div className="min-w-0 flex-1">
        <div className="rp-muted text-xs">{secretLabel(field)}</div>
        <div className="rp-mono break-all" data-testid={`secret-${field}`} data-state={revealed ? "revealed" : "hidden"}>{revealed ? value : T.hidden}</div>
        {revealed ? <div className="rp-faint text-xs" data-testid={`secret-timer-${field}`}>{T.revealIn} {secondsLeft}{T.seconds}</div> : null}
        {note ? <div className="rp-muted text-xs" role="status" data-testid={`secret-note-${field}`}>{note}</div> : null}
      </div>
      <Button variant="ghost" size="sm" data-testid={`reveal-${field}`} aria-pressed={revealed} onClick={toggle}>{revealed ? T.hide : T.reveal}</Button>
      <Button variant="ghost" size="sm" data-testid={`copy-${field}`} onClick={copy}>{T.copy}</Button>
    </div>
  );
}
