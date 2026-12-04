import { useCallback, useEffect, useRef, useState } from "react";
import { Button, Checkbox, Dialog, Notice, Slider } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { copySecret } from "../lib/clipboard";
import { useTimedSecret } from "../lib/reveal";
import { useVaultGuard } from "../lib/session";
import { vault } from "../lib/vault";

const T = COPY.generator;

/**
 * Password generator over `vault.generate`. The engine makes the value. It stays masked until Show (then auto-hides
 * like any reveal) and is dropped when the dialog closes. `onUse` hands it to the form that opened the dialog.
 */
export default function GeneratorDialog({ onUse, onClose }: { onUse?: (value: string) => void; onClose: () => void }) {
  const guard = useVaultGuard();
  // The slider moves freely; the engine is asked once the gesture ends.
  const [length, setLength] = useState(24);
  const [draftLength, setDraftLength] = useState(24);
  const [lower, setLower] = useState(true);
  const [upper, setUpper] = useState(true);
  const [digits, setDigits] = useState(true);
  const [symbols, setSymbols] = useState(true);
  const [generated, setGenerated] = useState<string | undefined>();
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const shown = useTimedSecret();
  const ticket = useRef(0);
  const noClass = !lower && !upper && !digits && !symbols;

  const generate = useCallback(async () => {
    const mine = ++ticket.current;
    setError(""); setNote("");
    shown.hide();
    const next = await guard(() => vault.generate({ length, lower, upper, digits, symbols }), setError);
    if (mine === ticket.current && next !== undefined) setGenerated(next);
  // `shown.hide` is stable; the options are the real inputs.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [guard, length, lower, upper, digits, symbols]);

  useEffect(() => {
    if (!noClass) void generate();
  }, [generate, noClass]);
  // Dropped on close: the dialog unmounts and this state goes with it.
  useEffect(() => () => { ticket.current += 1; }, []);

  const copy = () => {
    if (generated === undefined) return;
    void guard(async () => { await copySecret(generated); setNote(COPY.vault.copySecretNote); }, setError);
  };

  return (
    <Dialog
      title={T.title}
      description={T.note}
      onClose={onClose}
      width={440}
      actions={
        <>
          <Button data-testid="generator-close" onClick={onClose}>{T.close}</Button>
          {onUse ? <Button variant="primary" data-testid="generator-use" disabled={generated === undefined} onClick={() => { if (generated !== undefined) { onUse(generated); onClose(); } }}>{T.use}</Button> : null}
        </>
      }
    >
      <div className="flex flex-col gap-4" data-testid="generator">
        <Slider label={T.length} min={8} max={64} value={draftLength} onChange={setDraftLength} onChangeEnd={setLength} format={(n) => `${n} characters`} data-testid="generator-length" />
        <div className="grid grid-cols-2 gap-2">
          <Checkbox label={T.lower} checked={lower} onChange={setLower} />
          <Checkbox label={T.upper} checked={upper} onChange={setUpper} />
          <Checkbox label={T.digits} checked={digits} onChange={setDigits} />
          <Checkbox label={T.symbols} checked={symbols} onChange={setSymbols} />
        </div>
        <div className="rp-panel flex items-center gap-2 px-3 py-2">
          <div className="rp-mono min-w-0 flex-1 break-all" data-testid="generator-value" data-state={shown.value !== undefined ? "revealed" : "hidden"}>
            {shown.value ?? COPY.vault.hidden}
          </div>
          <Button variant="ghost" size="sm" data-testid="generator-toggle" disabled={generated === undefined} onClick={() => (shown.value !== undefined ? shown.hide() : void shown.show(async () => generated ?? ""))}>
            {shown.value !== undefined ? T.hide : T.show}
          </Button>
          <Button variant="ghost" size="sm" data-testid="generator-copy" disabled={generated === undefined} onClick={copy}>{T.copy}</Button>
        </div>
        {note ? <div className="rp-muted text-xs" role="status">{note}</div> : null}
        {error ? <Notice tone="bad">{error}</Notice> : null}
        <div><Button variant="secondary" size="sm" data-testid="generator-again" disabled={noClass} onClick={() => void generate()}>{T.regenerate}</Button></div>
      </div>
    </Dialog>
  );
}
