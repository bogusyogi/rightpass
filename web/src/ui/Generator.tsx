import { useCallback, useEffect, useRef, useState } from "react";
import { COPY } from "./copy";
import { copySecret } from "./clipboard";
import { useTimedSecret } from "./reveal";
import { messageOf, useSession } from "./session";

const T = COPY.generator;

/**
 * Password generator. The value is made by the vault core in the worker, stays masked until Show (then hides itself
 * after the reveal window like any reveal) and is dropped when this panel closes. `onUse` hands it to the form.
 */
export default function Generator({ onUse, onClose }: { onUse?: (value: string) => void; onClose: () => void }) {
  const { call } = useSession();
  const [length, setLength] = useState(24);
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
    try {
      const out = await call("generate", { options: { length, lower, upper, digits, symbols } });
      if (mine === ticket.current) setGenerated(out.value);
    } catch (e) {
      setError(messageOf(e));
    }
    // `shown.hide` is stable; the options are the real inputs.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [call, length, lower, upper, digits, symbols]);

  useEffect(() => { if (!noClass) void generate(); }, [generate, noClass]);
  // Dropped on close: the panel unmounts and this state goes with it.
  useEffect(() => () => { ticket.current += 1; }, []);

  const copy = () => {
    if (generated === undefined) return;
    copySecret(generated).then(() => setNote(COPY.vault.copySecretNote), () => setError(COPY.web.copyFailed));
  };

  return (
    <section className="rp-panel rp-stack" data-testid="generator" aria-label={T.title}>
      <h2>{T.title}</h2>
      <p className="rp-muted rp-small">{T.note}</p>
      <label className="rp-field">{T.length}: {length}
        <input type="range" min={8} max={64} value={length} onChange={(e) => setLength(Number(e.target.value))} data-testid="generator-length" />
      </label>
      <div className="rp-grid2">
        <label className="rp-check"><input type="checkbox" checked={lower} onChange={(e) => setLower(e.target.checked)} />{T.lower}</label>
        <label className="rp-check"><input type="checkbox" checked={upper} onChange={(e) => setUpper(e.target.checked)} />{T.upper}</label>
        <label className="rp-check"><input type="checkbox" checked={digits} onChange={(e) => setDigits(e.target.checked)} />{T.digits}</label>
        <label className="rp-check"><input type="checkbox" checked={symbols} onChange={(e) => setSymbols(e.target.checked)} />{T.symbols}</label>
      </div>
      <div className="rp-row-plain">
        <div className="rp-mono rp-break rp-grow" data-testid="generator-value" data-state={shown.value !== undefined ? "revealed" : "hidden"}>{shown.value ?? COPY.vault.hidden}</div>
        <button className="rp-btn" data-variant="ghost" disabled={generated === undefined} onClick={() => (shown.value !== undefined ? shown.hide() : void shown.show(async () => generated ?? ""))}>{shown.value !== undefined ? T.hide : T.show}</button>
        <button className="rp-btn" data-variant="ghost" disabled={generated === undefined} onClick={copy}>{T.copy}</button>
      </div>
      {shown.value !== undefined ? <p className="rp-faint rp-small">{COPY.vault.revealIn} {shown.secondsLeft}{COPY.vault.seconds}</p> : null}
      {note ? <p className="rp-muted rp-small" role="status">{note}</p> : null}
      {error ? <p className="rp-notice" data-tone="bad" role="alert">{error}</p> : null}
      <div className="rp-row-plain">
        <button className="rp-btn" disabled={noClass} onClick={() => void generate()}>{T.regenerate}</button>
        {onUse ? <button className="rp-btn" data-variant="primary" disabled={generated === undefined} onClick={() => { if (generated !== undefined) { onUse(generated); onClose(); } }}>{T.use}</button> : null}
        <button className="rp-btn" data-variant="ghost" onClick={onClose}>{T.close}</button>
      </div>
    </section>
  );
}
