import { useCallback, useEffect, useState } from "react";
import { Button, Field, FormStack, Input, Notice, Textarea } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { copyText } from "../lib/clipboard";
import { EngineError } from "../lib/engine";
import { sync, type JoinBundle, type PairingMessage } from "../lib/sync";

const T = COPY.join;

/** How often the engine is asked for the approving device's next message while the sync server carries the join. */
export const JOIN_POLL_MS = 2_000;

type JoinStep = "start" | "request" | "offer" | "code" | "draft" | "signature" | "bundle" | "password";

/** The text of a message, to carry to the other device as it is. */
const wire = (message: object): string => JSON.stringify(message);

function parseMessage(raw: string): PairingMessage | undefined {
  try {
    const value: unknown = JSON.parse(raw.trim());
    return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as PairingMessage) : undefined;
  } catch {
    return undefined;
  }
}

function parseBundle(raw: string): JoinBundle | undefined {
  const message = parseMessage(raw);
  if (!message || !Array.isArray(message["roster"]) || typeof message["sealed"] !== "string") return undefined;
  return { roster: message["roster"] as unknown[], sealed: message["sealed"] };
}

const messageOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/**
 * Joining an existing account from a new device, before any vault exists here. Either the sync server carries the
 * messages (the other device shows an invitation) or the person carries them by hand, and the person compares a
 * six-digit code. The engine holds every key and does every check; this view carries public messages, the password and
 * the Secret Key, and drops the last two as soon as the call returns.
 */
export default function JoinView({ onJoined, onCancel }: { onJoined: () => void; onCancel: () => void }) {
  const [step, setStep] = useState<JoinStep>("start");
  const [session, setSession] = useState("");
  const [relayed, setRelayed] = useState(false);
  const [invitation, setInvitation] = useState("");
  const [account, setAccount] = useState("");
  const [host, setHost] = useState("");
  const [token, setToken] = useState("");
  const [input, setInput] = useState("");
  const [typed, setTyped] = useState("");
  const [out, setOut] = useState("");
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [copied, setCopied] = useState(false);

  const reset = useCallback(() => {
    setStep("start"); setSession(""); setRelayed(false); setInput(""); setTyped(""); setOut(""); setCode("");
    setPassword(""); setSecretKey(""); setToken(""); setNotice(""); setCopied(false);
  }, []);

  /** A refusal that ends the join sends the person back to the start with the reason. */
  const failure = useCallback((e: unknown) => {
    const c = e instanceof EngineError ? e.code : "";
    if (c === "pairing_burned") { reset(); setNotice(T.burned); }
    else if (c === "pairing_unknown") { reset(); setNotice(T.unknown); }
    else if (c === "pairing_expired") { reset(); setNotice(T.expired); }
    else if (c === "pair_mismatch") setNotice(T.mismatch);
    else if (c === "unlock_failed") setNotice(T.wrong);
    else if (c === "vault_exists") { reset(); setNotice(T.vaultExists); }
    else setNotice(messageOf(e) || T.failed);
  }, [reset]);

  const run = async (work: () => Promise<void>) => {
    setBusy(true); setNotice("");
    try { await work(); } catch (e) { failure(e); } finally { setBusy(false); }
  };

  // Through the sync server the engine does the sending: these steps only ask it whether the approving device's next
  // message has arrived.
  useEffect(() => {
    if (!relayed || !session || (step !== "offer" && step !== "draft" && step !== "bundle")) return undefined;
    let live = true;
    const tick = async () => {
      try {
        if (step === "offer") {
          const r = await sync.join.offer(session);
          if (live && !r.pending && r.code) { setCode(r.code); setNotice(""); setStep("code"); }
        } else if (step === "draft") {
          const r = await sync.join.countersign(session);
          if (live && !r.pending && r.countersignature) { setNotice(""); setStep("bundle"); }
        } else {
          const r = await sync.join.accept(session);
          if (live && !r.pending && r.accepted) { setNotice(""); setStep("password"); }
        }
      } catch (e) {
        if (live) failure(e);
      }
    };
    void tick();
    const timer = window.setInterval(() => void tick(), JOIN_POLL_MS);
    return () => { live = false; window.clearInterval(timer); };
  }, [relayed, session, step, failure]);

  const next = (to: JoinStep) => { setInput(""); setStep(to); };

  const begin = () => void run(async () => {
    const invited = invitation.trim();
    // The host and the token go to the engine's settings first: the relay and every later sync use them.
    if (host.trim() !== "") await sync.configure(host.trim());
    if (token.trim() !== "") await sync.setToken(token.trim());
    setToken("");
    const r = await sync.join.begin(invited !== "" ? { invitation: invited } : { account: account.trim() });
    setSession(r.session); setRelayed(r.relay); setOut(wire(r.request)); setCopied(false);
    next(r.relay ? "offer" : "request");
  });
  const offer = () => {
    const message = parseMessage(input);
    if (!message) { setNotice(T.notJson); return; }
    void run(async () => { const r = await sync.join.offer(session, message); setCode(r.code ?? ""); setOut(wire(r.reveal ?? {})); setCopied(false); next("code"); });
  };
  const confirm = () => void run(async () => {
    await sync.join.confirm(session, typed);
    setTyped("");
    next("draft");
  });
  const draft = () => {
    const message = parseMessage(input);
    if (!message) { setNotice(T.notJson); return; }
    void run(async () => { const r = await sync.join.countersign(session, message); setOut(r.countersignature ?? ""); setCopied(false); next("signature"); });
  };
  const bundle = () => {
    const parsed = parseBundle(input);
    if (!parsed) { setNotice(T.notJson); return; }
    void run(async () => { await sync.join.accept(session, parsed); next("password"); });
  };
  const open = () => void run(async () => {
    const r = await sync.join.finish(session, password, secretKey.trim());
    setPassword(""); setSecretKey("");
    if (r.joined) onJoined();
  });
  const copy = () => void copyText(out).then(() => setCopied(true));

  return (
    <div className="mx-auto flex max-w-md flex-col gap-4 p-8" data-testid="join-view" data-step={step}>
      <h1 className="m-0 text-xl font-semibold">{T.title}</h1>
      <p className="rp-muted m-0">{T.intro}</p>
      {notice ? <Notice tone="bad" data-testid="join-notice">{notice}</Notice> : null}

      {step === "start" ? (
        <FormStack>
          <Field label={T.invitation} note={T.invitationNote}>{(f) => (<Textarea {...f} data-testid="join-invitation" className="rp-mono" rows={2} spellCheck={false} value={invitation} onChange={(e) => setInvitation(e.target.value)} />)}</Field>
          {invitation.trim() === "" ? (
            <Field label={T.account} note={T.accountNote}>{(f) => (<Input {...f} data-testid="join-account" className="rp-mono" autoComplete="off" spellCheck={false} value={account} onChange={(e) => setAccount(e.target.value)} />)}</Field>
          ) : null}
          <Field label={T.host} note={T.hostNote}>{(f) => (<Input {...f} data-testid="join-host" className="rp-mono" autoComplete="off" spellCheck={false} value={host} onChange={(e) => setHost(e.target.value)} />)}</Field>
          <Field label={T.token} note={T.tokenNote}>{(f) => (<Input {...f} data-testid="join-token" className="rp-mono" type="password" autoComplete="off" spellCheck={false} value={token} onChange={(e) => setToken(e.target.value)} />)}</Field>
          <div className="flex gap-2">
            <Button variant="secondary" data-testid="join-back" onClick={onCancel}>{T.back}</Button>
            <Button variant="primary" data-testid="join-begin" disabled={busy || (invitation.trim() === "" && account.trim() === "")} onClick={begin}>{T.begin}</Button>
          </div>
        </FormStack>
      ) : null}

      {step === "request" ? (
        <FormStack>
          <p className="m-0">{T.stepRequest}</p>
          <Field label={T.request}>{(f) => (<Textarea {...f} data-testid="join-request" className="rp-mono" rows={3} readOnly spellCheck={false} value={out} />)}</Field>
          <div><Button variant="secondary" data-testid="join-copy" onClick={copy}>{copied ? T.copied : T.copy}</Button></div>
          <p className="m-0">{T.stepOffer}</p>
          <Field label={T.offer}>{(f) => (<Textarea {...f} data-testid="join-offer" className="rp-mono" rows={3} spellCheck={false} value={input} onChange={(e) => setInput(e.target.value)} />)}</Field>
          <div className="flex gap-2">
            <Button variant="secondary" data-testid="join-cancel" onClick={reset}>{T.cancel}</Button>
            <Button variant="primary" data-testid="join-offer-next" disabled={busy || input.trim() === ""} onClick={offer}>{T.continue}</Button>
          </div>
        </FormStack>
      ) : null}

      {step === "offer" ? (
        <FormStack>
          <p className="m-0" role="status" aria-live="polite" data-testid="join-waiting">{T.waitingOffer}</p>
          <div><Button variant="secondary" data-testid="join-cancel" onClick={reset}>{T.cancel}</Button></div>
        </FormStack>
      ) : null}

      {step === "code" ? (
        <FormStack>
          <p className="m-0">{T.stepCode}</p>
          <div>
            <div className="rp-muted text-xs">{T.code}</div>
            <div className="rp-mono text-2xl font-semibold" data-testid="join-code" aria-label={`${T.code}: ${code.split("").join(" ")}`}>{code}</div>
          </div>
          <Notice tone="info">{T.codeNote}</Notice>
          {!relayed ? (
            <>
              <p className="m-0">{T.stepReveal}</p>
              <Field label={T.reveal}>{(f) => (<Textarea {...f} data-testid="join-reveal" className="rp-mono" rows={2} readOnly spellCheck={false} value={out} />)}</Field>
              <div><Button variant="secondary" data-testid="join-copy" onClick={copy}>{copied ? T.copied : T.copy}</Button></div>
            </>
          ) : null}
          <Field label={T.typed}>{(f) => (<Input {...f} data-testid="join-typed" className="rp-mono" inputMode="numeric" autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} />)}</Field>
          <div className="flex gap-2">
            <Button variant="secondary" data-testid="join-cancel" onClick={reset}>{T.cancel}</Button>
            <Button variant="primary" data-testid="join-check" disabled={busy || typed.trim() === ""} onClick={confirm}>{T.check}</Button>
          </div>
        </FormStack>
      ) : null}

      {step === "draft" ? (
        relayed ? (
          <FormStack>
            <p className="m-0" role="status" aria-live="polite" data-testid="join-waiting">{T.waitingDraft}</p>
            <div><Button variant="secondary" data-testid="join-cancel" onClick={reset}>{T.cancel}</Button></div>
          </FormStack>
        ) : (
          <FormStack>
            <p className="m-0">{T.stepDraft}</p>
            <Field label={T.draft}>{(f) => (<Textarea {...f} data-testid="join-draft" className="rp-mono" rows={3} spellCheck={false} value={input} onChange={(e) => setInput(e.target.value)} />)}</Field>
            <div className="flex gap-2">
              <Button variant="secondary" data-testid="join-cancel" onClick={reset}>{T.cancel}</Button>
              <Button variant="primary" data-testid="join-draft-next" disabled={busy || input.trim() === ""} onClick={draft}>{T.continue}</Button>
            </div>
          </FormStack>
        )
      ) : null}

      {step === "signature" ? (
        <FormStack>
          <p className="m-0">{T.stepSignature}</p>
          <Field label={T.signature}>{(f) => (<Textarea {...f} data-testid="join-signature" className="rp-mono" rows={2} readOnly spellCheck={false} value={out} />)}</Field>
          <div className="flex gap-2">
            <Button variant="secondary" data-testid="join-copy" onClick={copy}>{copied ? T.copied : T.copy}</Button>
            <Button variant="primary" data-testid="join-signature-next" onClick={() => { setOut(""); next("bundle"); }}>{T.continue}</Button>
          </div>
        </FormStack>
      ) : null}

      {step === "bundle" ? (
        relayed ? (
          <FormStack>
            <p className="m-0" role="status" aria-live="polite" data-testid="join-waiting">{T.waitingBundle}</p>
            <div><Button variant="secondary" data-testid="join-cancel" onClick={reset}>{T.cancel}</Button></div>
          </FormStack>
        ) : (
          <FormStack>
            <p className="m-0">{T.stepBundle}</p>
            <Field label={T.bundle}>{(f) => (<Textarea {...f} data-testid="join-bundle" className="rp-mono" rows={4} spellCheck={false} value={input} onChange={(e) => setInput(e.target.value)} />)}</Field>
            <div className="flex gap-2">
              <Button variant="secondary" data-testid="join-cancel" onClick={reset}>{T.cancel}</Button>
              <Button variant="primary" data-testid="join-bundle-next" disabled={busy || input.trim() === ""} onClick={bundle}>{T.continue}</Button>
            </div>
          </FormStack>
        )
      ) : null}

      {step === "password" ? (
        <form className="flex flex-col gap-4" onSubmit={(e) => { e.preventDefault(); open(); }}>
          <p className="m-0">{T.stepPassword}</p>
          <FormStack>
            <Field label={T.password}>{(f) => (<Input {...f} data-testid="join-password" type="password" autoFocus autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />)}</Field>
            <Field label={T.secretKey}>{(f) => (<Input {...f} data-testid="join-secret-key" className="rp-mono" autoComplete="off" spellCheck={false} value={secretKey} onChange={(e) => setSecretKey(e.target.value)} />)}</Field>
          </FormStack>
          <div className="flex gap-2">
            <Button variant="secondary" data-testid="join-cancel" onClick={reset}>{T.cancel}</Button>
            <Button variant="primary" type="submit" data-testid="join-open" disabled={busy || password.length === 0 || secretKey.trim() === ""}>{T.open}</Button>
          </div>
        </form>
      ) : null}
    </div>
  );
}
