import { useCallback, useEffect, useState } from "react";
import { Button, ConfirmDialog, DescriptionList, EmptyState, Field, FormStack, Input, Notice, SectionTitle, Textarea } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { copyText } from "../lib/clipboard";
import { EngineError, isLocked } from "../lib/engine";
import { useVaultGuard } from "../lib/session";
import { sync, type ConflictHead, type PairingMessage, type SyncDevice, type SyncStatus, type VaultConflict } from "../lib/sync";

const T = COPY.sync;
export type SyncSection = "sync" | "devices";

/** How often the status is read while this view is visible. The engine decides when to sync; this only looks. */
export const SYNC_POLL_MS = 5_000;

/** Codes that are findings about the server or this device, not routine delays. */
const BAD_CODES: readonly string[] = ["rollback", "fork", "self_revoked", "server_contradicts_roster", "inconsistent", "state", "key_store", "settings", "auth"];

const stamp = (unix: number) => new Date(unix * 1000).toLocaleString();
const codeText = (status: SyncStatus): string => (T.codes as Record<string, string>)[status.code] ?? status.message;
const stateText = (status: SyncStatus): string => (T.states as Record<string, string>)[status.state] ?? status.state;
const short = (id: string) => `${id.slice(0, 8)}…`;

/** Sync status, conflicts, devices and pairing. No key, secret or vault content crosses this view except the non-secret summaries a conflict shows. */
export default function SyncView({ section }: { section: SyncSection }) {
  return (
    <div className="h-full overflow-y-auto p-6" data-testid={`sync-${section}`}>
      <div className="mx-auto flex max-w-3xl flex-col gap-4">
        {section === "sync" ? <><Status /><Settings /><Conflicts /></> : null}
        {section === "devices" ? <><Devices /><Pair /></> : null}
      </div>
    </div>
  );
}

function Status() {
  const guard = useVaultGuard();
  const [status, setStatus] = useState<SyncStatus | undefined>();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    const next = await guard(() => sync.status(), setNotice);
    if (next) { setNotice(""); setStatus(next); }
  }, [guard]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => { if (document.visibilityState === "visible") void load(); }, SYNC_POLL_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  const now = async () => {
    setBusy(true); setNotice("");
    const next = await guard(() => sync.now(), () => setNotice(T.failed));
    setBusy(false);
    if (next) setStatus(next);
  };

  const off = status?.state === "off";
  const bad = status !== undefined && (BAD_CODES.includes(status.code) || status.state === "halted");
  const rows = status && !off ? [
    { label: T.server, value: status.host ? <span className="rp-mono">{status.host}</span> : <span className="rp-muted">{T.never}</span> },
    { label: T.lastSync, value: status.last_sync_at ? stamp(status.last_sync_at) : <span className="rp-muted">{T.never}</span> },
    ...(status.retry_at && status.state === "backoff" ? [{ label: T.retryAt, value: stamp(status.retry_at) }] : []),
    { label: T.pending, value: String(status.pending_ops ?? 0) },
    { label: T.devices, value: String(status.active_devices ?? 0) },
    { label: T.thisDevice, value: status.device_id ? <span className="rp-mono">{short(status.device_id)}</span> : "" },
  ] : [];
  const counts: string[] = [];
  if (status && !off) {
    if (status.member === false) counts.push(T.notMember);
    if (status.conflicts) counts.push(T.counts.conflicts(status.conflicts));
    if (status.delete_conflicts) counts.push(T.counts.deleteConflicts(status.delete_conflicts));
    if (status.deferred_exports) counts.push(T.counts.deferred(status.deferred_exports));
    if (status.diverged_exports) counts.push(T.counts.diverged(status.diverged_exports));
    if (status.rotation_owed) counts.push(T.counts.rotation(status.rotation_owed));
    if (status.rejected_ops) counts.push(T.counts.rejected(status.rejected_ops));
    const refused = (status.refused_ops ?? 0) + (status.import_refused ?? 0);
    if (refused) counts.push(T.counts.refused(refused));
  }

  return (
    <>
      <SectionTitle>{T.statusTitle}</SectionTitle>
      {notice ? <Notice tone="bad" data-testid="sync-notice">{notice}</Notice> : null}
      {status ? (
        <section className="rp-panel flex flex-col gap-4 p-5" data-testid="sync-status" data-code={status.code} aria-label={T.statusTitle}>
          <header className="flex items-center gap-3">
            <span className="rp-tag" data-tone={bad ? "bad" : status.state === "idle" ? undefined : "idle"} data-testid="sync-state">{stateText(status)}</span>
            <div className="min-w-0 flex-1" role="status" aria-live="polite" data-testid="sync-code-text">{codeText(status)}</div>
            <Button variant="secondary" size="sm" data-testid="sync-now" disabled={busy || off || (status.state === "halted" && status.code !== "server_contradicts_roster")} onClick={() => void now()}>{busy ? T.syncing : T.now}</Button>
          </header>
          {rows.length ? <DescriptionList dense items={rows} /> : null}
          {status.problem ? <Notice tone="warn" data-testid="sync-problem">{T.problem}: {status.problem}</Notice> : null}
          {counts.map((line) => <Notice key={line} tone="info" data-testid="sync-count">{line}</Notice>)}
        </section>
      ) : null}
    </>
  );
}

/**
 * The sync server and its token. The host is written to the engine's settings file; the token goes to the system key
 * store and is write-only: nothing here, and nothing the engine returns, ever holds it after the call.
 */
function Settings() {
  const guard = useVaultGuard();
  const [host, setHost] = useState("");
  const [token, setToken] = useState("");
  const [tokenPresent, setTokenPresent] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [info, setInfo] = useState("");

  useEffect(() => {
    let live = true;
    void guard(() => sync.status(), setNotice).then((status) => {
      if (!live || !status) return;
      setHost(status.host ?? "");
      setTokenPresent(status.token_present === true);
      setLoaded(true);
    });
    return () => { live = false; };
  }, [guard]);

  const act = async (work: () => Promise<void>) => {
    setBusy(true); setNotice(""); setInfo("");
    await guard(work, (m) => setNotice(m || T.failed));
    setBusy(false);
  };
  const saveHost = () => void act(async () => { const status = await sync.configure(host.trim()); setHost(status.host ?? ""); setInfo(T.settings.saved); });
  const saveToken = () => void act(async () => { const r = await sync.setToken(token.trim()); setToken(""); setTokenPresent(r.token_present); setInfo(T.settings.tokenStored); });
  const clearToken = () => void act(async () => { const r = await sync.setToken(""); setToken(""); setTokenPresent(r.token_present); setInfo(T.settings.tokenCleared); });

  return (
    <>
      <SectionTitle>{T.settingsTitle}</SectionTitle>
      <section className="rp-panel flex flex-col gap-4 p-5" data-testid="sync-settings" aria-label={T.settingsTitle}>
        <p className="rp-muted m-0 text-sm">{T.settings.intro}</p>
        {notice ? <Notice tone="bad" data-testid="settings-notice">{notice}</Notice> : null}
        {info ? <Notice tone="info" data-testid="settings-info">{info}</Notice> : null}
        <FormStack>
          <Field label={T.settings.host} note={T.settings.hostNote}>{(f) => (<Input {...f} data-testid="settings-host" className="rp-mono" autoComplete="off" spellCheck={false} disabled={!loaded} value={host} onChange={(e) => setHost(e.target.value)} />)}</Field>
          <div><Button variant="primary" data-testid="settings-save-host" disabled={busy || !loaded} onClick={saveHost}>{T.settings.save}</Button></div>
          <div className="rp-muted text-sm" data-testid="settings-token-state">{tokenPresent ? T.settings.tokenSet : T.settings.tokenNone}</div>
          <Field label={T.settings.tokenNew} note={T.settings.tokenNote}>{(f) => (<Input {...f} data-testid="settings-token" className="rp-mono" type="password" autoComplete="off" spellCheck={false} value={token} onChange={(e) => setToken(e.target.value)} />)}</Field>
          <div className="flex gap-2">
            <Button variant="primary" data-testid="settings-save-token" disabled={busy || token.trim() === ""} onClick={saveToken}>{T.settings.tokenSave}</Button>
            <Button variant="secondary" data-testid="settings-clear-token" disabled={busy || !tokenPresent} onClick={clearToken}>{T.settings.tokenClear}</Button>
          </div>
        </FormStack>
      </section>
    </>
  );
}

const headTitle = (h: ConflictHead): string => (h.tombstone ? T.deleted : h.summary?.title || T.noTitle);

function Conflicts() {
  const guard = useVaultGuard();
  const [list, setList] = useState<readonly VaultConflict[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [pick, setPick] = useState<{ conflict: VaultConflict; head: ConflictHead } | undefined>();
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    const next = await guard(() => sync.conflicts(), setNotice);
    if (next) { setNotice(""); setList(next); setLoaded(true); }
  }, [guard]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => { if (document.visibilityState === "visible") void load(); }, SYNC_POLL_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  const resolve = (c: VaultConflict, h: ConflictHead) => {
    setPick(undefined); setNotice("");
    void guard(async () => { await sync.resolve(c.id, h.revision); await load(); }, () => setNotice(T.failed));
  };

  return (
    <>
      <SectionTitle>{T.conflictsTitle}</SectionTitle>
      {notice ? <Notice tone="bad" data-testid="conflicts-notice">{notice}</Notice> : null}
      {loaded && list.length === 0 ? <EmptyState title={T.noConflicts}>{T.noConflictsBody}</EmptyState> : null}
      {list.map((c) => (
        <article key={c.id} className="rp-panel flex flex-col gap-3 p-5" data-testid="conflict-card" data-item-id={c.id} aria-label={c.heads.map(headTitle).join(" / ")}>
          <p className="rp-muted m-0 text-sm">{T.conflictBody}</p>
          {c.heads.map((h) => (
            <div key={h.revision} className="rp-line flex items-center gap-3 border-t pt-3" data-testid="conflict-head">
              <div className="min-w-0 flex-1">
                <div className="font-medium">{headTitle(h)}</div>
                <div className="rp-muted text-sm">
                  {h.summary?.username ? `${h.summary.username} · ` : ""}{T.updated} {stamp(h.updated_at)}
                </div>
              </div>
              <Button variant="secondary" size="sm" data-testid="conflict-keep" aria-label={`${T.keepLabel} ${stamp(h.updated_at)}: ${headTitle(h)}`} onClick={() => setPick({ conflict: c, head: h })}>{T.keep}</Button>
            </div>
          ))}
        </article>
      ))}
      {pick ? (
        <ConfirmDialog
          title={T.resolveTitle}
          description={`${headTitle(pick.head)}. ${pick.head.tombstone ? T.resolveDelete : T.resolveBody}`}
          confirmLabel={T.keep}
          cancelLabel={T.cancel}
          onConfirm={() => resolve(pick.conflict, pick.head)}
          onCancel={() => setPick(undefined)}
        />
      ) : null}
    </>
  );
}

function Devices() {
  const guard = useVaultGuard();
  const [list, setList] = useState<readonly SyncDevice[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [confirm, setConfirm] = useState<SyncDevice | undefined>();
  const [notice, setNotice] = useState("");
  const [info, setInfo] = useState("");

  const load = useCallback(async () => {
    const next = await guard(() => sync.devices(), setNotice);
    if (next) { setNotice(""); setList(next); setLoaded(true); }
  }, [guard]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => { if (document.visibilityState === "visible") void load(); }, SYNC_POLL_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  const revoke = (d: SyncDevice) => {
    setConfirm(undefined); setNotice(""); setInfo("");
    void guard(async () => { const done = await sync.revoke(d.id); setInfo(T.revokeDone(done.rotated_collections)); await load(); }, (m) => setNotice(m || T.failed));
  };

  return (
    <>
      <SectionTitle>{T.devicesTitle}</SectionTitle>
      {notice ? <Notice tone="bad" data-testid="devices-notice">{notice}</Notice> : null}
      {info ? <Notice tone="info" data-testid="devices-info">{info}</Notice> : null}
      {loaded && list.length === 0 ? <EmptyState title={T.noDevices}>{T.noDevicesBody}</EmptyState> : null}
      {list.length > 0 ? (
        <div className="rp-panel" role="list" aria-label={T.devicesTitle}>
          {list.map((d) => (
            <div key={d.id} role="listitem" data-testid="device-row" data-device-id={d.id} className="rp-line flex items-center gap-3 border-b px-4 py-3 last:border-b-0">
              <span className="rp-glyph" aria-hidden="true">{d.id.slice(0, 1).toUpperCase()}</span>
              <div className="min-w-0 flex-1">
                <div className="font-medium"><span className="rp-mono">{short(d.id)}</span>{d.this_device ? ` · ${T.you}` : ""}{d.root ? ` · ${T.root}` : ""}</div>
                <div className="rp-muted text-sm">
                  {T.approvedBy} <span className="rp-mono">{short(d.approved_by)}</span>
                  {d.revoked_by ? <> · {T.removedBy} <span className="rp-mono">{short(d.revoked_by)}</span></> : null}
                </div>
              </div>
              <span className="rp-tag" data-tone={d.status === "active" ? undefined : "idle"}>{d.status === "active" ? T.active : T.revoked}</span>
              {d.status === "active" && !d.this_device ? (
                <Button variant="danger" size="sm" data-testid="device-revoke" aria-label={`${T.revoke} ${short(d.id)}`} onClick={() => setConfirm(d)}>{T.revoke}</Button>
              ) : null}
            </div>
          ))}
        </div>
      ) : null}
      {confirm ? <ConfirmDialog danger title={T.revokeTitle} description={`${short(confirm.id)}. ${T.revokeBody}`} confirmLabel={T.revoke} cancelLabel={T.cancel} onConfirm={() => revoke(confirm)} onCancel={() => setConfirm(undefined)} /> : null}
    </>
  );
}

type PairStep = "request" | "invite" | "waiting" | "offer" | "reveal" | "code" | "draft" | "bundle" | "done";

/** How often the engine is asked for the new device's next message while the relay carries the pairing. */
export const PAIR_POLL_MS = 2_000;

/** The text of a pairing message, to carry to the other device as it is. */
const wire = (message: object): string => JSON.stringify(message);

function parseMessage(raw: string): PairingMessage | undefined {
  try {
    const value: unknown = JSON.parse(raw.trim());
    return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as PairingMessage) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Pairing, approver side. Either the sync server carries the messages (the new device pastes an invitation) or the
 * person carries them by hand, and the person compares a six-digit code. The code is what authorises the new device:
 * a message carried by anything in between cannot make the two codes agree.
 */
function Pair() {
  const guard = useVaultGuard();
  const [step, setStep] = useState<PairStep>("request");
  const [session, setSession] = useState("");
  const [relayed, setRelayed] = useState(false);
  const [input, setInput] = useState("");
  const [typed, setTyped] = useState("");
  const [out, setOut] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [copied, setCopied] = useState(false);

  const reset = useCallback(() => { setStep("request"); setSession(""); setRelayed(false); setInput(""); setTyped(""); setOut(""); setCode(""); setNotice(""); setCopied(false); }, []);

  /** A refusal that ends the session sends the person back to the start with the reason. */
  const failure = useCallback((message: string, e?: unknown) => {
    const c = e instanceof EngineError ? e.code : "";
    if (c === "pairing_burned") { reset(); setNotice(T.pair.burned); }
    else if (c === "pairing_unknown") { reset(); setNotice(T.pair.unknown); }
    else if (c === "pairing_expired") { reset(); setNotice(T.pair.expired); }
    else if (c === "not_configured") setNotice(T.pair.noHost);
    else setNotice(message || T.failed);
  }, [reset]);

  const run = async (work: () => Promise<void>) => {
    setBusy(true); setNotice("");
    try {
      // A `locked` refusal goes to the guard (back to the unlock screen); any other refusal is shown here.
      await guard(async () => { try { await work(); } catch (e) { if (isLocked(e)) throw e; failure(e instanceof Error ? e.message : String(e), e); } }, (m) => setNotice(m));
    } finally { setBusy(false); }
  };

  // Through the sync server the engine does the sending; this only asks it to move on and shows what it reports.
  useEffect(() => {
    if (!relayed || !session || (step !== "invite" && step !== "waiting")) return undefined;
    let live = true;
    const tick = () => {
      void guard(async () => {
        try {
          const r = await sync.pairPoll(session);
          if (!live) return;
          if (r.step === "code" && r.code) { setCode(r.code); setNotice(""); setStep("code"); }
          else if (r.step === "done") { setNotice(""); setStep("done"); }
        } catch (e) {
          if (isLocked(e)) throw e;
          if (live) failure(e instanceof Error ? e.message : String(e), e);
        }
      }, (m) => setNotice(m));
    };
    tick();
    const timer = window.setInterval(tick, PAIR_POLL_MS);
    return () => { live = false; window.clearInterval(timer); };
  }, [relayed, session, step, guard, failure]);

  const next = (to: PairStep) => { setInput(""); setStep(to); };

  const invite = () => void run(async () => { const r = await sync.pairInvite(); setSession(r.session); setRelayed(true); setOut(r.invitation); setCopied(false); next("invite"); });
  const begin = () => {
    const request = parseMessage(input);
    if (!request) { setNotice(T.pair.notJson); return; }
    void run(async () => { const r = await sync.pairBegin(request); setSession(r.session); setOut(wire(r.offer)); next("offer"); });
  };
  const reveal = () => {
    const message = parseMessage(input);
    if (!message) { setNotice(T.pair.notJson); return; }
    void run(async () => { const r = await sync.pairReveal(session, message); setCode(r.code); next("code"); });
  };
  const check = () => void run(async () => {
    const r = await sync.pairCode(session, typed);
    setTyped(""); setCopied(false);
    if (relayed) { next("waiting"); } else { setOut(wire(r.draft)); next("draft"); }
  });
  const finish = () => void run(async () => {
    const r = await sync.pairFinish(session, input.trim());
    setCopied(false);
    if (r.bundle) { setOut(wire(r.bundle)); next("bundle"); } else { setOut(""); next("done"); }
  });
  const copy = () => void guard(async () => { await copyText(out); setCopied(true); });

  return (
    <>
      <SectionTitle>{T.pairTitle}</SectionTitle>
      <section className="rp-panel flex flex-col gap-4 p-5" data-testid="pair" data-step={step} aria-label={T.pairTitle}>
        <p className="rp-muted m-0 text-sm">{T.pair.intro}</p>
        {notice ? <Notice tone="bad" data-testid="pair-notice">{notice}</Notice> : null}

        {step === "request" ? (
          <FormStack>
            <div className="flex flex-col gap-2">
              <div><Button variant="primary" data-testid="pair-invite" disabled={busy} onClick={invite}>{T.pair.viaServer}</Button></div>
              <p className="rp-muted m-0 text-sm">{T.pair.serverNote}</p>
            </div>
            <p className="m-0">{T.pair.byHand}</p>
            <p className="m-0">{T.pair.stepRequest}</p>
            <Field label={T.pair.request}>{(f) => (<Textarea {...f} data-testid="pair-request" className="rp-mono" rows={3} spellCheck={false} value={input} onChange={(e) => setInput(e.target.value)} />)}</Field>
            <div><Button variant="secondary" data-testid="pair-begin" disabled={busy || input.trim() === ""} onClick={begin}>{T.pair.begin}</Button></div>
          </FormStack>
        ) : null}

        {step === "invite" ? (
          <FormStack>
            <p className="m-0">{T.pair.stepInvite}</p>
            <Field label={T.pair.invitation}>{(f) => (<Textarea {...f} data-testid="pair-invitation" className="rp-mono" rows={3} readOnly spellCheck={false} value={out} />)}</Field>
            <p className="rp-muted m-0 text-sm" role="status" aria-live="polite">{T.pair.waitingRequest}</p>
            <div className="flex gap-2">
              <Button variant="secondary" data-testid="pair-copy" onClick={copy}>{copied ? T.pair.copied : T.pair.copy}</Button>
              <Button variant="secondary" data-testid="pair-cancel" onClick={reset}>{T.pair.cancel}</Button>
            </div>
          </FormStack>
        ) : null}

        {step === "waiting" ? (
          <FormStack>
            <p className="m-0" role="status" aria-live="polite" data-testid="pair-waiting">{T.pair.waitingSignature}</p>
            <div><Button variant="secondary" data-testid="pair-cancel" onClick={reset}>{T.pair.cancel}</Button></div>
          </FormStack>
        ) : null}

        {step === "offer" ? (
          <FormStack>
            <p className="m-0">{T.pair.stepOffer}</p>
            <Field label={T.pair.offer}>{(f) => (<Textarea {...f} data-testid="pair-offer" className="rp-mono" rows={3} readOnly spellCheck={false} value={out} />)}</Field>
            <div className="flex gap-2">
              <Button variant="secondary" data-testid="pair-copy" onClick={copy}>{copied ? T.pair.copied : T.pair.copy}</Button>
              <Button variant="primary" data-testid="pair-next" onClick={() => { setCopied(false); next("reveal"); }}>{T.pair.begin}</Button>
            </div>
          </FormStack>
        ) : null}

        {step === "reveal" ? (
          <FormStack>
            <p className="m-0">{T.pair.stepReveal}</p>
            <Field label={T.pair.reveal}>{(f) => (<Textarea {...f} data-testid="pair-reveal" className="rp-mono" rows={3} spellCheck={false} value={input} onChange={(e) => setInput(e.target.value)} />)}</Field>
            <div><Button variant="primary" data-testid="pair-show-code" disabled={busy || input.trim() === ""} onClick={reveal}>{T.pair.showCode}</Button></div>
          </FormStack>
        ) : null}

        {step === "code" ? (
          <FormStack>
            <p className="m-0">{T.pair.stepCode}</p>
            <div>
              <div className="rp-muted text-xs">{T.pair.code}</div>
              <div className="rp-mono text-2xl font-semibold" data-testid="pair-code" aria-label={`${T.pair.code}: ${code.split("").join(" ")}`}>{code}</div>
            </div>
            <Notice tone="info">{T.pair.codeNote}</Notice>
            <Field label={T.pair.typed}>{(f) => (<Input {...f} data-testid="pair-typed" className="rp-mono" inputMode="numeric" autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} />)}</Field>
            <div className="flex gap-2">
              <Button variant="secondary" data-testid="pair-cancel" onClick={reset}>{T.pair.cancel}</Button>
              <Button variant="primary" data-testid="pair-check" disabled={busy || typed.trim() === ""} onClick={check}>{T.pair.check}</Button>
            </div>
          </FormStack>
        ) : null}

        {step === "draft" ? (
          <FormStack>
            <p className="m-0">{T.pair.stepDraft}</p>
            <Field label={T.pair.draft}>{(f) => (<Textarea {...f} data-testid="pair-draft" className="rp-mono" rows={3} readOnly spellCheck={false} value={out} />)}</Field>
            <div><Button variant="secondary" data-testid="pair-copy" onClick={copy}>{copied ? T.pair.copied : T.pair.copy}</Button></div>
            <Field label={T.pair.signature}>{(f) => (<Input {...f} data-testid="pair-signature" className="rp-mono" autoComplete="off" spellCheck={false} value={input} onChange={(e) => setInput(e.target.value)} />)}</Field>
            <div className="flex gap-2">
              <Button variant="secondary" data-testid="pair-cancel" onClick={reset}>{T.pair.cancel}</Button>
              <Button variant="primary" data-testid="pair-finish" disabled={busy || input.trim() === ""} onClick={finish}>{T.pair.finish}</Button>
            </div>
          </FormStack>
        ) : null}

        {step === "bundle" ? (
          <FormStack>
            <p className="m-0">{T.pair.stepBundle}</p>
            <Field label={T.pair.bundle}>{(f) => (<Textarea {...f} data-testid="pair-bundle" className="rp-mono" rows={4} readOnly spellCheck={false} value={out} />)}</Field>
            <div className="flex gap-2">
              <Button variant="secondary" data-testid="pair-copy" onClick={copy}>{copied ? T.pair.copied : T.pair.copy}</Button>
              <Button variant="primary" data-testid="pair-bundle-done" onClick={() => { setOut(""); next("done"); }}>{T.pair.begin}</Button>
            </div>
          </FormStack>
        ) : null}

        {step === "done" ? (
          <div className="flex flex-col gap-3">
            <Notice tone="info" data-testid="pair-done">{T.pair.done}</Notice>
            <div><Button variant="secondary" data-testid="pair-again" onClick={reset}>{T.pair.again}</Button></div>
          </div>
        ) : null}
      </section>
    </>
  );
}
