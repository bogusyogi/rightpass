import { useCallback, useEffect, useState } from "react";
import { Button, Checkbox, ConfirmDialog, EmptyState, Field, FormStack, Input, Notice, SectionTitle, Select, Textarea } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import { copyText } from "../lib/clipboard";
import { EngineError, isLocked } from "../lib/engine";
import { useVaultGuard } from "../lib/session";
import { vault, type ItemSummary } from "../lib/vault";
import { workloads, type AgentInput, type ConnectorInfo, type WireMessage, type Workload } from "../lib/workloads";

const T = COPY.workloads;

const stamp = (unix: number) => new Date(unix * 1000).toLocaleString();
/** The text of a message, to carry to the machine as it is. */
const wire = (message: object): string => JSON.stringify(message);

function parseMessage(raw: string): WireMessage | undefined {
  try {
    const value: unknown = JSON.parse(raw.trim());
    return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as WireMessage) : undefined;
  } catch {
    return undefined;
  }
}

interface ServiceDraft { alias: string; connector: string; itemId: string; field: string; actions: string[]; uses: string }
interface AgentDraft { name: string; harness: string; executable: string; user: string; services: ServiceDraft[] }

const newService = (connectors: readonly ConnectorInfo[]): ServiceDraft => ({ alias: "", connector: connectors[0]?.id ?? "", itemId: "", field: "", actions: [], uses: "100" });
const newAgent = (connectors: readonly ConnectorInfo[]): AgentDraft => ({ name: "", harness: "", executable: "", user: "", services: [newService(connectors)] });

const serviceReady = (s: ServiceDraft) => s.alias.trim() !== "" && s.connector !== "" && s.itemId !== "" && s.field !== "" && s.actions.length > 0 && Number.isInteger(Number(s.uses)) && Number(s.uses) > 0;
const agentReady = (a: AgentDraft) => a.name.trim() !== "" && a.executable.trim() !== "" && a.services.length > 0 && a.services.every(serviceReady);

/** What the engine takes: one alias per service and one standing grant per ticked action. */
const toInput = (a: AgentDraft): AgentInput => ({
  name: a.name.trim(),
  harness: a.harness.trim(),
  executable: a.executable.trim(),
  ...(a.user.trim() === "" ? {} : { user: a.user.trim() }),
  aliases: a.services.map((s) => ({ alias: s.alias.trim(), connector: s.connector, item_id: s.itemId, secret_field: s.field })),
  grants: a.services.flatMap((s) => s.actions.map((operation) => ({ alias: s.alias.trim(), operation, uses: Number(s.uses) }))),
});

type Step = "list" | "request" | "offer" | "reveal" | "scope" | "package";

/**
 * Workloads: the machines enrolled to run agents unattended. Enrolling is a short-code ceremony, as pairing a device is;
 * what the machine receives is a signed credential and individual credentials sealed to its own key. Nothing here shows or
 * asks for a secret.
 */
export default function WorkloadsPanel() {
  return (
    <>
      <SectionTitle>{T.title}</SectionTitle>
      <p className="rp-muted m-0 text-sm">{T.intro}</p>
      <WorkloadList />
      <Enroll />
    </>
  );
}

function WorkloadList() {
  const guard = useVaultGuard();
  const [list, setList] = useState<readonly Workload[]>([]);
  const [seq, setSeq] = useState(0);
  const [loaded, setLoaded] = useState(false);
  const [confirm, setConfirm] = useState<Workload | undefined>();
  const [listText, setListText] = useState<string | undefined>();
  const [copied, setCopied] = useState(false);
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    const next = await guard(() => workloads.list(), setNotice);
    if (next) { setList(next.workloads); setSeq(next.revocation_seq); setLoaded(true); }
  }, [guard]);
  useEffect(() => { void load(); }, [load]);

  const revoke = (w: Workload) => {
    setConfirm(undefined); setNotice(""); setCopied(false);
    void guard(async () => { const r = await workloads.revoke(w.id); setListText(r.document); await load(); }, () => setNotice(T.failed));
  };
  const toggleList = () => {
    if (listText !== undefined) { setListText(undefined); return; }
    setCopied(false);
    void guard(async () => { setListText((await workloads.revocations()).document); }, () => setNotice(T.failed));
  };
  const copy = () => void guard(async () => { if (listText) { await copyText(listText); setCopied(true); } });

  return (
    <>
      <SectionTitle>{T.listTitle}</SectionTitle>
      {notice ? <Notice tone="bad" data-testid="workloads-notice">{notice}</Notice> : null}
      {loaded && list.length === 0 ? <EmptyState title={T.none}>{T.noneBody}</EmptyState> : null}
      {list.length > 0 ? (
        <div className="rp-panel" role="list" aria-label={T.listTitle}>
          {list.map((w) => (
            <div key={w.id} role="listitem" data-testid="workload-row" data-status={w.status} className="rp-line flex items-center gap-3 border-b px-4 py-3 last:border-b-0">
              <span className="rp-glyph" aria-hidden="true">{w.label.slice(0, 1)}</span>
              <div className="min-w-0 flex-1">
                <div className="font-medium">{w.label}</div>
                <div className="rp-muted text-sm">{T.expires} {stamp(w.expires_at)}{w.revoked_at ? ` · ${T.revokedOn} ${stamp(w.revoked_at)}` : ""}</div>
                <div className="rp-muted text-sm">{T.agents}: {w.agents.length ? w.agents.join(", ") : "-"} · {T.services}: {w.services}</div>
              </div>
              <span className="rp-tag" data-tone={w.status === "active" ? undefined : w.status === "revoked" ? "bad" : "idle"}>{T.status[w.status]}</span>
              {w.status === "revoked" ? null : <Button variant="danger" size="sm" data-testid="workload-revoke" aria-label={`${T.revoke} ${w.label}`} onClick={() => setConfirm(w)}>{T.revoke}</Button>}
            </div>
          ))}
        </div>
      ) : null}
      <p className="rp-muted m-0 text-sm">{T.listNote}</p>
      <div className="flex items-center gap-3">
        <Button variant="secondary" size="sm" data-testid="revocations-toggle" onClick={toggleList}>{listText === undefined ? T.revocationShow : T.revocationHide}</Button>
        <span className="rp-muted text-sm">{T.revocationSeq}: {seq}</span>
      </div>
      {listText !== undefined ? (
        <section className="rp-panel flex flex-col gap-3 p-5" data-testid="revocations" aria-label={T.revocationTitle}>
          <p className="rp-muted m-0 text-sm">{T.revocationNote}</p>
          <Field label={T.revocationDoc}>{(f) => (<Textarea {...f} data-testid="revocations-document" className="rp-mono" rows={4} readOnly spellCheck={false} value={listText} />)}</Field>
          <div><Button variant="secondary" data-testid="revocations-copy" onClick={copy}>{copied ? T.copied : T.copy}</Button></div>
        </section>
      ) : null}
      {confirm ? <ConfirmDialog danger title={T.revokeTitle} description={`${confirm.label}. ${T.revokeBody}`} confirmLabel={T.revoke} cancelLabel={T.cancel} onConfirm={() => revoke(confirm)} onCancel={() => setConfirm(undefined)} /> : null}
    </>
  );
}

function Enroll() {
  const guard = useVaultGuard();
  const [step, setStep] = useState<Step>("list");
  const [session, setSession] = useState("");
  const [label, setLabel] = useState("");
  const [input, setInput] = useState("");
  const [out, setOut] = useState("");
  const [code, setCode] = useState("");
  const [typed, setTyped] = useState("");
  const [days, setDays] = useState("30");
  const [grace, setGrace] = useState("60");
  const [agents, setAgents] = useState<AgentDraft[]>([]);
  const [connectors, setConnectors] = useState<readonly ConnectorInfo[]>([]);
  const [items, setItems] = useState<readonly ItemSummary[]>([]);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [copied, setCopied] = useState(false);

  const reset = useCallback(() => { setStep("list"); setSession(""); setLabel(""); setInput(""); setOut(""); setCode(""); setTyped(""); setAgents([]); setNotice(""); setCopied(false); }, []);

  /** A refusal that ends the session sends the person back to the start with the reason. */
  const failure = useCallback((message: string, e?: unknown) => {
    const c = e instanceof EngineError ? e.code : "";
    if (c === "pairing_unknown") { reset(); setNotice(T.unknown); }
    else if (c === "pairing" && /too many/i.test(message)) { reset(); setNotice(T.burned); }
    else setNotice(message || T.failed);
  }, [reset]);

  const run = async (work: () => Promise<void>) => {
    setBusy(true); setNotice("");
    try {
      // A `locked` refusal goes to the guard (back to the unlock screen); any other refusal is shown here.
      await guard(async () => { try { await work(); } catch (e) { if (isLocked(e)) throw e; failure(e instanceof Error ? e.message : String(e), e); } }, (m) => setNotice(m));
    } finally { setBusy(false); }
  };

  const next = (to: Step) => { setInput(""); setCopied(false); setStep(to); };

  const start = () => void run(async () => {
    const [known, all] = await Promise.all([workloads.catalog(), vault.list()]);
    setConnectors(known);
    setItems(all.filter((i) => i.kind === "api_credential"));
    setAgents([newAgent(known)]);
    next("request");
  });
  const begin = () => {
    const request = parseMessage(input);
    if (!request) { setNotice(T.notJson); return; }
    void run(async () => { const r = await workloads.begin(request); setSession(r.session); setLabel(r.label); setOut(wire(r.offer)); next("offer"); });
  };
  const reveal = () => {
    const message = parseMessage(input);
    if (!message) { setNotice(T.notJson); return; }
    void run(async () => { const r = await workloads.reveal(session, message); setCode(r.code); next("scope"); });
  };
  const ready = /^\d{6}$/.test(typed.trim()) && agents.length > 0 && agents.every(agentReady) && Number.isInteger(Number(days)) && Number(days) >= 1 && Number(days) <= 90 && Number.isInteger(Number(grace)) && Number(grace) >= 1 && Number(grace) <= 1440;
  const issue = () => void run(async () => {
    const r = await workloads.issue({ session, code: typed.trim(), days: Number(days), grace_minutes: Number(grace), principals: agents.map(toInput) });
    setTyped(""); setOut(r.package); next("package");
  });
  const copy = () => void guard(async () => { await copyText(out); setCopied(true); });

  const patchAgent = (index: number, patch: Partial<AgentDraft>) => setAgents((list) => list.map((a, i) => (i === index ? { ...a, ...patch } : a)));
  const patchService = (agent: number, service: number, patch: Partial<ServiceDraft>) =>
    setAgents((list) => list.map((a, i) => (i === agent ? { ...a, services: a.services.map((s, j) => (j === service ? { ...s, ...patch } : s)) } : a)));

  return (
    <>
      <SectionTitle>{T.enrollTitle}</SectionTitle>
      <section className="rp-panel flex flex-col gap-4 p-5" data-testid="enroll" data-step={step} aria-label={T.enrollTitle}>
        {notice ? <Notice tone="bad" data-testid="enroll-notice">{notice}</Notice> : null}

        {step === "list" ? (
          <>
            <p className="rp-muted m-0 text-sm">{T.enrollIntro}</p>
            <div><Button variant="primary" data-testid="enroll-start" disabled={busy} onClick={start}>{T.enrollTitle}</Button></div>
          </>
        ) : null}

        {step === "request" ? (
          <>
            <p className="m-0">{T.step1}</p>
            <Field label={T.request}>{(f) => (<Textarea {...f} data-testid="enroll-request" className="rp-mono" rows={3} spellCheck={false} value={input} onChange={(e) => setInput(e.target.value)} />)}</Field>
            <div className="flex justify-end gap-2">
              <Button variant="secondary" data-testid="enroll-cancel" onClick={reset}>{T.cancel}</Button>
              <Button variant="primary" data-testid="enroll-begin" disabled={busy || input.trim() === ""} onClick={begin}>{T.begin}</Button>
            </div>
          </>
        ) : null}

        {step === "offer" ? (
          <>
            <p className="m-0">{T.step2}</p>
            <Field label={T.offer}>{(f) => (<Textarea {...f} data-testid="enroll-offer" className="rp-mono" rows={3} readOnly spellCheck={false} value={out} />)}</Field>
            <div className="flex justify-end gap-2">
              <Button variant="secondary" data-testid="enroll-copy" onClick={copy}>{copied ? T.copied : T.copy}</Button>
              <Button variant="secondary" data-testid="enroll-cancel" onClick={reset}>{T.cancel}</Button>
              <Button variant="primary" data-testid="enroll-next" onClick={() => next("reveal")}>{T.next}</Button>
            </div>
          </>
        ) : null}

        {step === "reveal" ? (
          <>
            <p className="m-0">{T.step3}</p>
            <Field label={T.reveal}>{(f) => (<Textarea {...f} data-testid="enroll-reveal" className="rp-mono" rows={3} spellCheck={false} value={input} onChange={(e) => setInput(e.target.value)} />)}</Field>
            <div className="flex justify-end gap-2">
              <Button variant="secondary" data-testid="enroll-cancel" onClick={reset}>{T.cancel}</Button>
              <Button variant="primary" data-testid="enroll-show-code" disabled={busy || input.trim() === ""} onClick={reveal}>{T.showCode}</Button>
            </div>
          </>
        ) : null}

        {step === "scope" ? (
          <>
            <p className="m-0">{T.step4}</p>
            <div className="rp-panel p-4">
              <div className="rp-muted text-xs">{T.machine}: {label}</div>
              <div className="rp-muted text-xs">{T.code}</div>
              <div className="rp-mono text-2xl font-semibold" data-testid="enroll-code" aria-label={`${T.code}: ${code.split("").join(" ")}`}>{code}</div>
            </div>
            <Notice tone="info">{T.codeNote}</Notice>
            <FormStack>
              <Field label={T.typed}>{(f) => (<Input {...f} data-testid="enroll-typed" className="rp-mono" inputMode="numeric" autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} />)}</Field>
            </FormStack>

            <SectionTitle>{T.agentsTitle}</SectionTitle>
            {items.length === 0 ? <Notice tone="info" data-testid="enroll-no-items">{T.noItems}</Notice> : null}
            {agents.map((agent, a) => (
              <div key={a} className="rp-panel flex flex-col gap-3 p-4" data-testid="enroll-agent">
                <FormStack>
                  <Field label={T.agentName}>{(f) => (<Input {...f} data-testid="agent-name" value={agent.name} onChange={(e) => patchAgent(a, { name: e.target.value })} />)}</Field>
                  <Field label={T.harness}>{(f) => (<Input {...f} data-testid="agent-harness" value={agent.harness} onChange={(e) => patchAgent(a, { harness: e.target.value })} />)}</Field>
                  <Field label={T.executable} note={T.executableNote}>{(f) => (<Input {...f} data-testid="agent-executable" className="rp-mono" spellCheck={false} value={agent.executable} onChange={(e) => patchAgent(a, { executable: e.target.value })} />)}</Field>
                  <Field label={T.user}>{(f) => (<Input {...f} data-testid="agent-user" className="rp-mono" spellCheck={false} value={agent.user} onChange={(e) => patchAgent(a, { user: e.target.value })} />)}</Field>
                </FormStack>
                <div className="font-medium">{T.servicesTitle}</div>
                {agent.services.map((service, s) => {
                  const connector = connectors.find((c) => c.id === service.connector);
                  const item = items.find((i) => i.id === service.itemId);
                  return (
                    <div key={s} className="rp-panel flex flex-col gap-3 p-3" data-testid="enroll-service">
                      <FormStack>
                        <Field label={T.alias}>{(f) => (<Input {...f} data-testid="service-alias" className="rp-mono" spellCheck={false} value={service.alias} onChange={(e) => patchService(a, s, { alias: e.target.value })} />)}</Field>
                        <Field label={T.connector}>{(f) => (<Select {...f} data-testid="service-connector" label={T.connector} value={service.connector} onChange={(v: string) => patchService(a, s, { connector: v, actions: [] })} options={connectors.map((c) => ({ value: c.id, label: c.id }))} />)}</Field>
                        <Field label={T.item}>{(f) => (<Select {...f} data-testid="service-item" label={T.item} value={service.itemId} onChange={(v: string) => patchService(a, s, { itemId: v, field: "" })} options={[{ value: "", label: T.pick }, ...items.map((i) => ({ value: i.id, label: i.title }))]} />)}</Field>
                        <Field label={T.field}>{(f) => (<Select {...f} data-testid="service-field" label={T.field} value={service.field} onChange={(v: string) => patchService(a, s, { field: v })} options={[{ value: "", label: T.pick }, ...(item?.secret_fields ?? []).map((name) => ({ value: name, label: name }))]} />)}</Field>
                        <Field label={T.uses}>{(f) => (<Input {...f} data-testid="service-uses" inputMode="numeric" value={service.uses} onChange={(e) => patchService(a, s, { uses: e.target.value })} />)}</Field>
                      </FormStack>
                      <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
                        <legend className="rp-muted mb-1 p-0 text-sm">{T.actions}</legend>
                        {(connector?.actions ?? []).map((action) => (
                          <Checkbox key={action} label={action} checked={service.actions.includes(action)} onChange={(on: boolean) => patchService(a, s, { actions: on ? [...service.actions, action] : service.actions.filter((x) => x !== action) })} />
                        ))}
                      </fieldset>
                      {agent.services.length > 1 ? <div><Button variant="secondary" size="sm" data-testid="service-remove" onClick={() => patchAgent(a, { services: agent.services.filter((_, j) => j !== s) })}>{T.removeService}</Button></div> : null}
                    </div>
                  );
                })}
                <div className="flex gap-2">
                  <Button variant="secondary" size="sm" data-testid="service-add" onClick={() => patchAgent(a, { services: [...agent.services, newService(connectors)] })}>{T.addService}</Button>
                  {agents.length > 1 ? <Button variant="secondary" size="sm" data-testid="agent-remove" onClick={() => setAgents((list) => list.filter((_, i) => i !== a))}>{T.removeAgent}</Button> : null}
                </div>
              </div>
            ))}
            <div><Button variant="secondary" size="sm" data-testid="agent-add" onClick={() => setAgents((list) => [...list, newAgent(connectors)])}>{T.addAgent}</Button></div>

            <FormStack>
              <Field label={T.days} note={T.daysNote}>{(f) => (<Input {...f} data-testid="enroll-days" inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value)} />)}</Field>
              <Field label={T.grace} note={T.graceNote}>{(f) => (<Input {...f} data-testid="enroll-grace" inputMode="numeric" value={grace} onChange={(e) => setGrace(e.target.value)} />)}</Field>
            </FormStack>
            <Notice tone="info">{T.promise}</Notice>
            <div className="flex justify-end gap-2">
              <Button variant="secondary" data-testid="enroll-cancel" onClick={reset}>{T.cancel}</Button>
              <Button variant="primary" data-testid="enroll-issue" disabled={busy || !ready} onClick={issue}>{T.issue}</Button>
            </div>
          </>
        ) : null}

        {step === "package" ? (
          <>
            <p className="m-0">{T.step5}</p>
            <Field label={T.package}>{(f) => (<Textarea {...f} data-testid="enroll-package" className="rp-mono" rows={4} readOnly spellCheck={false} value={out} />)}</Field>
            <p className="rp-muted m-0 text-sm">{T.doneNote}</p>
            <div className="flex justify-end gap-2">
              <Button variant="secondary" data-testid="enroll-copy" onClick={copy}>{copied ? T.copied : T.copy}</Button>
              <Button variant="primary" data-testid="enroll-done" onClick={() => { reset(); }}>{T.done}</Button>
            </div>
          </>
        ) : null}
      </section>
    </>
  );
}
