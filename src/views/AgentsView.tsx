import { Button, DescriptionList, EmptyState, Notice, SectionTitle } from "@rightkit/react-shell/react";
import { COPY } from "../copy";
import type { ApprovalRequest, Principal, Receipt } from "../fixtures/synthetic";

const T = COPY.agents;
export type AgentsSection = "approvals" | "principals" | "activity";

/** Approvals, paired agents and redacted receipts. An approval names one action, host, method and path; no secret is shown. */
export default function AgentsView({ section, pending, principals, receipts }: { section: AgentsSection; pending: readonly ApprovalRequest[]; principals: readonly Principal[]; receipts: readonly Receipt[] }) {
  return (
    <div className="h-full overflow-y-auto p-6" data-testid={`agents-${section}`}>
      <div className="mx-auto flex max-w-3xl flex-col gap-4">
        {section === "approvals" ? (
          <>
            <SectionTitle>{T.pendingTitle}</SectionTitle>
            {pending.length === 0 ? <EmptyState title={T.none}>{T.noneBody}</EmptyState> : pending.map((req) => (
              <article key={req.id} className="rp-panel flex flex-col gap-4 p-5" data-testid="approval-card">
                <header className="flex items-center gap-3">
                  <span className="rp-glyph" aria-hidden="true">{req.principal.slice(0, 1)}</span>
                  <div className="min-w-0 flex-1">
                    <div className="font-medium">{req.principal}</div>
                    <div className="rp-muted text-sm">{req.expires}</div>
                  </div>
                </header>
                <DescriptionList
                  dense
                  items={[
                    { label: T.action, value: <span className="rp-mono">{req.action}</span> },
                    { label: T.host, value: <span className="rp-mono">{req.host}</span> },
                    { label: T.method, value: <span className="rp-mono">{req.method}</span> },
                    { label: T.path, value: <span className="rp-mono">{req.path}</span> },
                    { label: T.item, value: req.item },
                  ]}
                />
                <Notice tone="info">{T.promise}</Notice>
                <div className="flex justify-end gap-2">
                  <Button variant="secondary">{T.deny}</Button>
                  <Button variant="primary">{T.approve}</Button>
                </div>
              </article>
            ))}
          </>
        ) : null}

        {section === "principals" ? (
          <>
            <div className="flex items-center justify-between">
              <SectionTitle>{T.principalsTitle}</SectionTitle>
              <Button variant="danger" size="sm">{T.pauseAll}</Button>
            </div>
            <div className="rp-panel">
              {principals.map((p) => (
                <div key={p.id} className="rp-line flex items-center gap-3 border-b px-4 py-3 last:border-b-0">
                  <span className="rp-glyph" aria-hidden="true">{p.name.slice(0, 1)}</span>
                  <div className="min-w-0 flex-1">
                    <div className="font-medium">{p.name}</div>
                    <div className="rp-muted text-sm">{p.lane} · {p.grants} {T.grants}</div>
                  </div>
                  <span className="rp-tag" data-tone={p.state === "active" ? undefined : "idle"}>{p.state === "active" ? T.active : T.paused}</span>
                </div>
              ))}
            </div>
          </>
        ) : null}

        {section === "activity" ? (
          <>
            <SectionTitle>{T.activityTitle}</SectionTitle>
            <div className="rp-panel">
              {receipts.map((r) => (
                <div key={r.id} className="rp-line flex items-center gap-3 border-b px-4 py-3 last:border-b-0">
                  <span className="rp-faint w-20 flex-none text-sm">{r.when}</span>
                  <div className="min-w-0 flex-1">
                    <div><span className="rp-mono">{r.action}</span> <span className="rp-muted">· {r.host}</span></div>
                    <div className="rp-muted text-sm">{r.principal}</div>
                  </div>
                  <span className="rp-tag" data-tone={r.result === "allowed" ? undefined : "bad"}>{r.result === "allowed" ? T.allowed : T.denied}</span>
                </div>
              ))}
            </div>
          </>
        ) : null}
      </div>
    </div>
  );
}
