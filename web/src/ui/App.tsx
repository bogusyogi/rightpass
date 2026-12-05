import { useEffect, useState } from "react";
import { enrollClient } from "../enroll/client";
import EnrollScreen from "../enroll/EnrollScreen";
import RevokedGate from "../enroll/RevokedGate";
import { COPY } from "./copy";
import DevicesPage from "./DevicesPage";
import { SessionProvider, useSession } from "./session";
import UnlockScreen from "./UnlockScreen";
import VaultScreen from "./VaultScreen";

function Shell() {
  const { phase, lock } = useSession();
  const [page, setPage] = useState<"vault" | "devices">("vault");

  // A lock ends any passkey or pairing session held in the enroll worker.
  useEffect(() => { if (phase === "locked") enrollClient.stop(); }, [phase]);

  if (phase === "loading") return <main className="rp-center"><p className="rp-muted" role="status">…</p></main>;
  if (phase === "unsupported") return <main className="rp-center"><h1>{COPY.app}</h1><p className="rp-notice" data-tone="bad" role="alert">{COPY.web.unsupported}</p></main>;
  if (phase === "unenrolled") return <EnrollScreen />;
  if (phase === "locked") return <UnlockScreen creating={false} />;

  return (
    <div className="rp-app">
      <header className="rp-bar">
        <strong>{COPY.app}</strong>
        <nav className="rp-row-plain" aria-label={COPY.app}>
          <button className="rp-btn" data-variant="ghost" aria-current={page === "vault"} onClick={() => setPage("vault")}>{COPY.nav.all}</button>
          <button className="rp-btn" data-variant="ghost" aria-current={page === "devices"} onClick={() => setPage("devices")}>{COPY.web.devicesTitle}</button>
        </nav>
        <span className="rp-grow" />
        <span className="rp-tag" data-testid="lock-state">{COPY.titlebar.unlocked}</span>
        <button className="rp-btn" data-testid="lock" onClick={() => lock()}>{COPY.titlebar.lock}</button>
      </header>
      <main className="rp-main">{page === "vault" ? <VaultScreen /> : <DevicesPage />}</main>
    </div>
  );
}

export default function App() {
  return <SessionProvider><RevokedGate><Shell /></RevokedGate></SessionProvider>;
}
