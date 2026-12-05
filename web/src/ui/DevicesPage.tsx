import { COPY } from "./copy";
import PrfPanel from "../enroll/PrfPanel";
import { useSession } from "./session";

/**
 * Stub. Device enrollment, the signed roster and revocation are W3-07 and W3-01; until they land this page only says
 * what this browser is and that sync is off. It shows no key, no fingerprint and nothing it cannot back up.
 */
export default function DevicesPage() {
  const { account } = useSession();
  return (
    <section className="rp-stack" data-testid="devices-page">
      <h1>{COPY.web.devicesTitle}</h1>
      <p className="rp-muted">{COPY.web.devicesBody}</p>
      <div className="rp-panel rp-stack">
        <div><div className="rp-muted rp-small">{COPY.web.thisBrowser}</div><div>{COPY.web.sessionNote}</div></div>
        {account ? <div><div className="rp-muted rp-small">{COPY.web.accountId}</div><div className="rp-mono rp-break">{account}</div></div> : null}
        <div><div className="rp-muted rp-small">{COPY.web.sync}</div><div>{COPY.web.syncNotConfigured}. {COPY.web.syncOff}</div></div>
      </div>
      <PrfPanel />
    </section>
  );
}
