import { useState } from "react";
import { api, ApiError } from "../api/client";
import type { Settings, TLSConn, TLSGroupName, TLSHost, TLSHostApp, TLSRisk } from "../api/types";
import { ErrorLine } from "../components";
import { asApiError, useLoad, useNav } from "../hooks";
import { Badge, Bytes, DataTable, Num } from "../ui";
import { rangeFrom, type RangeKey } from "../range";
import { CONFIRM_NOTE, fmtTime } from "../util";

/** Post-quantum key exchange. */

export type Posture = TLSHost["posture"];

const POSTURE: Record<string, { label: string; tone?: "amber" | "red" | "green"; title: string }> = {
  pq: {
    label: "Post-quantum",
    tone: "green",
    title: "A post-quantum (ML-KEM) key exchange",
  },
  classical: {
    label: "Classical",
    tone: "amber",
    title: "TLS 1.3 with a classical key exchange: not post-quantum",
  },
  legacy: {
    label: "TLS 1.2 or older",
    tone: "red",
    title: "TLS 1.2 or older: no post-quantum key exchange exists",
  },
  mixed: {
    label: "Mixed",
    tone: "amber",
    title: "Connections to this host differ (see the drawer)",
  },
  resumed: {
    label: "Resumed",
    title: "Resumed sessions: no new key exchange was seen",
  },
  unknown: { label: "Unknown", title: "The server's handshake was not seen" },
};

export const POSTURE_FILTERS: { value: string; label: string }[] = [
  { value: "", label: "Any key exchange" },
  { value: "pq", label: "Post-quantum" },
  { value: "classical", label: "Classical" },
  { value: "legacy", label: "TLS 1.2 or older" },
  { value: "mixed", label: "Mixed" },
  { value: "unknown", label: "Unknown" },
];

export function PostureBadge({ posture }: { posture?: string }) {
  if (!posture) return <span className="muted">—</span>;
  const p = POSTURE[posture];
  return p ? (
    <Badge tone={p.tone} title={p.title}>
      {p.label}
    </Badge>
  ) : (
    <Badge>{posture}</Badge>
  );
}

const LEG: Record<string, string> = {
  passthrough: "The app's own handshake (not intercepted)",
  mitm: "Intercepted: Greywatch's handshake to the server, a copy of the app's ClientHello",
  mitm_go: "Intercepted: Greywatch's own handshake to the server (Go); the offer below is the app's",
};

function Groups({ gs }: { gs: TLSGroupName[] }) {
  if (gs.length === 0) return <span className="muted">none</span>;
  return (
    <>
      {gs.map((g, i) => (
        <span key={`${i}/${g.code}`}>
          {i > 0 && ", "}
          <span className={g.pq ? "green mono" : "mono"} title={`0x${g.code.toString(16).padStart(4, "0")}`}>
            {g.name}
          </span>
        </span>
      ))}
    </>
  );
}

/** The detail panel of one connection's key exchange (GET /v1/tls/conn). */
/**
 * What a detail is for: a connection (its net_tls row: GET /v1/tls/conn), or
 * the connection that carried one HTTP request (GET /v1/http/{day}/{id}/tls;
 * no "at risk" part).
 */
export type KexSource = { ts: number; session: string; conn: string } | { day: string; id: number };

export function KexDetail(src: KexSource) {
  const go = useNav();
  const key = "day" in src ? `http/${src.day}/${src.id}` : `conn/${src.ts}/${src.session}/${src.conn}`;
  const d = useLoad(
    () =>
      "day" in src
        ? api.get<TLSConn>(`/v1/http/${encodeURIComponent(src.day)}/${src.id}/tls`)
        : api.get<TLSConn>("/v1/tls/conn", { ts: src.ts, session: src.session, conn: src.conn }),
    [key],
  );
  const [acceptErr, setAcceptErr] = useState<ApiError>();
  const c = d.data;
  if (!c) return <ErrorLine error={d.error} />;
  // "Don't alert for this host" (Settings.pq_ignore_hosts): the host's
  // stored alerts go too.
  const accept = async () => {
    try {
      const st = await api.get<Settings>("/v1/settings");
      const hosts = st.pq_ignore_hosts ?? [];
      if (!hosts.includes(c.host))
        await api.put<Settings>("/v1/settings", { ...st, pq_ignore_hosts: [...hosts, c.host] });
      setAcceptErr(undefined);
      d.reload();
    } catch (err) {
      setAcceptErr(asApiError(err));
    }
  };
  const e = c.explain;
  const info = c.info;
  const notPQ = c.posture === "classical" || c.posture === "legacy";
  const appLegClassical = info.leg === "mitm_go" && c.posture === "pq" && e && !e.offers_pq;
  return (
    <div className="kex">
      <p>
        <PostureBadge posture={c.posture} /> {c.summary}
      </p>
      {e?.cause && <p className="note">{e.cause}</p>}
      {appLegClassical && <p className="note">The app offers no post-quantum group; Greywatch's handshake added it.</p>}
      {c.alert && c.host && (
        <p>
          <button onClick={() => void accept()} title="Settings → Decryption lists the accepted hosts">
            Don't alert for this host
          </button>{" "}
          <span className="muted small">The key exchange is still recorded. {CONFIRM_NOTE}</span>
        </p>
      )}
      <ErrorLine error={acceptErr} />
      {notPQ && (
        <p className="muted small">
          Someone who records this traffic now could decrypt it later with a quantum computer. The connection is safe
          against attacks today.
        </p>
      )}
      <h3>Connection</h3>
      <dl className="kv">
        <dt>App</dt>
        <dd className="mono">{c.exe}</dd>
        <dt>Host</dt>
        <dd>
          {c.host || c.ip}
          {c.port > 0 && <span className="muted">:{c.port}</span>}
        </dd>
        <dt>Transport</dt>
        <dd>{c.protocol === "udp" ? "QUIC" : "TCP"}</dd>
        <dt>Time</dt>
        <dd>{fmtTime(c.ts)}</dd>
        <dt>Where seen</dt>
        <dd>{LEG[info.leg] ?? info.leg}</dd>
      </dl>
      <h3>Key exchange</h3>
      <dl className="kv">
        <dt>Version</dt>
        <dd>{e?.version || <span className="muted">not seen</span>}</dd>
        <dt>Group picked</dt>
        <dd>
          {e?.group ? <span className="mono">{e.group}</span> : <span className="muted">not seen</span>}
          {e?.draft && <span className="muted small"> (pre-standard Kyber draft)</span>}
        </dd>
        <dt>Retry</dt>
        <dd>{info.hrr ? "The server asked for another group (HelloRetryRequest)" : "No"}</dd>
        {info.psk && (
          <>
            <dt>Resumed</dt>
            <dd>Yes (a session ticket)</dd>
          </>
        )}
      </dl>
      {e && (
        <>
          <h3>The app's offer</h3>
          <dl className="kv">
            <dt>Groups</dt>
            <dd>
              <Groups gs={e.offered} />
            </dd>
            <dt>Key shares</dt>
            <dd>
              <Groups gs={e.key_shares} />
            </dd>
            <dt>Highest version</dt>
            <dd>{e.client_max || <span className="muted">—</span>}</dd>
            <dt>ALPN</dt>
            <dd className="mono">{(info.alpn ?? []).join(", ") || <span className="muted">—</span>}</dd>
            <dt>ECH</dt>
            <dd>
              {info.ech
                ? "Extension sent (real ECH or a GREASE placeholder; with real ECH the host is the public name)"
                : "No"}
            </dd>
            <dt>Early data</dt>
            <dd>{info.early_data ? "Yes (0-RTT: uses an earlier key)" : "No"}</dd>
          </dl>
          <h3>Session</h3>
          <dl className="kv">
            <dt>Cipher suite</dt>
            <dd className="mono">{e.cipher || <span className="muted">not seen</span>}</dd>
          </dl>
        </>
      )}
      <h3>Certificate</h3>
      {info.cert ? (
        <>
          <dl className="kv">
            <dt>Subject</dt>
            <dd>{info.cert.subject || <span className="muted">—</span>}</dd>
            <dt>Key</dt>
            <dd>{info.cert.key}</dd>
            <dt>Signature</dt>
            <dd>{info.cert.sig_alg}</dd>
            <dt>Issuer</dt>
            <dd>{info.cert.issuer}</dd>
            {info.cert.not_after ? (
              <>
                <dt>Valid until</dt>
                <dd>{fmtTime(info.cert.not_after)}</dd>
              </>
            ) : null}
          </dl>
          <p className="muted small">
            Post-quantum certificates are not in use on the web yet; not part of this check.
          </p>
        </>
      ) : (
        <p className="muted small">
          Not visible: TLS 1.3 encrypts the certificate, and this connection was not intercepted.
        </p>
      )}
      {c.risk && <AtRisk risk={c.risk} go={go} />}
    </div>
  );
}

/** A host's key exchange per app (GET /v1/tls?host=), in its Destinations drawer. */
export function HostKex({
  host,
  rangeKey,
  onOpen,
}: {
  host: string;
  /** The range (its key: from is computed when the list loads). */
  rangeKey: RangeKey;
  onOpen: (a: { ts: number; session: string; conn: string }) => void;
}) {
  const d = useLoad(
    () => api.get<{ items: TLSHost[] }>("/v1/tls", { host, from: rangeFrom(rangeKey) }),
    [host, rangeKey],
  );
  const h = d.data?.items?.[0];
  if (d.error) return <ErrorLine error={d.error} />;
  if (!h)
    return <p className="muted small">{d.loading ? "Loading…" : "No TLS or QUIC handshake read for this host."}</p>;
  return (
    <DataTable<TLSHostApp>
      id="host-kex"
      cols={[
        {
          id: "app",
          label: "Program",
          className: "path",
          render: (a) => <span title={a.exe}>{a.exe}</span>,
        },
        {
          id: "kex",
          label: "Key exchange",
          render: (a) => (
            <>
              <PostureBadge posture={a.posture} /> <span className="muted small">{a.summary}</span>
            </>
          ),
        },
        {
          id: "n",
          label: "Connections",
          num: true,
          render: (a) => <Num n={a.conns} />,
        },
      ]}
      rows={h.apps ?? []}
      rowKey={(a, i) => `${i}/${a.exe}/${a.posture}`}
      onRow={(a) => onOpen({ ts: a.last_ts, session: a.session, conn: a.conn })}
      empty="No connection."
    />
  );
}

/** What went over a connection ("At risk"). */
function AtRisk({ risk, go }: { risk: TLSRisk; go: ReturnType<typeof useNav> }) {
  return (
    <>
      <h3>At risk</h3>
      <dl className="kv">
        <dt>Sent</dt>
        <dd>
          <Bytes n={risk.bytes_out} />
        </dd>
        <dt>Received</dt>
        <dd>
          <Bytes n={risk.bytes_in} />
        </dd>
        <dt>HTTP calls</dt>
        <dd>
          <Num n={risk.http_calls} />
          {risk.http_calls === 0 && (
            <span className="muted small"> (none captured: bodies are kept for some hosts only)</span>
          )}
        </dd>
        <dt>LLM calls</dt>
        <dd>
          <Num n={risk.llm_calls} />
          {risk.flagged > 0 && <span className="amber"> ({risk.flagged} flagged)</span>}
        </dd>
        {risk.conversations.length > 0 && (
          <>
            <dt>Conversations</dt>
            <dd>
              {risk.conversations.map((id) => (
                <div key={id}>
                  <button className="link" onClick={() => go("sessions", { conversation: id })}>
                    {id}
                  </button>
                </div>
              ))}
            </dd>
          </>
        )}
      </dl>
    </>
  );
}
