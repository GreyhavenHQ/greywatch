import { useEffect, useRef, useState } from "react";
import { api, type Params } from "../api/client";
import type { HTTPContent, HTTPEvent, NetEvent, Page } from "../api/types";
import { ErrorLine, Pre, Table } from "../components";
import { asApiError, useDebounced, useLive, useOnLive, type Focus } from "../hooks";
import { ApiError } from "../api/client";
import { useRange } from "../range";
import { Badge, Bytes, countText, Drawer, MoreSentinel, SearchField, Segmented } from "../ui";
import { bodyText, fmtTime, UNLOCK_PROMPT } from "../util";
import { KexDetail, PostureBadge } from "./Kex";

// File events and reads moved to the Files page; App
// sends the old file links there.
type Kind = "net" | "http";
type Row = NetEvent | HTTPEvent;
/** Rows keep the table they came from: a late answer never lands in another table. */
type Rows = { kind: Kind; items: Row[]; next?: string; gen: number };
/** An HTTP event to show; a link (AI evidence) knows only its day and id. */
type HTTPRef = Pick<HTTPEvent, "day" | "id"> & Partial<HTTPEvent>;

const LIMIT = 200;

const TABS: { key: Kind; label: string; title?: string }[] = [
  { key: "net", label: "Network" },
  { key: "http", label: "HTTP" },
];

/**
 * The network and HTTP timeline with filters and paging and
 * a Rule hits filter. focus: one HTTP event's content, or filters (a
 * destination's events, Rule hits).
 */
export function Activity({ focus }: { focus?: Focus }) {
  const f = focus && "activity" in focus ? focus.activity : undefined;
  const http = focus && "http" in focus ? focus.http : undefined;
  const [kind, setKind] = useState<Kind>(http || f?.kind === "http" ? "http" : "net");
  const range = useRange();
  const [host, setHost] = useState(f?.host ?? "");
  const [exe, setExe] = useState("");
  const [hits, setHits] = useState(!!f?.hits);
  const [follow, setFollow] = useState(true);
  const [page, setPage] = useState<Rows>({ kind: "net", items: [], gen: 0 });
  const [error, setError] = useState<ApiError>();
  const [open, setOpen] = useState<HTTPRef | undefined>(http);
  const [kex, setKex] = useState<{ day: string; id: number; host: string }>();
  const live = useLive();
  // Typed filters query once typing stops, not per key.
  const qHost = useDebounced(host.trim(), 300);
  const qExe = useDebounced(exe.trim(), 300);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState<string>();
  // Only the newest request may set rows: answers can come back out of order.
  const run = useRef(0);
  const busy = useRef(false);
  // The range start of the first page: later pages use the same one.
  const from = useRef<number | undefined>(undefined);
  useEffect(
    () => () => {
      run.current++;
    },
    [],
  );
  const rows = page.kind === kind ? page.items : [];
  const next = page.kind === kind ? page.next : undefined;

  const params = (after?: string): Params => ({
    from: after ? from.current : (from.current = range.from()),
    host: kind === "http" ? qHost : undefined,
    domain: kind === "net" ? qHost : undefined,
    exe: kind === "http" ? qExe : undefined,
    // The boxes narrow while typing: text in the host, domain or program.
    match: "contains",
    hits,
    limit: LIMIT,
    after,
  });

  const load = async (after?: string) => {
    const id = ++run.current;
    const k = kind;
    busy.current = true;
    try {
      const p = await api.get<Page<Row>>(`/v1/events/${k}`, params(after));
      if (id !== run.current) return;
      setPage((s) => ({
        kind: k,
        items: after && s.kind === k ? [...s.items, ...p.items] : p.items,
        next: p.next || undefined,
        gen: s.gen + 1,
      }));
      setError(undefined);
    } catch (e) {
      if (id === run.current) setError(asApiError(e));
    } finally {
      if (id === run.current) busy.current = false;
    }
  };

  // Table or filters changed: first page again. Rows of another table are
  // not shown (see rows above), they have another shape.
  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kind, range.key, qHost, qExe, hits]);
  // The result line is about the export of these filters.
  useEffect(() => setSaved(undefined), [kind, range.key, host, exe]);

  /** Saves every request that the filters select, not only the loaded rows. */
  const exportHTTP = async () => {
    setSaving(true);
    setSaved(undefined);
    try {
      const at = new Date();
      const p2 = (n: number) => String(n).padStart(2, "0");
      const stamp = `${at.getFullYear()}${p2(at.getMonth() + 1)}${p2(at.getDate())}-${p2(at.getHours())}${p2(at.getMinutes())}${p2(at.getSeconds())}`;
      const name = ["greywatch-traffic", exe.trim(), stamp].filter(Boolean).join("-");
      const file = await api.saveTrafficExport(
        { from: range.from(), host: host.trim(), exe: exe.trim(), match: "contains" },
        name,
      );
      setSaved(`Saved to ${file}. The file is not encrypted.`);
      setError(undefined);
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setSaving(false);
    }
  };

  // New rows stored: refresh only while the user looks at the first page.
  // Not while a page loads: a reload would drop a "load more" in flight.
  useOnLive(live, () => {
    if (follow && !busy.current && rows.length <= LIMIT) void load();
  });

  const unit = kind === "net" ? ["flow", "flows"] : ["HTTP call", "HTTP calls"];
  return (
    <section className="fill">
      <div className="tb">
        <Segmented items={TABS} value={kind} onChange={setKind} />
        <SearchField value={host} onChange={setHost} placeholder={kind === "net" ? "Domain or IP" : "Host or IP"} width={200} />
        {kind === "http" && <SearchField value={exe} onChange={setExe} placeholder="Program" width={140} />}
        <button className={hits ? "toggle on" : "toggle"} onClick={() => setHits((h) => !h)} title="Only events a rule decided (not observe)">
          Rule hits
        </button>
        <label className="check" title="Refresh when new rows are stored">
          <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} /> Live
        </label>
        {kind === "http" && (
          <button
            disabled={saving}
            onClick={() => void exportHTTP()}
            title="Save the requests that the program, host and time filters select, with headers and bodies, as a HAR file in Downloads"
          >
            {saving ? "Exporting…" : "Export"}
          </button>
        )}
        <span className="tb-count">{countText(rows.length, unit[0], unit[1], !!next)}</span>
      </div>
      <ErrorLine error={error} />
      {saved && <p className="note">{saved}</p>}
      <div className="pane">
        {kind === "net" && <NetTable rows={rows as NetEvent[]} />}
        {kind === "http" && (
          <HTTPTable
            rows={rows as HTTPEvent[]}
            open={open}
            onOpen={(e) => {
              setKex(undefined);
              setOpen(e);
            }}
            onKex={(e) => {
              setOpen(undefined);
              setKex({ day: e.day, id: e.id, host: e.host });
            }}
          />
        )}
        <MoreSentinel active={!!next} rev={page.gen} onMore={() => !busy.current && next && void load(next)} />
      </div>
      {kex && kind === "http" && (
        <Drawer title="Key exchange" sub={kex.host} onClose={() => setKex(undefined)}>
          <KexDetail day={kex.day} id={kex.id} />
        </Drawer>
      )}
      {open && kind === "http" && (
        // key: a new row opens at the top of its box.
        <HTTPDetail key={`${open.day}/${open.id}`} ev={open} onClose={() => setOpen(undefined)} />
      )}
    </section>
  );
}

function Who({ r }: { r: Row }) {
  return (
    <td className="who" title={`exe ${r.exe}\nprofile ${r.profile}`}>
      <div className="clip">{r.exe}</div>
    </td>
  );
}

/** A row whose connection has a key exchange opens it. */
function NetTable({ rows }: { rows: NetEvent[] }) {
  const [kex, setKex] = useState<{ ts: number; session: string; conn: string; host: string }>();
  return (
    <>
      <Table
        head={["Time", "App", "Destination", "Proto", "Encryption", "Sent", "Received", "Result", "Rule"]}
        num={["Sent", "Received"]}
        empty={rows.length === 0}
      >
        {rows.map((r) => (
          <tr
            key={`${r.day}/${r.id}`}
            className={r.tls_conn ? (kex?.conn === r.tls_conn && kex.session === r.session ? "click sel" : "click") : undefined}
            title={r.tls_conn ? "Show the key exchange" : undefined}
            onClick={
              r.tls_conn
                ? () => setKex({ ts: r.ts, session: r.session, conn: r.tls_conn, host: r.domain || r.dest_ip })
                : undefined
            }
          >
            <td className="nowrap">{fmtTime(r.ts)}</td>
            <Who r={r} />
            <td title={r.domain && r.dest_ip ? `${r.dest_ip} port ${r.dest_port}` : undefined}>
              {r.domain || r.dest_ip}:{r.dest_port}
            </td>
            <td>{r.protocol}</td>
            <td title={r.key_exchange_summary || "No TLS or QUIC handshake read"}>
              <PostureBadge posture={r.key_exchange} />
            </td>
            <td className="num">
              <Bytes n={r.bytes_out} />
            </td>
            <td className="num">
              <Bytes n={r.bytes_in} />
            </td>
            <td>{r.result}</td>
            <td>{r.rule}</td>
          </tr>
        ))}
      </Table>
      {kex && (
        <Drawer title="Key exchange" sub={kex.host} onClose={() => setKex(undefined)}>
          <KexDetail ts={kex.ts} session={kex.session} conn={kex.conn} />
        </Drawer>
      )}
    </>
  );
}

/**
 * A row with content opens it (no button column: the table fits a narrow
 * window); the Encryption cell opens the connection's key exchange.
 */
function HTTPTable({
  rows,
  open,
  onOpen,
  onKex,
}: {
  rows: HTTPEvent[];
  open?: HTTPRef;
  onOpen: (e: HTTPEvent) => void;
  onKex: (e: HTTPEvent) => void;
}) {
  return (
    <Table
      head={["Time", "App", "Method", "Host", "IP", "URI", "Encryption", "Status", "Request", "Response"]}
      num={["Status", "Request", "Response"]}
      empty={rows.length === 0}
    >
      {rows.map((r) => (
        <tr
          key={`${r.day}/${r.id}`}
          className={r.has_content ? (open?.day === r.day && open.id === r.id ? "click sel" : "click") : undefined}
          title={r.has_content ? "Show headers and bodies" : undefined}
          onClick={r.has_content ? () => onOpen(r) : undefined}
        >
          <td className="nowrap">{fmtTime(r.ts)}</td>
          <Who r={r} />
          <td>{r.method}</td>
          <td>{r.host}</td>
          <td className="nowrap" title={r.dest_ip ? `${r.dest_ip} port ${r.dest_port}` : undefined}>
            {r.dest_ip}
          </td>
          <td className="path">{r.uri}</td>
          <td
            className={r.key_exchange ? "click" : undefined}
            title={
              r.plain
                ? undefined
                : r.key_exchange
                  ? `${r.key_exchange_summary}: show the key exchange`
                  : "No key exchange was recorded for this request"
            }
            onClick={
              r.key_exchange
                ? (ev) => {
                    ev.stopPropagation();
                    onKex(r);
                  }
                : undefined
            }
          >
            {r.plain ? <Unencrypted secret={r.plain_secret} /> : <PostureBadge posture={r.key_exchange} />}
          </td>
          <td className="num">
            {r.status ||
              (r.plain ? (
                <span className="zero" title="No response before the connection closed">
                  —
                </span>
              ) : (
                ""
              ))}
          </td>
          <td className="num">
            <Bytes n={r.req_body_len} />
          </td>
          <td className="num">
            <Bytes n={r.resp_body_len} />
          </td>
        </tr>
      ))}
    </Table>
  );
}

const PLAIN_TEXT = "Read from unencrypted HTTP (no interception)";

/** A plain HTTP row; red when it carried a credential. */
function Unencrypted({ secret }: { secret?: boolean }) {
  return (
    <Badge tone={secret ? "red" : "amber"} title={secret ? `${PLAIN_TEXT}; it carried credentials` : PLAIN_TEXT}>
      unencrypted
    </Badge>
  );
}

/** One call's sealed headers and bodies. Opening asks the host to unlock. */
function HTTPDetail({ ev, onClose }: { ev: HTTPRef; onClose: () => void }) {
  const [c, setC] = useState<HTTPContent>();
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const open = async () => {
    setBusy(true);
    try {
      setC(await api.get<HTTPContent>(`/v1/http/${ev.day}/${ev.id}/content`));
      setError(undefined);
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  useEffect(() => {
    void open();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ev.day, ev.id]);
  const headers = (h?: Record<string, string[]>) =>
    Object.entries(h ?? {})
      .map(([k, v]) => `${k}: ${v.join(", ")}`)
      .join("\n");
  return (
    <Drawer
      wide
      title={
        ev.method ? (
          <>
            {ev.method} {ev.host}
            <span className="muted">{ev.uri}</span>
          </>
        ) : (
          `HTTP event ${ev.day}/${ev.id}`
        )
      }
      sub={ev.ts ? `${fmtTime(ev.ts)}${ev.status ? ` · ${ev.status}` : ""}` : undefined}
      onClose={onClose}
    >
      {(ev.plain || c?.plain) && (
        <p className="note">
          {PLAIN_TEXT}.{ev.plain_secret && " The request carried credentials (they are not stored)."}
        </p>
      )}
      {ev.key_exchange && (
        <p title="The connection that carried this request">
          <PostureBadge posture={ev.key_exchange} /> <span className="muted">{ev.key_exchange_summary}</span>
        </p>
      )}
      {busy && <p className="muted">Waiting for {UNLOCK_PROMPT}…</p>}
      <ErrorLine error={error} />
      {error?.locked && <button onClick={open}>Unlock</button>}
      {c && (
        <>
          <h3>Request headers</h3>
          <Pre>{headers(c.rq_h)}</Pre>
          <h3>Request body{c.rq_enc && <span className="muted"> · decoded from {c.rq_enc}</span>}</h3>
          <Pre>{c.rq_t ? `${bodyText(c.rq_b)}\n\n… (middle not kept) …\n\n${bodyText(c.rq_t)}` : bodyText(c.rq_b)}</Pre>
          <h3>Response headers</h3>
          <Pre>{headers(c.rs_h)}</Pre>
          <h3>Response body{c.rs_enc && <span className="muted"> · decoded from {c.rs_enc}</span>}</h3>
          <Pre>{bodyText(c.rs_b)}</Pre>
        </>
      )}
    </Drawer>
  );
}
