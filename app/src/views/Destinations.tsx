import { useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api/client";
import type { CountedPage, DestinationRow } from "../api/v2";
import { ErrorLine } from "../components";
import { asApiError, useDebounced, useLiveEvery, useNav, useOnLive, type Focus } from "../hooks";
import { liveEvery, useRange, type RangeKey } from "../range";
import { Badge, Bytes, countText, DataTable, Drawer, MoreSentinel, Num, Toolbar, type Col, type Sort } from "../ui";
import { appendUnique, fmtTime } from "../util";
import { HostKex, KexDetail, POSTURE_FILTERS, PostureBadge } from "./Kex";

const LIMIT = 200;

const PROVIDERS: Record<string, string> = {
  anthropic: "Anthropic",
  openai: "OpenAI",
  google: "Google",
  gemini: "Gemini",
  mistral: "Mistral",
  xai: "xAI",
};

function Provider({ p }: { p: string }) {
  if (!p) return null;
  return <Badge tone="blue">{PROVIDERS[p] ?? p}</Badge>;
}

const COLS: Col<DestinationRow>[] = [
  {
    id: "host",
    label: "Host",
    sort: "host",
    className: "prog",
    render: (r) => (
      <div className="prog-cell" title={r.host}>
        <span className={r.ip_only ? "prog-name mono" : "prog-name"}>{r.host}</span>
      </div>
    ),
  },
  { id: "ai", label: "AI provider", render: (r) => <Provider p={r.ai_provider} /> },
  {
    id: "kex",
    label: "Key exchange",
    sort: "key_exchange",
    title: "Post-quantum key exchange of the TLS and QUIC connections",
    render: (r) => <PostureBadge posture={r.key_exchange} />,
  },
  { id: "procs", label: "Processes", num: true, sort: "processes", render: (r) => <Num n={r.processes} /> },
  { id: "flows", label: "Flows", num: true, sort: "flows", render: (r) => <Num n={r.flows} /> },
  { id: "out", label: "Sent", num: true, sort: "bytes_out", render: (r) => <Bytes n={r.bytes_out} /> },
  { id: "in", label: "Received", num: true, sort: "bytes_in", render: (r) => <Bytes n={r.bytes_in} /> },
  { id: "http", label: "HTTP", num: true, sort: "http", title: "Captured HTTP calls", render: (r) => <Num n={r.http} /> },
  { id: "first", label: "First seen", num: true, sort: "first_ts", render: (r) => <span className="muted">{fmtTime(r.first_ts)}</span> },
  { id: "last", label: "Last seen", num: true, sort: "last_ts", render: (r) => <span className="muted">{fmtTime(r.last_ts)}</span> },
];

/**
 * One row per host (domain, else IP) with traffic in the range.
 * focus: a host whose drawer opens (Home's new destinations).
 */
export function Destinations({ focus }: { focus?: Focus }) {
  const range = useRange();
  const [q, setQ] = useState("");
  const [posture, setPosture] = useState("");
  const [sort, setSort] = useState<Sort>({ key: "flows", order: "desc" });
  const [page, setPage] = useState<{ items: DestinationRow[]; next?: string; total: number; gen: number }>({
    items: [],
    total: 0,
    gen: 0,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError>();
  const [open, setOpen] = useState<DestinationRow>();
  const qq = useDebounced(q.trim(), 300);
  const live = useLiveEvery(liveEvery(range.key));
  const run = useRef(0);
  const busy = useRef(false);
  // The range start of the first page: later pages use the same one.
  const from = useRef<number | undefined>(undefined);

  const load = async (after?: string) => {
    const id = ++run.current;
    busy.current = true;
    setLoading(true);
    try {
      const p = await api.get<CountedPage<DestinationRow>>("/v1/destinations", {
        from: after ? from.current : (from.current = range.from()),
        q: qq,
        posture: posture || undefined,
        sort: sort.key,
        order: sort.order,
        limit: LIMIT,
        after,
      });
      if (id !== run.current) return;
      setPage((s) => ({
        items: after ? appendUnique(s.items, p.items ?? [], (r) => r.host) : (p.items ?? []),
        gen: s.gen + 1,
        next: p.next || undefined,
        total: p.total ?? 0,
      }));
      setError(undefined);
    } catch (e) {
      if (id === run.current) setError(asApiError(e));
    } finally {
      if (id === run.current) {
        busy.current = false;
        setLoading(false);
      }
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [range.key, qq, posture, sort.key, sort.order]);

  // A linked host: its row in this range opens; not found (no traffic in the
  // range), the list is searched for it.
  const linked = focus && "destination" in focus ? focus.destination : undefined;
  useEffect(() => {
    if (!linked) return;
    let alive = true;
    api
      .get<CountedPage<DestinationRow>>("/v1/destinations", { from: range.from(), q: linked, limit: 50 })
      .then(
        (p) => {
          if (!alive) return;
          const row = (p.items ?? []).find((r) => r.host === linked);
          if (row) setOpen(row);
          else setQ(linked);
        },
        () => alive && setQ(linked),
      );
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [linked]);

  // New rows stored: refresh only while the first page is shown and no
  // page is loading (a reload would drop a "load more" in flight).
  useOnLive(live, () => {
    if (!busy.current && page.items.length <= LIMIT) void load();
  });

  return (
    <section className="fill">
      <Toolbar
        search={q}
        onSearch={setQ}
        placeholder="Domain or IP"
        scope={`Hosts this computer talked to, ${range.long}`}
        count={countText(page.total, "destination", "destinations")}
      >
        <select value={posture} onChange={(e) => setPosture(e.target.value)} aria-label="Key exchange" title="Key exchange">
          {POSTURE_FILTERS.map((p) => (
            <option key={p.value} value={p.value}>
              {p.label}
            </option>
          ))}
        </select>
      </Toolbar>
      <ErrorLine error={error} />
      <div className="pane">
        <DataTable
          cols={COLS}
          rows={page.items}
          rowKey={(r) => r.host}
          sort={sort}
          onSort={setSort}
          onRow={setOpen}
          selected={open?.host}
          loading={loading}
          empty={qq || posture ? "No host matches." : "No network activity in this range."}
        />
        <MoreSentinel active={!!page.next} rev={page.gen} onMore={() => !busy.current && page.next && void load(page.next)} />
      </div>
      {open && <DestinationDrawer key={open.host} row={open} rangeKey={range.key} onClose={() => setOpen(undefined)} />}
    </section>
  );
}

/**
 * The row's numbers and links to its events. The processes API does not
 * filter by host, so the drawer has no process list.
 */
function DestinationDrawer({ row, rangeKey, onClose }: { row: DestinationRow; rangeKey: RangeKey; onClose: () => void }) {
  const go = useNav();
  const [kex, setKex] = useState<{ ts: number; session: string; conn: string }>();
  return (
    <>
      <Drawer title={row.host} sub={row.ip_only ? "IP address (no domain seen)" : undefined} onClose={onClose} under={!!kex}>
        <dl className="kv">
          {row.ai_provider && (
            <>
              <dt>AI provider</dt>
              <dd>
                <Provider p={row.ai_provider} />
              </dd>
            </>
          )}
          <dt>Processes</dt>
          <dd>
            <Num n={row.processes} />
          </dd>
          <dt>Flows</dt>
          <dd>
            <Num n={row.flows} />
          </dd>
          <dt>Sent</dt>
          <dd>
            <Bytes n={row.bytes_out} />
          </dd>
          <dt>Received</dt>
          <dd>
            <Bytes n={row.bytes_in} />
          </dd>
          <dt>HTTP calls</dt>
          <dd>
            <Num n={row.http} />
          </dd>
          <dt>First seen</dt>
          <dd>{fmtTime(row.first_ts)}</dd>
          <dt>Last seen</dt>
          <dd>{fmtTime(row.last_ts)}</dd>
        </dl>
        <div className="links">
          {!row.ip_only && (
            <button onClick={() => go("activity", { activity: { kind: "net", host: row.host } })}>Network events</button>
          )}
          {row.http > 0 && (
            <button onClick={() => go("activity", { activity: { kind: "http", host: row.host } })}>HTTP calls</button>
          )}
        </div>
        <h3>
          Key exchange <PostureBadge posture={row.key_exchange} />
        </h3>
        <HostKex host={row.host} rangeKey={rangeKey} onOpen={setKex} />
      </Drawer>
      {kex && (
        <Drawer title="Key exchange" sub={row.host} onClose={() => setKex(undefined)}>
          <KexDetail {...kex} />
        </Drawer>
      )}
    </>
  );
}
