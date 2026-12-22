import { useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api/client";
import type { CountedPage, ProcessDetail, ProcessFsEvent, ProcessRow } from "../api/v2";
import { ErrorLine } from "../components";
import { asApiError, useDebounced, useLiveEvery, useLoad, useNav, useOnLive, type Focus } from "../hooks";
import { useRange } from "../range";
import { argsText, Bytes, countText, DataTable, Drawer, MoreSentinel, Num, SigBadge, Toolbar, type Col, type Sort } from "../ui";
import { appendUnique, fmtTime } from "../util";
import { AppBodiesSwitch } from "./BodyCapture";

const LIMIT = 200;

const COLS: Col<ProcessRow>[] = [
  {
    id: "program",
    label: "Program and arguments",
    sort: "name",
    className: "prog",
    render: (r) => {
      const args = argsText(r.args);
      return (
        <div className="prog-cell" title={[r.path || r.exe, args].filter(Boolean).join(" ")}>
          <span className="prog-name">{r.name || r.exe || r.path || "?"}</span>
          {args && <span className="prog-args">{args}</span>}
        </div>
      );
    },
  },
  { id: "pid", label: "PID", num: true, sort: "pid", first: "asc", render: (r) => <span className="pid">{r.pid}</span> },
  { id: "sig", label: "Signature", render: (r) => <SigBadge sig={r.signature} /> },
  { id: "flows", label: "Flows", num: true, sort: "flows", title: "Network connections", render: (r) => <Num n={r.flows} /> },
  { id: "hosts", label: "Hosts", num: true, sort: "hosts", title: "Distinct domains (else IPs)", render: (r) => <Num n={r.hosts} /> },
  { id: "out", label: "Sent", num: true, sort: "bytes_out", render: (r) => <Bytes n={r.bytes_out} /> },
  { id: "in", label: "Received", num: true, sort: "bytes_in", render: (r) => <Bytes n={r.bytes_in} /> },
  {
    id: "changes",
    label: "Changes",
    num: true,
    sort: "changes",
    title: "File creates, writes, renames, deletes and truncates",
    render: (r) => <Num n={r.changes} />,
  },
  {
    id: "sensitive",
    label: "Sensitive",
    num: true,
    sort: "sensitive",
    title: "Accesses to sensitive files (keys, credentials)",
    render: (r) => <Num n={r.sensitive} red />,
  },
];

/**
 * One row per process instance with a flow, a file change or a sensitive
 * access in the range. A row opens its detail drawer.
 */
export function Processes({ focus }: { focus?: Focus }) {
  const range = useRange();
  const [q, setQ] = useState(focus && "search" in focus ? focus.search : "");
  const [sort, setSort] = useState<Sort>({ key: "sensitive", order: "desc" });
  const [page, setPage] = useState<{ items: ProcessRow[]; next?: string; total: number; gen: number }>({
    items: [],
    total: 0,
    gen: 0,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<ApiError>();
  const [open, setOpen] = useState<ProcessRow>();
  const qq = useDebounced(q.trim(), 300);
  const live = useLiveEvery(5000);
  // Only the newest request may set rows: answers can come back out of order.
  const run = useRef(0);
  const busy = useRef(false);
  // The range start of the first page: later pages use the same one.
  const from = useRef<number | undefined>(undefined);

  const load = async (after?: string) => {
    const id = ++run.current;
    busy.current = true;
    setLoading(true);
    try {
      const p = await api.get<CountedPage<ProcessRow>>("/v1/processes", {
        from: after ? from.current : (from.current = range.from()),
        q: qq,
        sort: sort.key,
        order: sort.order,
        limit: LIMIT,
        after,
      });
      if (id !== run.current) return;
      setPage((s) => ({
        items: after ? appendUnique(s.items, p.items ?? [], (r) => r.session) : (p.items ?? []),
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
  }, [range.key, qq, sort.key, sort.order]);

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
        placeholder="Name, path, arguments or pid"
        scope={`Processes with a flow, a change or a sensitive access, ${range.long}`}
        count={countText(page.total, "process", "processes")}
      />
      <ErrorLine error={error} />
      <div className="pane">
        <DataTable
          cols={COLS}
          rows={page.items}
          rowKey={(r) => r.session}
          sort={sort}
          onSort={setSort}
          onRow={setOpen}
          selected={open?.session}
          loading={loading}
          empty={qq ? "No process matches." : "No process activity in this range."}
        />
        <MoreSentinel active={!!page.next} rev={page.gen} onMore={() => !busy.current && page.next && void load(page.next)} />
      </div>
      {open && <ProcessDrawer key={open.session} row={open} onClose={() => setOpen(undefined)} />}
    </section>
  );
}

/**
 * The file access of the row that opened the drawer (Files). The drawer
 * shows it first: its lists have only the newest rows of the process
 * (store.DetailFsMax of each), and no usual reads, so the row is not
 * always in them.
 */
export type DrawerAccess = {
  path: string;
  target?: string;
  /** What the program did, as the Files row shows it. */
  action: string;
  result?: string;
  category?: string;
  /** Text for the time ("Last read …" for a line of the read log). */
  time: string;
  /** The event, to find its row in the lists; none for a line of the read log. */
  event?: { ts: number; op: string };
  /** The list to show the row in when it is in the two lists. */
  list?: "changes" | "sensitive";
};

/** The row of the access in a list, or -1. */
export function accessRow(rows: ProcessFsEvent[], a?: DrawerAccess): number {
  const ev = a?.event;
  if (!a || !ev) return -1;
  return rows.findIndex((e) => e.ts === ev.ts && e.op === ev.op && e.path === a.path);
}

/**
 * found: the event is in a list below; not known while the lists load.
 * oneFile: the lists show only this file.
 */
function AccessBlock({ a, found, oneFile }: { a: DrawerAccess; found?: boolean; oneFile: boolean }) {
  return (
    <div className="drawer-access">
      <h3>Selected file access</h3>
      <dl className="kv">
        <dt>File</dt>
        <dd className="mono">
          {a.path}
          {a.target && <div>→ {a.target}</div>}
        </dd>
        <dt>Action</dt>
        <dd>
          {a.action}
          {a.result && a.result !== "observe" && <> ({a.result})</>}
        </dd>
        {a.category && (
          <>
            <dt>Category</dt>
            <dd>{a.category}</dd>
          </>
        )}
        <dt>Time</dt>
        <dd>{a.time}</dd>
      </dl>
      {!a.event && <p className="muted small">A line of the read log is not in the lists below: they show file changes and sensitive accesses.</p>}
      {a.event && found === false && (
        <p className="muted small">
          {oneFile
            ? "Not in the lists below. They show only the newest changes of this file by this process, and its newest accesses of this file that have the sensitive mark."
            : "Not in the lists below. They show only the newest file changes of this process and its newest accesses that have the sensitive mark."}
        </p>
      )}
    </div>
  );
}

export function ProcessDrawer({ row, access, onClose }: { row: ProcessRow; access?: DrawerAccess; onClose: () => void }) {
  const range = useRange();
  const go = useNav();
  // From a row of the Files page, the two file lists have only the events
  // of the clicked file: a busy process has more events than the lists
  // hold, and the clicked one is then not in them. "Show all files" puts
  // all files back, for this access only.
  const evKey = access?.event ? `${access.event.ts}/${access.event.op}/${access.path}` : "";
  const accKey = access ? evKey || `read/${access.path}` : "";
  const [allFor, setAllFor] = useState("");
  const filter = access && allFor !== accKey ? access.path : "";
  // The answer keeps what it is for: the file filter, and the event that
  // was selected when the request started.
  const d = useLoad(() => {
    const f = filter;
    const ev = evKey;
    return api
      .get<ProcessDetail>(`/v1/processes/${encodeURIComponent(row.session)}`, { from: range.from(), path: f || undefined })
      .then((detail) => ({ detail, filter: f, ev }));
  }, [row.session, range.key, filter]);
  const det = d.data?.detail;
  const r = det?.row ?? row;
  const info = det?.info;
  const args = r.args ?? [];
  // The lists in view are for this filter (not those from before a switch).
  const fresh = !!d.data && d.data.filter === filter;
  // The lists in view have only one file. A service from before the filter
  // gives all files (no file_path in its answer): no switch then.
  const oneFile = !!det?.file_path;
  const noFilter = !!d.data && !!d.data.filter && !oneFile;
  // The selected access in the lists: marked, and scrolled into view.
  const chgAt = fresh ? accessRow(det?.changes ?? [], access) : -1;
  const sensAt = fresh ? accessRow(det?.sensitive ?? [], access) : -1;
  const showIn = sensAt >= 0 && (access?.list === "sensitive" || chgAt < 0) ? "sensitive" : chgAt >= 0 ? "changes" : undefined;
  // The lists load one time, and the Files lists reload: a row clicked
  // later can be newer than the loaded lists. An event that is not found
  // in lists loaded for an earlier event gets one reload.
  const { loading, reload, error } = d;
  const loadedEv = d.data?.ev;
  const asked = useRef("");
  useEffect(() => {
    const k = `${evKey}|${filter}`;
    if (!fresh || loading || !evKey || showIn || loadedEv === evKey || asked.current === k) return;
    asked.current = k;
    reload();
  }, [fresh, loading, evKey, filter, showIn, loadedEv, reload]);
  // Not known: no lists for this filter yet, or they are from before this
  // event was selected (the reload has no answer yet).
  const unknown = !fresh || loading || (!!evKey && loadedEv !== evKey && !error);
  const found = showIn ? true : unknown ? undefined : false;
  // The row of the event comes into view by itself: one time for an event
  // in the lists of one file, and one time more in the lists of all files.
  const lists = useRef<HTMLDivElement>(null);
  const shown = useRef("");
  useEffect(() => {
    const k = `${evKey}|${filter}`;
    if (!showIn || shown.current === k) return;
    shown.current = k;
    lists.current?.querySelector(`[data-list="${showIn}"] tr.sel`)?.scrollIntoView({ block: "center" });
  }, [showIn, evKey, filter, d.data]);
  return (
    <Drawer
      title={
        <>
          {r.name || r.exe || r.path} <SigBadge sig={r.signature} />
        </>
      }
      sub={`PID ${r.pid}`}
      onClose={onClose}
    >
      <ErrorLine error={d.error} />
      {access && <AccessBlock a={access} found={found} oneFile={oneFile} />}
      <dl className="kv">
        <dt>Path</dt>
        <dd className="mono">{r.path || "—"}</dd>
        <dt>Arguments</dt>
        <dd className="mono">
          {args.length > 0 ? (
            argsText(args, true)
          ) : (
            <span className="muted">Not known (the process ran before capture and was not seen at start)</span>
          )}
        </dd>
        {r.exe && r.exe !== r.path && (
          <>
            <dt>Program</dt>
            <dd className="mono">{r.exe}</dd>
          </>
        )}
        <dt>Signature</dt>
        <dd>
          <SigBadge sig={r.signature} />
        </dd>
        <dt>Signing ID</dt>
        <dd className="mono">{r.signing_id || "—"}</dd>
        <dt>Team ID</dt>
        <dd className="mono">{r.team_id || "—"}</dd>
        <dt>Hash</dt>
        <dd className="mono">{info?.hash || "—"}</dd>
        <dt>PID</dt>
        <dd>{r.pid}</dd>
        <dt>Parent</dt>
        <dd>{info?.ppid || "—"}</dd>
        <dt>User</dt>
        <dd>{info ? `uid ${info.uid}` : "—"}</dd>
        <dt>Started</dt>
        <dd>
          {info?.ts ? fmtTime(info.ts) : "—"}
          {info && !info.started && <span className="muted"> (first seen running)</span>}
        </dd>
        <dt>First seen</dt>
        <dd>{fmtTime(r.first_ts)}</dd>
        <dt>Last seen</dt>
        <dd>{fmtTime(r.last_ts)}</dd>
        <dt>Session</dt>
        <dd className="mono small">{r.session}</dd>
      </dl>
      <AppBodiesSwitch session={r.session} pid={r.pid} />
      {d.loading && !det && <p className="muted">Loading…</p>}
      {det && (
        <>
          <h3>
            Hosts <span className="muted">{(det.hosts ?? []).length}</span>
          </h3>
          <DataTable
            cols={[
              { id: "h", label: "Host", render: (h) => h.host },
              { id: "f", label: "Flows", num: true, render: (h) => <Num n={h.flows} /> },
              { id: "o", label: "Sent", num: true, render: (h) => <Bytes n={h.bytes_out} /> },
              { id: "i", label: "Received", num: true, render: (h) => <Bytes n={h.bytes_in} /> },
              { id: "t", label: "Last", className: "nowrap", render: (h) => fmtTime(h.last_ts) },
            ]}
            rows={det.hosts ?? []}
            rowKey={(h) => h.host}
            empty="No network flows."
          />
          <div ref={lists}>
            {access && !noFilter && (
              <p className="muted small drawer-files-mode">
                {filter ? "The two lists below show only the selected file." : "The two lists below show all files of this process."}{" "}
                <button className="link" onClick={() => setAllFor(filter ? accKey : "")}>
                  {filter ? "Show all files" : "Show only the selected file"}
                </button>
              </p>
            )}
            <FsList list="changes" title="File changes" rows={det.changes ?? []} mark={chgAt} empty={oneFile ? "No changes of this file." : "No file changes."} />
            <FsList
              list="sensitive"
              title="Sensitive accesses"
              rows={det.sensitive ?? []}
              mark={sensAt}
              empty={oneFile ? "No sensitive accesses of this file." : "No sensitive accesses."}
              red
            />
          </div>
          <h3>
            HTTP and AI calls <span className="muted">{(det.http ?? []).length}</span>
          </h3>
          <DataTable
            cols={[
              { id: "t", label: "Time", className: "nowrap", render: (h) => fmtTime(h.ts) },
              { id: "m", label: "Method", render: (h) => h.method },
              {
                id: "u",
                label: "URL",
                className: "path",
                render: (h) => (
                  <>
                    {h.host}
                    <span className="muted">{h.uri}</span>
                  </>
                ),
              },
              { id: "s", label: "Status", num: true, render: (h) => h.status || "" },
            ]}
            rows={det.http ?? []}
            rowKey={(h) => `${h.day}/${h.id}`}
            onRow={(h) => go("activity", { http: { day: h.day, id: h.id } })}
            empty="No HTTP calls."
          />
        </>
      )}
    </Drawer>
  );
}

/** mark: the row (its index) of the access that opened the drawer, or -1. */
function FsList({ list, title, rows, mark, empty, red }: { list: string; title: string; rows: ProcessFsEvent[]; mark: number; empty: string; red?: boolean }) {
  return (
    <div data-list={list}>
      <h3>
        {title} <span className={red && rows.length > 0 ? "red" : "muted"}>{rows.length}</span>
      </h3>
      <DataTable
        cols={[
          { id: "t", label: "Time", className: "nowrap", render: (e) => fmtTime(e.ts) },
          { id: "o", label: "Op", render: (e) => e.op },
          { id: "p", label: "Path", className: "path", render: (e) => e.path },
          { id: "r", label: "Result", render: (e) => e.result },
        ]}
        rows={rows}
        rowKey={(e, i) => `${i}/${e.ts}`}
        selected={mark >= 0 ? `${mark}/${rows[mark].ts}` : undefined}
        empty={empty}
      />
    </div>
  );
}
