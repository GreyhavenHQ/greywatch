import { useEffect, useRef, useState } from "react";
import { api, ApiError, type Params } from "../api/client";
import type { FileAccess, FileCategoryCount, FilesPage, FsEvent, Page, ProcessRow, ReadHit, ReadLogItem } from "../api/types";
import { ErrorLine } from "../components";
import { tildePath, useHome } from "../home";
import { asApiError, useDebounced, useLiveEvery, useNav, useOnLive, type Focus } from "../hooks";
import { useRange } from "../range";
import { Badge, countText, DataTable, MoreSentinel, SearchField, Segmented, type Col } from "../ui";
import { appendUnique, fmtNum, fmtTime } from "../util";
import { AllReadsToggle } from "./FileReads";
import { ProcessDrawer, type DrawerAccess } from "./Processes";
import { blockThis } from "./Rules";

type Tab = "sensitive" | "changes" | "reads";

const LIMIT = 200;

/** One list with paging; gen changes with every answer (MoreSentinel). */
type List<T> = { items: T[]; next?: string; gen: number; loading: boolean; error?: ApiError };

const empty = <T,>(): List<T> => ({ items: [], gen: 0, loading: true });


/** The program: the exe's last name (a signing id stays whole). */
function progName(exe: string): string {
  const b = exe.split("/").pop() ?? "";
  return b || "?";
}

const OPS: Record<string, string> = {
  unlink: "delete",
  delete: "delete",
  setattr: "set attributes",
  mkdir: "create folder",
};

/** What the program did: "read" for an open to read. */
function did(op: string, access: string): string {
  if (op === "open") return access === "read" ? "read" : access ? `open (${access})` : "open";
  return OPS[op] ?? op;
}

function Program({ exe, pid }: { exe: string; pid?: number }) {
  return (
    <div className="prog-cell" title={exe}>
      <span className="prog-name">{progName(exe)}</span>
      {!!pid && <span className="pid"> {pid}</span>}
    </div>
  );
}

/** A shown path as its folder (no "/" at the end) and its last name. */
function splitPath(t: string): [string, string] {
  const i = t.lastIndexOf("/", t.length - 2);
  const name = t.slice(i + 1);
  // "/" and "~" have no folder.
  return name && i >= 0 && t.length > 1 ? [t.slice(0, i) || "/", name] : ["", t];
}

/**
 * A path in one line, the last name in bold. When it does not fit, the
 * folder is cut first ("~/Libr…/Cookies"), to "~/…", then the name; a
 * short folder ("/tmp") stays whole.
 */
function PathLine({ path, note, to }: { path: string; note?: string; to?: boolean }) {
  const [dir, name] = splitPath(tildePath(path, useHome()));
  return (
    <div className={to ? "file-line to" : "file-line"}>
      {to && <span className="file-arrow">→</span>}
      {dir && dir !== "/" && (
        <span className="file-dir" style={{ minWidth: dir.length <= 4 ? "max-content" : "3ch" }}>
          {dir}
        </span>
      )}
      {dir && <span className="file-slash">/</span>}
      <span className="file-name">{name}</span>
      {note && <span className="file-note">{note}</span>}
    </div>
  );
}

/**
 * The file of a row: its path as the header (home as "~"; the full path in
 * the title), the new path of a rename, then its category, when it has one.
 * note: text after the path.
 */
function FileCell({ path, target, category, note }: { path: string; target?: string; category?: string; note?: string }) {
  return (
    <div className="file-cell" title={target ? `${path}\n→ ${target}` : path}>
      <PathLine path={path} note={note} />
      {target && <PathLine path={target} to />}
      {category && <div className="file-cat">{CAT_LABEL[category] ?? category}</div>}
    </div>
  );
}

/**
 * "Block this": opens Rules with a draft deny rule for the row's file
 * operation, on the card of the row's profile or a new card for its
 * program. Nothing is saved there until Save.
 */
function BlockButton({
  r,
}: {
  r: { ts: number; session: string; pid?: number; exe: string; path: string; target_path?: string; op: string; access?: string; profile?: string };
}) {
  const go = useNav();
  const b = blockThis(r, progName(r.exe));
  if (!b) return null;
  return (
    <button
      className="link row-block"
      title={`Open Rules with a draft rule that denies this for ${b.name}`}
      onClick={(e) => {
        e.stopPropagation();
        go("rules", { block: b });
      }}
    >
      Block this
    </button>
  );
}

function Result({ r }: { r: string }) {
  if (!r || r === "observe") return null;
  return <Badge tone={r === "deny" ? "red" : undefined}>{r}</Badge>;
}

/** What the program did, and what a rule decided. */
function Action({ r }: { r: { op: string; access: string; result: string } }) {
  return (
    <>
      {did(r.op, r.access)} <Result r={r.result} />
    </>
  );
}

/**
 * Files: which files of a sensitive kind (keys, credentials,
 * history, …) programs read or changed in the range, every file change, and
 * the compact read log. focus: a path (AI evidence: who read it), a tab, or
 * Activity's old file filters.
 */
export function Files({ focus }: { focus?: Focus }) {
  const range = useRange();
  const go = useNav();
  const linkPath = focus && "path" in focus ? focus.path : undefined;
  const linkTab = focus && "tab" in focus ? focus.tab : undefined;
  const linkFs = focus && "activity" in focus ? focus.activity : undefined;
  const [tab, setTab] = useState<Tab>(
    linkPath !== undefined ? "reads" : linkTab === "changes" || linkTab === "reads" ? linkTab : linkFs ? "changes" : "sensitive",
  );
  const [q, setQ] = useState(linkPath ?? "");
  const [cat, setCat] = useState("");
  const [hits, setHits] = useState(!!linkFs?.hits);
  const qq = useDebounced(q.trim(), 300);
  const live = useLiveEvery(5000);
  // The row whose process drawer is open (key: the row's key).
  const [open, setOpen] = useState<{ key: string; session: string; pid: number; exe: string; access?: DrawerAccess }>();

  // Three lists, all loaded (their counts are in the tabs); the newest
  // answer of each wins.
  const [sens, setSens] = useState<List<FileAccess> & { cats: FileCategoryCount[]; total: number }>({
    ...empty<FileAccess>(),
    cats: [],
    total: 0,
  });
  const [chg, setChg] = useState<List<FsEvent>>(empty);
  const [rd, setRd] = useState<List<ReadLogItem>>(empty);
  const [who, setWho] = useState<{ path: string; hits: ReadHit[] }>();
  const runs = useRef({ sens: 0, chg: 0, rd: 0 });
  const from = useRef<number | undefined>(undefined);
  const busy = useRef({ sens: false, chg: false, rd: false });
  const lookup = qq.startsWith("/") ? qq : undefined;

  async function load<K extends "sens" | "chg" | "rd", T>(
    k: K,
    path: string,
    params: Params,
    after: string | undefined,
    set: (fn: (s: List<T>) => List<T>, p: Page<T>) => void,
    key: (t: T) => string,
  ) {
    const id = ++runs.current[k];
    busy.current[k] = true;
    set((s) => ({ ...s, loading: true }), { items: [] });
    try {
      const p = await api.get<Page<T>>(path, { ...params, from: from.current, limit: LIMIT, after });
      if (id !== runs.current[k]) return;
      set(
        (s) => ({
          items: after ? appendUnique(s.items, p.items ?? [], key) : (p.items ?? []),
          next: p.next || undefined,
          gen: s.gen + 1,
          loading: false,
          error: undefined,
        }),
        p,
      );
    } catch (e) {
      if (id === runs.current[k]) set((s) => ({ ...s, loading: false, error: asApiError(e) }), { items: [] });
    } finally {
      if (id === runs.current[k]) busy.current[k] = false;
    }
  }

  const loadSens = (after?: string) =>
    load<"sens", FileAccess>(
      "sens",
      "/v1/files/sensitive",
      { q: qq, category: cat || undefined },
      after,
      (fn, p) =>
        setSens((s) => {
          const n = fn(s);
          const fp = p as FilesPage;
          return { ...s, ...n, cats: fp.categories ?? s.cats, total: fp.categories ? fp.total : s.total };
        }),
      (r) => `${r.day}/${r.id}`,
    );
  const loadChg = (after?: string) =>
    load<"chg", FsEvent>(
      "chg",
      "/v1/events/fs",
      // Rule hits: every operation a rule decided, not only the changes. A
      // refused read or open is the op "open", which is not a change.
      { q: qq, changes: hits ? undefined : 1, hits },
      after,
      (fn) => setChg((s) => fn(s)),
      (r) => `${r.day}/${r.id}`,
    );
  const loadRd = (after?: string) =>
    load<"rd", ReadLogItem>(
      "rd",
      "/v1/files/reads",
      { q: lookup ? "" : qq },
      after,
      (fn) => setRd((s) => fn(s)),
      (r) => `${r.day}/${r.tier}/${r.exe}/${r.path}/${r.first}`,
    );

  useEffect(() => {
    from.current = range.from();
    void loadSens();
    void loadChg();
    void loadRd();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [range.key, qq]);
  useEffect(() => {
    if (runs.current.sens > 0) void loadSens();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cat]);
  useEffect(() => {
    if (runs.current.chg > 0) void loadChg();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hits]);

  // A full path: who read it (all tiers, sensitive reads too).
  useEffect(() => {
    if (!lookup) {
      setWho(undefined);
      return;
    }
    let alive = true;
    api.get<Page<ReadHit>>("/v1/reads", { path: lookup, from: range.from(), limit: 1000 }).then(
      (p) => alive && setWho({ path: lookup, hits: p.items ?? [] }),
      () => alive && setWho({ path: lookup, hits: [] }),
    );
    return () => {
      alive = false;
    };
  }, [lookup, range.key]);

  // New rows stored: refresh the first page of the tab in view, not while
  // it loads, and not while a search is typed in (a search reads rows:
  // it runs again on a change of the text, range or tab only). A Changes
  // search still reading its parts (an empty page with a next) is kept.
  const refreshTab = () => {
    if (tab === "sensitive" && !busy.current.sens && sens.items.length <= LIMIT) void loadSens();
    if (tab === "changes" && !busy.current.chg && chg.items.length <= LIMIT && !(chg.next && chg.items.length === 0)) void loadChg();
    if (tab === "reads" && !lookup && !busy.current.rd && rd.items.length <= LIMIT) void loadRd();
  };
  useOnLive(live, () => {
    if (qq) return;
    from.current = range.from();
    refreshTab();
  });
  // A tab comes into view: its counts may be old.
  const shownTab = useRef(tab);
  useEffect(() => {
    if (shownTab.current === tab) return;
    shownTab.current = tab;
    if (!qq) refreshTab();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  const listCount = (l: List<unknown>) => (l.gen === 0 ? "" : ` ${fmtNum(l.items.length)}${l.next ? "+" : ""}`);
  const readsN = lookup ? (who ? ` ${fmtNum(who.hits.length)}` : "") : listCount(rd);
  const tabs: { key: Tab; label: string; title?: string }[] = [
    { key: "sensitive", label: `Sensitive${sens.gen ? ` ${fmtNum(sens.total)}` : ""}`, title: "Reads and changes of keys, credentials, history and other sensitive files" },
    {
      key: "changes",
      // With Rule hits on the tab also lists reads and opens a rule
      // decided, so it does not say "Changes" then.
      label: `${hits ? "Rule hits" : "Changes"}${listCount(chg)}`,
      title: hits ? "Every file operation a rule decided: changes, and reads and opens that a rule refused or reported" : "Every file created, written, renamed or deleted",
    },
    { key: "reads", label: `Reads${readsN}`, title: "The compact read log (profiles with file reads on)" },
  ];
  const count =
    tab === "sensitive"
      ? countText(cat ? (sens.cats.find((c) => c.id === cat)?.n ?? 0) : sens.total, "access", "accesses")
      : tab === "changes"
        ? countText(chg.items.length, hits ? "rule hit" : "change", hits ? "rule hits" : "changes", !!chg.next)
        : lookup
          ? countText(who?.hits.length ?? 0, "reader", "readers")
          : countText(rd.items.length, "read", "reads", !!rd.next);

  // What the tab is for, in one line (Sensitive has its text under the categories).
  const intro =
    tab === "changes"
      ? hits
        ? "File operations that a file rule allowed, refused or reported: changes, and also reads."
        : "Each time a program created, wrote, renamed or deleted a file. Most of it is normal background work."
      : tab === "reads"
        ? lookup
          ? "Programs with a recorded read of this file."
          : "Files that programs opened to read. Recorded only while All reads is on, or for profiles with file reads on. Sensitive files are always recorded: see the Sensitive tab."
        : "";

  const openProc = (key: string, r: { session: string; pid: number; exe: string }, access?: DrawerAccess) => setOpen({ key, ...r, access });
  const cur = tab === "sensitive" ? sens : tab === "changes" ? chg : rd;
  return (
    <section className="fill">
      <div className="tb">
        <SearchField value={q} onChange={setQ} placeholder="Path or program" width={260} />
        <Segmented items={tabs} value={tab} onChange={setTab} label="Files" />
        {tab === "reads" && <AllReadsToggle />}
        {tab === "changes" && (
          <button className={hits ? "toggle on" : "toggle"} onClick={() => setHits((h) => !h)} title="Only events a rule decided (not observe): changes, and also reads and opens that a rule refused or reported">
            Rule hits
          </button>
        )}
        <span className="tb-count">{count}</span>
      </div>
      {intro && <p className="files-intro muted">{intro}</p>}
      <ErrorLine error={cur.error} />
      {tab === "sensitive" && (
        <div className="grow files-split">
          <Categories cats={sens.cats} total={sens.total} value={cat} onChange={setCat} />
          <div className="pane">
            <DataTable
              // files2: the widths kept for "files-…" are of the old column order.
              id="files2-sensitive"
              cols={SENS_COLS}
              rows={sens.items}
              rowKey={(r) => `${r.day}/${r.id}`}
              onRow={(r) => openProc(`${r.day}/${r.id}`, { session: r.session, pid: r.pid, exe: r.exe }, eventAccess(r, "sensitive", r.category))}
              selected={open?.key}
              loading={sens.loading}
              empty={qq || cat ? "No access matches." : "No access to a file of these kinds in this range."}
            />
            <MoreSentinel active={!!sens.next} rev={sens.gen} onMore={() => !busy.current.sens && sens.next && void loadSens(sens.next)} />
          </div>
        </div>
      )}
      {tab === "changes" && (
        <div className="pane">
          <DataTable
            id="files2-changes"
            cols={CHG_COLS}
            rows={chg.items}
            rowKey={(r) => `${r.day}/${r.id}`}
            onRow={(r) => openProc(`${r.day}/${r.id}`, { session: r.session, pid: pidOf(r.session), exe: r.exe }, eventAccess(r, "changes"))}
            selected={open?.key}
            // A search reads the rows a part at a time: an empty page with
            // a next one is still searching.
            loading={chg.loading || (!!chg.next && chg.items.length === 0)}
            empty={hits ? "No rule hit matches." : qq ? "No change matches." : "No file changes in this range."}
          />
          <MoreSentinel active={!!chg.next} rev={chg.gen} onMore={() => !busy.current.chg && chg.next && void loadChg(chg.next)} />
        </div>
      )}
      {tab === "reads" && (
        <div className="pane">
          {lookup ? (
            who && (
              <DataTable
                id="files2-who"
                cols={WHO_COLS}
                rows={who.hits}
                rowKey={(h, i) => `${i}/${h.tier}/${h.exe}`}
                onRow={(h) => h.session && openProc("", { session: h.session, pid: pidOf(h.session), exe: h.exe })}
                empty={`No recorded read of ${lookup} in this range.`}
              />
            )
          ) : (
            <>
              <DataTable
                id="files2-reads"
                cols={READ_COLS}
                rows={rd.items}
                rowKey={(r) => `${r.day}/${r.tier}/${r.exe}/${r.path}/${r.first}`}
                onRow={(r) => r.session && openProc(`${r.day}/${r.tier}/${r.exe}/${r.path}/${r.first}`, { session: r.session, pid: r.pid, exe: r.exe }, readAccess(r))}
                selected={open?.key}
                loading={rd.loading}
                empty={qq ? "No read matches." : ""}
              />
              {!rd.loading && rd.items.length === 0 && !qq && <ReadsEmpty onSetup={() => go("setup", { tab: "profiles" })} onDocs={() => go("docs", { tab: "profiles" })} />}
              <MoreSentinel active={!!rd.next} rev={rd.gen} onMore={() => !busy.current.rd && rd.next && void loadRd(rd.next)} />
            </>
          )}
        </div>
      )}
      {open && <ProcessDrawer key={open.session} row={stubRow(open)} access={open.access} onClose={() => setOpen(undefined)} />}
    </section>
  );
}

/** The clicked event, for the process drawer. */
function eventAccess(
  r: { ts: number; op: string; access: string; path: string; target_path: string; result: string },
  list: "changes" | "sensitive",
  category?: string,
): DrawerAccess {
  return {
    path: r.path,
    target: r.target_path || undefined,
    action: did(r.op, r.access),
    result: r.result,
    category: category ? (CAT_LABEL[category] ?? category) : undefined,
    time: fmtTime(r.ts),
    event: { ts: r.ts, op: r.op },
    list,
  };
}

/** The clicked line of the read log (many reads in one line: no single event). */
function readAccess(r: ReadLogItem): DrawerAccess {
  const n = r.tier === "burst" ? countText(r.count, "file", "files") : countText(r.count, "read", "reads");
  return {
    path: r.path,
    action: `read (${n})`,
    time: r.first === r.last ? fmtTime(r.last) : `${fmtTime(r.first)} to ${fmtTime(r.last)}`,
  };
}

/** The pid of "<boot>:<pid>:<version>", or 0. */
function pidOf(session: string): number {
  const p = session.split(":");
  return p.length >= 3 ? Number(p[p.length - 2]) || 0 : 0;
}

/** What the process drawer shows until its detail loads. */
function stubRow(r: { session: string; pid: number; exe: string }): ProcessRow {
  return {
    session: r.session, pid: r.pid, path: "", name: progName(r.exe), args: [], signature: "unknown",
    signing_id: "", team_id: "", exe: r.exe, flows: 0, hosts: 0, bytes_out: 0, bytes_in: 0, changes: 0,
    sensitive: 0, http: 0, first_ts: 0, last_ts: 0,
  };
}

function Categories({ cats, total, value, onChange }: { cats: FileCategoryCount[]; total: number; value: string; onChange: (c: string) => void }) {
  // Other (sensitive paths outside every category) only when it has rows.
  const shown = cats.filter((c) => c.id !== "other" || c.n > 0);
  const kept = cats.filter((c) => c.reads_kept && c.id !== "other").map((c) => c.label);
  const item = (id: string, label: string, n: number) => (
    <button
      key={id}
      type="button"
      aria-pressed={id === value}
      className={["files-cat", id === value ? "on" : "", n === 0 ? "zero" : ""].join(" ").trim()}
      onClick={() => onChange(id)}
    >
      <span className="nav-label">{label}</span>
      <span className={n > 0 ? "red" : "muted"}>{fmtNum(n)}</span>
    </button>
  );
  return (
    <div className="files-cats" role="group" aria-label="Categories">
      {item("", "All categories", total)}
      {shown.map((c) => item(c.id, c.label, c.n))}
      <p className="files-foot">
        Reads are kept for every program only under the sensitive paths (the default list and your profiles&apos;
        sensitive paths{kept.length > 0 && `: ${kept.join(", ")}`}). Changes are kept for every category. Other reads only
        for profiles with file reads on.
      </p>
    </div>
  );
}

function ReadsEmpty({ onSetup, onDocs }: { onSetup: () => void; onDocs: () => void }) {
  return (
    <div className="pad muted">
      <p>
        No reads in this range. To record them, turn on <strong>All reads</strong> (above), or file reads in a profile.
      </p>
      <button onClick={onSetup}>Setup → Profiles</button> <button onClick={onDocs}>How profiles work</button>
    </div>
  );
}

const TIERS: Record<string, string> = { index: "read", burst: "folder scan", event: "single read" };

// The file is the first column: it must be in view in a narrow window too,
// where the table scrolls sideways.
const SENS_COLS: Col<FileAccess>[] = [
  { id: "path", label: "File", className: "prog", render: (r) => <FileCell path={r.path} target={r.target_path} category={r.category} /> },
  { id: "d", label: "Action", className: "nowrap", render: (r) => <Action r={r} /> },
  { id: "p", label: "Program", className: "files-prog", render: (r) => <Program exe={r.exe} pid={r.pid} /> },
  { id: "t", label: "Time", className: "nowrap", render: (r) => fmtTime(r.ts) },
  { id: "b", label: "", className: "nowrap row-act", render: (r) => <BlockButton r={r} /> },
];

const CHG_COLS: Col<FsEvent>[] = [
  { id: "path", label: "File", className: "prog", render: (r) => <FileCell path={r.path} target={r.target_path} /> },
  { id: "d", label: "Action", className: "nowrap", render: (r) => <Action r={r} /> },
  { id: "p", label: "Program", className: "files-prog", render: (r) => <Program exe={r.exe} pid={pidOf(r.session)} /> },
  { id: "t", label: "Time", className: "nowrap", render: (r) => fmtTime(r.ts) },
  { id: "rule", label: "Rule", render: (r) => r.rule },
  { id: "b", label: "", className: "nowrap row-act", render: (r) => <BlockButton r={r} /> },
];

const READ_COLS: Col<ReadLogItem>[] = [
  {
    id: "path",
    label: "File",
    className: "prog",
    render: (r) => <FileCell path={r.path} note={r.tier === "burst" ? countText(r.count, "file", "files") : undefined} />,
  },
  { id: "p", label: "Program", className: "files-prog", render: (r) => <Program exe={r.exe} pid={r.pid} /> },
  { id: "h", label: "How", className: "nowrap", render: (r) => TIERS[r.tier] ?? r.tier },
  { id: "n", label: "Reads", num: true, render: (r) => (r.tier === "burst" ? "" : fmtNum(r.count)) },
  { id: "t", label: "Last read", className: "nowrap", render: (r) => fmtTime(r.last) },
  { id: "f", label: "First read", className: "nowrap", render: (r) => <span className="muted">{fmtTime(r.first)}</span> },
];

// Who read the searched file: the program is the first column.
const WHO_COLS: Col<ReadHit>[] = [
  { id: "p", label: "Program", className: "prog files-prog", render: (h) => <Program exe={h.exe} pid={pidOf(h.session)} /> },
  { id: "h", label: "How", className: "nowrap", render: (h) => TIERS[h.tier] ?? h.tier },
  { id: "n", label: "Count", num: true, render: (h) => fmtNum(h.count) },
  { id: "l", label: "Last", className: "nowrap", render: (h) => fmtTime(h.last) },
  { id: "f", label: "First", className: "nowrap", render: (h) => fmtTime(h.first) },
  { id: "s", label: "", render: (h) => h.sensitive && <Badge tone="red">sensitive</Badge> },
];

/** Category labels for the rows (the API sends them with the counts). */
const CAT_LABEL: Record<string, string> = {
  ssh: "SSH keys",
  gpg: "GPG keys",
  credentials: "Credentials",
  history: "Shell history",
  env: "Env files",
  keychains: "Keychains",
  browser: "Browser profiles",
  mail: "Mail and messages",
  passwords: "Password managers",
  persistence: "Persistence",
  other: "Other sensitive paths",
};
