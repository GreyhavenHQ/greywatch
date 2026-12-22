// Shared layout v2 components: table, toolbar, badges, drawer,
// segmented control, time range.

import { useEffect, useRef, type FocusEvent, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";
import { useColWidths } from "./colwidths";
import { Icon } from "./icons";
import { RANGE_KEYS, rangeShort, useRange } from "./range";
import { fmtBytes, fmtNum } from "./util";

export type Order = "asc" | "desc";
export type Sort = { key: string; order: Order };

export type Col<T> = {
  /** Unique column id. */
  id: string;
  label: string;
  /** Right-aligned, tabular digits. */
  num?: boolean;
  /** The API sort key; set = the header sorts on click. */
  sort?: string;
  /** The order a first click sorts by (numbers: desc, text: asc). */
  first?: Order;
  className?: string;
  title?: string;
  render: (r: T) => ReactNode;
};

/**
 * A dense table: sticky header, sortable headers (↓/↑ on the sort column),
 * right-aligned numbers. onRow makes rows clickable; selected marks one
 * (also in a table without onRow).
 */
export function DataTable<T>({
  cols,
  rows,
  rowKey,
  sort,
  onSort,
  onRow,
  selected,
  empty = "No rows.",
  loading,
  id,
}: {
  cols: Col<T>[];
  rows: T[];
  rowKey: (r: T, i: number) => string;
  sort?: Sort;
  onSort?: (s: Sort) => void;
  onRow?: (r: T) => void;
  selected?: string;
  empty?: string;
  loading?: boolean;
  /** Key for the remembered column widths (default: the column ids). */
  id?: string;
}) {
  const cw = useColWidths(id ?? cols.map((c) => c.id).join(","), cols.length);
  // Enter or Space on a focused header or row acts as a click.
  const activate = (e: ReactKeyboardEvent, fn: () => void) => {
    if (e.target !== e.currentTarget || (e.key !== "Enter" && e.key !== " ")) return;
    e.preventDefault();
    fn();
  };
  const click = (c: Col<T>) => {
    if (!c.sort || !onSort) return;
    if (sort?.key === c.sort) onSort({ key: c.sort, order: sort.order === "desc" ? "asc" : "desc" });
    else onSort({ key: c.sort, order: c.first ?? (c.num ? "desc" : "asc") });
  };
  return (
    <div className="dt">
      <table {...cw.tableProps}>
        {cw.colgroup}
        <thead>
          <tr>
            {cols.map((c, ci) => {
              const on = !!c.sort && sort?.key === c.sort;
              return (
                <th
                  key={c.id}
                  className={[c.num ? "num" : "", c.sort && onSort ? "sortable" : "", on ? "sorted" : "", c.className ?? ""].join(" ").trim() || undefined}
                  title={c.title}
                  onClick={() => click(c)}
                  tabIndex={c.sort && onSort ? 0 : undefined}
                  onKeyDown={c.sort && onSort ? (e) => activate(e, () => click(c)) : undefined}
                  aria-sort={on ? (sort!.order === "asc" ? "ascending" : "descending") : undefined}
                >
                  {c.num && on && <span className="arrow">{sort!.order === "asc" ? "↑" : "↓"}</span>}
                  {c.label}
                  {!c.num && on && <span className="arrow">{sort!.order === "asc" ? "↑" : "↓"}</span>}
                  {cw.grip(ci)}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => {
            const k = rowKey(r, i);
            return (
              <tr
                key={k}
                className={[onRow ? "click" : "", k === selected ? "sel" : ""].join(" ").trim() || undefined}
                onClick={onRow ? () => onRow(r) : undefined}
                tabIndex={onRow ? 0 : undefined}
                onKeyDown={onRow ? (e) => activate(e, () => onRow(r)) : undefined}
              >
                {cols.map((c) => (
                  <td key={c.id} className={[c.num ? "num" : "", c.className ?? ""].join(" ").trim() || undefined}>
                    {c.render(r)}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
      {rows.length === 0 && <p className="muted pad">{loading ? "Loading…" : empty}</p>}
    </div>
  );
}

/** A count with thousands separators; zero muted; red or amber when above 0. */
export function Num({ n, red, amber }: { n: number; red?: boolean; amber?: boolean }) {
  if (!n) return <span className="zero">0</span>;
  return <span className={red ? "red" : amber ? "amber" : undefined}>{fmtNum(n)}</span>;
}

/** A byte count (KB, MB…); zero muted. */
export function Bytes({ n }: { n: number }) {
  if (!n) return <span className="zero">0</span>;
  return <>{fmtBytes(n)}</>;
}

/**
 * Search field, a one-line scope text and the row count. lead: controls
 * before the search (a page's tabs); children: extra controls after it.
 */
export function Toolbar({
  lead,
  search,
  onSearch,
  placeholder,
  scope,
  count,
  children,
}: {
  lead?: ReactNode;
  search?: string;
  onSearch?: (v: string) => void;
  placeholder?: string;
  scope?: ReactNode;
  count?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="tb">
      {lead}
      {onSearch && <SearchField value={search ?? ""} onChange={onSearch} placeholder={placeholder} />}
      {children}
      {scope && <span className="tb-scope">{scope}</span>}
      <span className="tb-count">{count}</span>
    </div>
  );
}

export function SearchField({
  value,
  onChange,
  placeholder,
  width,
  onEnter,
  list,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  width?: number;
  onEnter?: () => void;
  /** A datalist id for suggestions. */
  list?: string;
}) {
  return (
    <label className="search" style={width ? { width } : undefined}>
      <Icon.search />
      <input
        value={value}
        placeholder={placeholder}
        spellCheck={false}
        list={list}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Escape" && value) onChange("");
          if (e.key === "Enter" && onEnter) onEnter();
        }}
      />
    </label>
  );
}

/** "2,162 processes"; "200+ events" when more pages exist and no total is known. */
export function countText(n: number, one: string, many: string, more?: boolean): string {
  return `${fmtNum(n)}${more ? "+" : ""} ${n === 1 && !more ? one : many}`;
}

export function Badge({ children, tone, title }: { children: ReactNode; tone?: "amber" | "red" | "blue" | "green"; title?: string }) {
  return (
    <span className={tone ? `tag ${tone}` : "tag"} title={title}>
      {children}
    </span>
  );
}

const SIG: Record<string, { label: string; tone?: "amber"; title: string }> = {
  apple: { label: "Apple", title: "macOS platform binary" },
  signed: { label: "Signed", title: "Valid signature" },
  adhoc: { label: "Ad hoc", tone: "amber", title: "Ad hoc signature: no signer identity" },
  unsigned: { label: "Unsigned", tone: "amber", title: "No signature" },
  unknown: { label: "Unknown", title: "Signature not known" },
};

export function SigBadge({ sig }: { sig: string }) {
  const s = SIG[sig] ?? SIG.unknown;
  return (
    <Badge tone={s.tone} title={s.title}>
      {s.label}
    </Badge>
  );
}

/**
 * A segmented control (white pill on the selected item). As tabs (default)
 * or, with radio, a choice of one value (a filter, the time range). Arrow
 * keys, Home and End move the selection; Tab reaches the selected item only.
 * ids: for tabs, the element ids of each key's tab and panel (the page
 * renders the selected tab's panel only).
 */
export function Segmented<K extends string>({
  items,
  value,
  onChange,
  radio,
  label,
  ids,
}: {
  items: { key: K; label: ReactNode; title?: string }[];
  value: K;
  onChange: (k: K) => void;
  radio?: boolean;
  /** The accessible name of the group. */
  label?: string;
  ids?: (k: K) => { tab: string; panel: string };
}) {
  const ref = useRef<HTMLDivElement>(null);
  const onKey = (e: ReactKeyboardEvent) => {
    const n = items.length;
    const i = items.findIndex((it) => it.key === value);
    const step: Record<string, number> = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: n - 1 };
    if (n === 0 || !(e.key in step)) return;
    e.preventDefault();
    const to = (step[e.key] + n) % n;
    onChange(items[to].key);
    ref.current?.querySelectorAll<HTMLButtonElement>(":scope > button")[to]?.focus();
  };
  return (
    <div className="seg" role={radio ? "radiogroup" : "tablist"} aria-label={label} ref={ref} onKeyDown={onKey}>
      {items.map((it) => {
        const on = it.key === value;
        const id = ids?.(it.key);
        return (
          <button
            key={it.key}
            type="button"
            role={radio ? "radio" : "tab"}
            aria-selected={radio ? undefined : on}
            aria-checked={radio ? on : undefined}
            id={id?.tab}
            aria-controls={on ? id?.panel : undefined}
            tabIndex={on ? 0 : -1}
            className={on ? "on" : undefined}
            title={it.title}
            onClick={() => onChange(it.key)}
          >
            {it.label}
          </button>
        );
      })}
    </div>
  );
}

/** The header's global time range. */
export function TimeRange() {
  const r = useRange();
  return (
    <Segmented
      radio
      label="Time range"
      items={RANGE_KEYS.map((k) => ({ key: k, label: rangeShort(k) }))}
      value={r.key}
      onChange={r.set}
    />
  );
}

/**
 * A detail panel on the right, over the page. Escape or × closes it. wide:
 * for long content (conversations, HTTP bodies).
 */
export function Drawer({
  title,
  sub,
  onClose,
  wide,
  under,
  children,
}: {
  title: ReactNode;
  sub?: ReactNode;
  onClose: () => void;
  wide?: boolean;
  /** Another drawer is open over this one: hidden (it keeps its scroll), and Escape closes the other. */
  under?: boolean;
  children: ReactNode;
}) {
  useEffect(() => {
    if (under) return;
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !(e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)) onClose();
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose, under]);
  return (
    <aside className={["drawer", wide ? "wide" : "", under ? "under" : ""].join(" ").trim()} aria-hidden={under || undefined}>
      <div className="drawer-head">
        <div className="drawer-title">
          <strong>{title}</strong>
          {sub && <div className="muted small">{sub}</div>}
        </div>
        <button className="icon-btn" onClick={onClose} title="Close (Esc)" aria-label="Close">
          <Icon.close />
        </button>
      </div>
      <div className="drawer-body">{children}</div>
    </aside>
  );
}

/**
 * Calls onMore when the bottom of a list scrolls into view (infinite scroll),
 * once per page: rev is the row count, a new page makes a new observer (so a
 * sentinel still in view loads the next one). The button loads on click.
 */
export function MoreSentinel({ onMore, active, rev }: { onMore: () => void; active: boolean; rev: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const cb = useRef(onMore);
  cb.current = onMore;
  useEffect(() => {
    const el = ref.current;
    if (!el || !active) return;
    let fired = false;
    const io = new IntersectionObserver(
      (es) => {
        if (!fired && es.some((e) => e.isIntersecting)) {
          fired = true;
          cb.current();
        }
      },
      { rootMargin: "200px" },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [active, rev]);
  if (!active) return null;
  return (
    <div ref={ref} className="more-sentinel">
      <button className="more" onClick={onMore}>
        Load more
      </button>
    </div>
  );
}

/** Program arguments, quoted where needed: after argv[0], or all with whole. */
export function argsText(args?: string[] | null, whole = false): string {
  return (args ?? [])
    .slice(whole ? 0 : 1)
    .map((a) => (a === "" || /[\s"'\\$`]/.test(a) ? `'${a.replace(/'/g, `'\\''`)}'` : a))
    .join(" ");
}

/**
 * The handlers of a field, or of a group of fields, that saves (commit) when
 * the focus leaves it or on Enter. A move between the fields of a group is
 * not a leave. A window that goes to the background also blurs the field,
 * but the field stays the active element: that is not a leave, so a
 * half-typed value does not save (and ask for the confirmation) then.
 */
export function saveOnLeave(commit: () => void) {
  return {
    onBlur: (e: FocusEvent<HTMLElement>) => {
      const to = e.relatedTarget ?? document.activeElement;
      if (!e.currentTarget.contains(to)) commit();
    },
    onKeyDown: (e: ReactKeyboardEvent<HTMLElement>) => {
      if (e.key === "Enter" && e.target instanceof HTMLInputElement) e.target.blur();
    },
  };
}
