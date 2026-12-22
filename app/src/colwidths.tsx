// Resizable table columns: drag a header's right edge;
// widths are kept per table in localStorage; double-click the edge resets.

import { useRef, useState, type MouseEvent as ReactMouseEvent, type ReactNode } from "react";

const PREFIX = "gw.colw.";
const MIN_WIDTH = 40;

function load(key: string, n: number): number[] | null {
  try {
    const v = JSON.parse(localStorage.getItem(PREFIX + key) ?? "null");
    return Array.isArray(v) && v.length === n && v.every((x) => typeof x === "number" && x > 0) ? v : null;
  } catch {
    return null; // storage unavailable or a bad value
  }
}

function save(key: string, w: number[] | null) {
  try {
    if (w) localStorage.setItem(PREFIX + key, JSON.stringify(w.map(Math.round)));
    else localStorage.removeItem(PREFIX + key);
  } catch {
    // storage unavailable: widths last for this view only
  }
}

/**
 * useColWidths gives a table resizable columns. Until the first drag the
 * table lays out by content; then it switches to fixed widths for every
 * column, measured from the header cells.
 */
export function useColWidths(key: string, n: number) {
  const [widths, setWidths] = useState<number[] | null>(() => load(key, n));
  const tableRef = useRef<HTMLTableElement>(null);
  const live = widths && widths.length === n ? widths : null;

  const start = (i: number, e: ReactMouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    const ths = tableRef.current ? Array.from(tableRef.current.tHead?.rows[0]?.cells ?? []) : [];
    const base = live ?? ths.map((th) => th.getBoundingClientRect().width);
    if (base.length !== n) return;
    const x0 = e.clientX;
    let cur = base;
    let moved = false;
    const move = (ev: MouseEvent) => {
      if (ev.buttons === 0) {
        up(); // the button came up outside the window
        return;
      }
      moved = true;
      cur = base.slice();
      cur[i] = Math.max(MIN_WIDTH, base[i] + ev.clientX - x0);
      setWidths(cur);
    };
    const up = () => {
      window.removeEventListener("mousemove", move);
      window.removeEventListener("mouseup", up);
      window.removeEventListener("blur", up);
      document.body.classList.remove("col-resizing");
      // A click without a drag keeps the layout as it is.
      if (moved) save(key, cur);
    };
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
    window.addEventListener("blur", up);
    document.body.classList.add("col-resizing");
  };

  const reset = (e: ReactMouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setWidths(null);
    save(key, null);
  };

  /** The resize grip for header cell i. */
  const grip = (i: number): ReactNode => (
    <span
      className="col-grip"
      role="separator"
      aria-orientation="vertical"
      title="Drag to resize; double-click to reset"
      onMouseDown={(e) => start(i, e)}
      onDoubleClick={reset}
      onClick={(e) => e.stopPropagation()}
    />
  );

  const tableProps = live
    ? { ref: tableRef, className: "fixed", style: { width: live.reduce((a, b) => a + b, 0) } }
    : { ref: tableRef };
  const colgroup = live ? (
    <colgroup>
      {live.map((w, i) => (
        <col key={i} style={{ width: w }} />
      ))}
    </colgroup>
  ) : null;

  return { tableProps, colgroup, grip };
}
