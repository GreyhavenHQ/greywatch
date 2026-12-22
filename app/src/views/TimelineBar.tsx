import { memo, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { api } from "../api/client";
import type { TimelineOverview } from "../api/timeline";
import { useLiveEvery, useLoad } from "../hooks";
import { useRange } from "../range";
import { fmtNum } from "../util";

/** Lanes of the activity bar, top to bottom. */
export type LaneKey = keyof TimelineOverview["lanes"];
export const LANES: { key: LaneKey; label: string; color: string; title: string }[] = [
  { key: "calls", label: "LLM calls", color: "var(--lane-calls)", title: "Calls to the model" },
  { key: "commands", label: "Commands", color: "var(--lane-cmd)", title: "Commands the agent ran for you" },
  { key: "processes", label: "Processes", color: "var(--lane-proc)", title: "Other processes started" },
  { key: "files", label: "Files", color: "var(--lane-files)", title: "Files changed" },
  { key: "network", label: "Network", color: "var(--lane-net)", title: "Connections opened" },
  { key: "sensitive", label: "Sensitive", color: "var(--lane-sens)", title: "Sensitive files read by the agent or its commands" },
  { key: "flags", label: "Flags", color: "var(--lane-flags)", title: "Denied operations, flagged calls, credentials over plain HTTP, sensitive reads" },
];

const ROW = 7; // px per lane
const GAP = 2;

/** A time of day; with seconds when the span is short. */
function at(ms: number, span: number): string {
  const d = new Date(ms);
  return d.toLocaleTimeString(undefined, span < 3_600_000 ? { hour: "2-digit", minute: "2-digit", second: "2-digit" } : { hour: "2-digit", minute: "2-digit" });
}

/**
 * The session at a glance: one lane per kind of activity over the
 * session's life, a marker for the steps in view (view), and a click,
 * drag or arrow key to go to a moment (onSeek with its ts). dim: lanes the
 * timeline's filters hide.
 */
export const TimelineBar = memo(function TimelineBar({
  session,
  running,
  view,
  dim,
  onSeek,
}: {
  session: string;
  running: boolean;
  view?: { from: number; to: number };
  dim: Set<LaneKey>;
  onSeek: (ts: number) => void;
}) {
  const range = useRange();
  const live = useLiveEvery(5000);
  const o = useLoad(
    () =>
      api.get<TimelineOverview>(`/v1/sessions/${encodeURIComponent(session)}/timeline/overview`, {
        from: range.from(),
        buckets: 240,
      }),
    // A running session's bar follows new rows; an ended one loads once per range.
    [session, range.key, running ? live : 0],
  );
  const data = o.data;
  const box = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState<number>(); // bucket under the pointer
  const [drag, setDrag] = useState<number>(); // the ts a drag points at
  const dragging = useRef(false);

  const n = data?.lanes.calls.length ?? 0;
  const span = data ? Math.max(data.end - data.start, 1) : 1;
  const max = useMemo(() => {
    const m: Partial<Record<LaneKey, number>> = {};
    if (data) for (const l of LANES) m[l.key] = Math.max(1, ...data.lanes[l.key]);
    return m;
  }, [data]);
  const totals = useMemo(() => {
    const t: Partial<Record<LaneKey, number>> = {};
    if (data) for (const l of LANES) t[l.key] = data.lanes[l.key].reduce((a, b) => a + b, 0);
    return t;
  }, [data]);

  // The lanes, drawn once per overview (not on each hover or drag move).
  const h = LANES.length * (ROW + GAP) - GAP;
  const lanes = useMemo(
    () =>
      data && n > 0 ? (
        <svg width="100%" height={h} viewBox={`0 0 ${n} ${h}`} preserveAspectRatio="none" aria-hidden="true">
          {LANES.map((l, i) => {
            const lane = data.lanes[l.key];
            const m = max[l.key] ?? 1;
            const y = i * (ROW + GAP);
            return (
              <g key={l.key} opacity={dim.has(l.key) ? 0.2 : 1}>
                <rect x={0} y={y} width={n} height={ROW} className="tl-lane-bg" />
                {lane.map((c, b) =>
                  c > 0 ? (
                    <rect
                      key={b}
                      x={b}
                      y={y}
                      width={1}
                      height={ROW}
                      fill={l.color}
                      // Log scale: one event is visible, a burst is solid.
                      opacity={0.35 + 0.65 * (Math.log1p(c) / Math.log1p(m))}
                    />
                  ) : null,
                )}
              </g>
            );
          })}
        </svg>
      ) : null,
    [data, n, h, max, dim],
  );

  if (!data || n === 0) {
    return (
      <div className="tl-act empty muted small">
        {o.loading ? "Loading activity…" : o.error ? <span className="error">Activity: {o.error.message}</span> : "No activity."}
      </div>
    );
  }

  const frac = (clientX: number) => {
    const r = box.current!.getBoundingClientRect();
    return Math.min(1, Math.max(0, (clientX - r.left) / r.width));
  };
  const tsAt = (f: number) => Math.round(data.start + f * span);
  const pct = (ts: number) => ((Math.min(Math.max(ts, data.start), data.end) - data.start) / span) * 100;

  const down = (e: PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    dragging.current = true;
    e.currentTarget.setPointerCapture(e.pointerId);
    setDrag(tsAt(frac(e.clientX)));
  };
  const move = (e: PointerEvent<HTMLDivElement>) => {
    const f = frac(e.clientX);
    setHover(Math.min(n - 1, Math.floor(f * n)));
    if (dragging.current) setDrag(tsAt(f));
  };
  const up = (e: PointerEvent<HTMLDivElement>) => {
    if (!dragging.current) return;
    dragging.current = false;
    setDrag(undefined);
    onSeek(tsAt(frac(e.clientX)));
  };
  // Arrow keys: the step before or after the one in view.
  const key = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight" && e.key !== "Home" && e.key !== "End") return;
    e.preventDefault();
    const steps = data.steps;
    if (steps.length === 0) return;
    if (e.key === "Home") return onSeek(steps[0]);
    if (e.key === "End") return onSeek(steps[steps.length - 1]);
    // Nothing in view yet: from before the first step.
    const cur = view?.from ?? data.start - 1;
    if (e.key === "ArrowRight") {
      const next = steps.find((s) => s > cur);
      if (next !== undefined) onSeek(next);
    } else {
      let prev: number | undefined;
      for (const s of steps) if (s < cur) prev = s;
      if (prev !== undefined) onSeek(prev);
    }
  };

  const hb = hover !== undefined ? { from: data.start + hover * data.bucket_ms, to: data.start + (hover + 1) * data.bucket_ms } : undefined;
  return (
    <div className="tl-act">
      <div className="tl-legend">
        {LANES.map((l) => (
          <span key={l.key} className={dim.has(l.key) ? "tl-lg off" : "tl-lg"} title={l.title}>
            <i style={{ background: l.color }} />
            {l.label} <span className="muted">{fmtNum(totals[l.key] ?? 0)}</span>
          </span>
        ))}
      </div>
      <div
        ref={box}
        className="tl-track"
        role="slider"
        tabIndex={0}
        aria-label="Session activity: click or use the arrow keys to go to a moment"
        aria-valuemin={data.start}
        aria-valuemax={data.end}
        aria-valuenow={view?.from ?? data.start}
        aria-valuetext={view ? at(view.from, span) : undefined}
        style={{ height: h }}
        onPointerDown={down}
        onPointerMove={move}
        onPointerUp={up}
        onPointerCancel={() => {
          dragging.current = false;
          setDrag(undefined);
        }}
        onLostPointerCapture={() => {
          dragging.current = false;
          setDrag(undefined);
        }}
        onPointerLeave={() => setHover(undefined)}
        onKeyDown={key}
      >
        {lanes}
        {view && (
          <div
            className="tl-view"
            style={{ left: `${pct(view.from)}%`, width: `${Math.max(pct(view.to) - pct(view.from), 0.4)}%` }}
          />
        )}
        {drag !== undefined && <div className="tl-cursor" style={{ left: `${pct(drag)}%` }} />}
        {hover !== undefined && hb && (
          <div className="tl-tip" style={{ left: `${(hover / n) * 100}%` }}>
            <b>{at(hb.from, span)}</b>
            {LANES.map((l) =>
              data.lanes[l.key][hover] ? (
                <span key={l.key}>
                  <i style={{ background: l.color }} />
                  {fmtNum(data.lanes[l.key][hover])} {l.label.toLowerCase()}
                </span>
              ) : null,
            )}
          </div>
        )}
      </div>
      <div className="tl-axis muted small">
        <span>{at(data.start, span)}</span>
        <span>{running ? "now" : at(data.end, span)}</span>
      </div>
    </div>
  );
});
