import { useState, type ReactNode } from "react";
import { api } from "../api/client";
import type { Home as HomeData, HomeActivity, HomeAgent, HomeFlag, HomeFlagCounts, HomeHealth, HomeLanes, HomeProc, HomeTotals, HomeTraffic, HomeTrafficRow } from "../api/types";
import { ErrorLine } from "../components";
import { useLiveEvery, useLoad, useLockRev, useLockToggle, useNav, useOnLive, useSessionLive } from "../hooks";
import { Icon } from "../icons";
import { liveEvery, useRange } from "../range";
import { argsText, Badge, Drawer } from "../ui";
import { cachedShare, fmtBytes, fmtCompact, fmtDuration, fmtNum, fmtTime, fmtWhen, tokensTitle } from "../util";
import { FLAG, Lasted, progName, StateBadge } from "./AgentSessions";

/** The flags of the security warning (the host's redFlag). */
const RED: HomeFlag["kind"][] = ["net_deny", "fs_deny", "llm_flag", "plain_credentials"];

/**
 * The dashboard: the security warning first, then the range's activity
 * over time, the agents with their processes to review (one card, the rest
 * in a drawer), the network traffic, and the token and file splits.
 */
export function Home() {
  const range = useRange();
  const live = useLiveEvery(liveEvery(range.key));
  // The lock line follows the sidebar's and Settings' lock buttons.
  const lockRev = useLockRev();
  const h = useLoad(() => api.get<HomeData>("/v1/home", { from: range.from() }), [range.key, lockRev]);
  // New rows stored: re-read (not on mount: the first load already ran);
  // a session started or ended: at once.
  useOnLive(live, h.reload);
  useOnLive(useSessionLive(), h.reload);
  const [more, setMore] = useState(false);
  const d = h.data;
  const loading = !d && h.loading;
  const agents = d?.agents ?? [];
  const rest = agents.slice(1);
  return (
    <section className="fill">
      <ErrorLine error={h.error} />
      <div className="pane">
        <div className="dash">
          <Health h={d?.health} />
          <Warning d={d} loading={loading} range={range.long} />
          <Hero d={d} />
          <div className="dash-head">
            <h2>Agents</h2>
            {agents.length > 0 && <span className="muted small">{agents[0].flags && redCount(agents[0].flags) > 0 ? "the agent with red flags is first" : range.long}</span>}
          </div>
          {agents.length === 0 ? (
            <section className="hcard">
              <Empty loading={loading}>No agent session, {range.long}.</Empty>
            </section>
          ) : (
            <AgentCard a={agents[0]} grid={d!.activity} newKnown={d!.network.new_known} />
          )}
          {rest.length > 0 && (
            <div className="dash-more">
              <button type="button" onClick={() => setMore(true)}>
                Show {fmtNum(rest.length)} more {rest.length === 1 ? "agent" : "agents"}
              </button>
              <span className="muted small">{moreSummary(rest)}</span>
            </div>
          )}
          <Traffic d={d} />
          <Splits d={d} />
        </div>
      </div>
      {more && rest.length > 0 && (
        <Drawer title="More agents" sub={range.long} onClose={() => setMore(false)} wide>
          <div className="dash-drawer">
            {rest.map((a) => (
              <AgentCard key={a.row.session} a={a} grid={d!.activity} newKnown={d!.network.new_known} />
            ))}
          </div>
        </Drawer>
      )}
    </section>
  );
}

function redCount(c: HomeFlagCounts): number {
  return c.net_deny + c.fs_deny + c.llm_flag + c.plain_credentials;
}

/** "Codex: 1 denied · Gemini CLI: no flags" (the first three agents). */
function moreSummary(rest: HomeAgent[]): string {
  const parts = rest.slice(0, 3).map((a) => {
    const chips = flagChips(a.flags).map((c) => c.text);
    return `${a.row.agent_name || a.row.agent}: ${chips.length ? chips.join(", ") : "no flags"}`;
  });
  return parts.join(" · ") + (rest.length > 3 ? " · …" : "");
}

/** A count's chips: red kinds first, then the kinds to review. */
function flagChips(c: HomeFlagCounts): { tone: "red" | "amber"; text: string }[] {
  const out: { tone: "red" | "amber"; text: string }[] = [];
  const add = (n: number, tone: "red" | "amber", one: string, many = one) => {
    if (n > 0) out.push({ tone, text: `${fmtNum(n)} ${n === 1 ? one : many}` });
  };
  add(c.net_deny + c.fs_deny, "red", "denied");
  add(c.llm_flag, "red", "flagged LLM call", "flagged LLM calls");
  add(c.plain_credentials, "red", "credential over plain HTTP", "credentials over plain HTTP");
  add(c.sensitive_read, "amber", "sensitive read", "sensitive reads");
  add(c.outside_folder, "amber", "outside folder");
  add(c.not_pq, "amber", "not post-quantum");
  return out;
}

/** All flags of a card or of the range. */
function flagTotal(c: HomeFlagCounts): number {
  return redCount(c) + c.sensitive_read + c.outside_folder + c.not_pq;
}

/** Opens a session's timeline at a step. */
function useInspect() {
  const go = useNav();
  return (root: string, ts: number) => go("sessions", { session: root, tab: "timeline", ts: ts || undefined });
}

/** The capture state, in one line above the page. */
function Health({ h }: { h?: HomeHealth }) {
  const go = useNav();
  const lock = useLockToggle();
  if (!h) return <div className="dash-status muted">Loading…</div>;
  const lost = h.dropped + h.failed;
  return (
    <div className="dash-status">
      <span className={h.recording ? "rec on" : "rec"} title={h.reason || undefined}>
        <span className="dot" />
        {h.recording ? "Recording" : h.starting ? "Starting…" : "Not recording"}
      </span>
      {!h.recording && h.reason && <span className="muted">{h.reason}</span>}
      <span className="dash-lock">
        {h.locked ? <Icon.lock /> : <Icon.unlock />}
        Store {h.locked ? "locked" : "unlocked"}
        <button
          className="lock-toggle"
          disabled={lock.busy}
          onClick={() => void lock.toggle(!h.locked)}
          title={h.locked ? "Unlock sealed content now (asks you to confirm)" : "Lock sealed content now"}
        >
          {lock.busy ? "…" : h.locked ? "Unlock" : "Lock"}
        </button>
      </span>
      {lock.error && <span className="muted">{lock.error}</span>}
      <span className="muted tnum">{fmtBytes(h.store_bytes)}</span>
      {lost > 0 ? (
        <span className="red tnum" title="Rows the writer dropped (queue full) or could not store">
          {fmtNum(h.dropped)} rows dropped · {fmtNum(h.failed)} failed
        </span>
      ) : (
        <span className="muted">No rows lost</span>
      )}
      <span className="muted tnum" title={h.since > 0 ? `Oldest stored event: ${fmtTime(h.since)}` : undefined}>
        {h.since > 0 ? `${fmtDuration(Date.now() - h.since)} on record` : "Nothing stored yet"}
      </span>
      <span className="grow" />
      <button className="link" onClick={() => go("setup")}>
        Setup
      </button>
    </div>
  );
}

/** The security warning: red with its newest findings, else what is left to review, else all clear. */
function Warning({ d, loading, range }: { d?: HomeData; loading: boolean; range: string }) {
  const inspect = useInspect();
  const go = useNav();
  if (!d) return <div className="dash-warn none">{loading ? "Loading…" : "Not known."}</div>;
  const c = d.flag_counts;
  const red = redCount(c);
  const chips = flagChips(c);
  const fresh = d.network.agents.new_hosts;
  const newKnown = d.network.new_known;
  const review = chips.filter((x) => x.tone === "amber");
  if (red === 0) {
    const calm = review.length === 0 && fresh === 0;
    return (
      <div className={calm ? "dash-warn ok" : "dash-warn review"} role="status">
        <Icon.check />
        <strong>No security warning, {range}.</strong>
        {!newKnown && <span className="muted small">New hosts are not known for this range.</span>}
        {!calm && (
          <span className="dash-chips">
            <span className="muted">To review:</span>
            {review.map((x) => (
              <Badge key={x.text} tone="amber">
                {x.text}
              </Badge>
            ))}
            {fresh > 0 && <Badge>{fmtNum(fresh)} new {fresh === 1 ? "host" : "hosts"}</Badge>}
          </span>
        )}
      </div>
    );
  }
  const withRed = d.red_agents;
  return (
    <section className="dash-warn alert" role="alert" aria-label="Security warning">
      <div className="dash-warn-head">
        <Icon.shield />
        <div className="dash-warn-title">
          <strong>
            Security warning: {fmtNum(red)} red {red === 1 ? "flag" : "flags"}
            {withRed > 0 && ` in ${fmtNum(withRed)} ${withRed === 1 ? "agent" : "agents"}`}
          </strong>
          <span className="dash-chips">
            {chips.map((x) => (
              <Badge key={x.text} tone={x.tone}>
                {x.text}
              </Badge>
            ))}
            {fresh > 0 && <Badge>{fmtNum(fresh)} new {fresh === 1 ? "host" : "hosts"}</Badge>}
          </span>
        </div>
      </div>
      <div className="dash-warn-rows">
        {d.warnings.map((f, i) => {
          const k = FLAG[f.kind];
          return (
            <div className="dash-warn-row" key={`${i}/${f.ts}/${f.session}`}>
              <Badge tone="red">{k?.label ?? f.kind}</Badge>
              <span className="dash-warn-what">
                <b>{f.name}</b> <span className="pid">{f.pid}</span>
                {f.agent_name && <span className="muted"> · {f.agent_name}</span>}
                <span className="cmd-line" title={f.detail}>
                  {" "}
                  · {f.detail || f.rule}
                </span>
              </span>
              <span className="muted tnum" title={fmtTime(f.ts)}>
                {fmtWhen(f.ts)}
              </span>
              <button type="button" className="dash-inspect" onClick={() => inspect(f.root, f.step_ts)} title="Open the session's timeline at this step">
                Inspect
              </button>
            </div>
          );
        })}
        {red > d.warnings.length && (
          <button className="link" onClick={() => go("sessions")}>
            {fmtNum(red - d.warnings.length)} more in Agent Sessions
          </button>
        )}
      </div>
    </section>
  );
}

const LANES: { key: keyof HomeLanes; label: string; color: string; tall?: boolean }[] = [
  { key: "calls", label: "LLM calls", color: "var(--lane-calls)", tall: true },
  { key: "commands", label: "Commands", color: "var(--lane-cmd)" },
  { key: "files", label: "Files changed", color: "var(--lane-files)" },
  { key: "network", label: "Hosts reached", color: "var(--lane-net)" },
  { key: "flags", label: "Flags", color: "var(--lane-flags)" },
];

/** One lane's bars: each bar's height is its count against the lane's largest. */
function Bars({ counts, color, start, bucketMs, unit, marks }: { counts: number[]; color: string; start: number; bucketMs: number; unit: string; marks?: number[] }) {
  const top = Math.max(1, ...counts);
  return (
    <div className="dash-bars">
      {counts.map((n, i) => (
        <i
          key={i}
          className={marks && marks[i] > 0 ? "mark" : undefined}
          style={{ height: n > 0 ? `${Math.max(8, Math.round((n / top) * 100))}%` : "1px", background: n > 0 ? color : undefined }}
          title={`${fmtClockRange(start + i * bucketMs, bucketMs)}: ${fmtNum(n)} ${unit}${marks && marks[i] > 0 ? ` · ${fmtNum(marks[i])} red` : ""}`}
        />
      ))}
    </div>
  );
}

function fmtClockRange(ts: number, bucketMs: number): string {
  // A bucket of a day or more: the date; else the time of day.
  return bucketMs >= 86_400_000 ? new Date(ts).toLocaleDateString(undefined, { month: "short", day: "numeric" }) : fmtWhen(ts);
}

/** The range's totals and the activity lanes. */
function Hero({ d }: { d?: HomeData }) {
  const t = d?.totals;
  const a = d?.activity;
  return (
    <section className="hcard dash-hero" aria-label="Activity">
      <Totals t={t} hosts={d?.network.agents.new_hosts} outside={d?.totals.outside_changes} />
      {a && (
        <div className="dash-lanes">
          {LANES.map((l) => (
            <div className={l.tall ? "dash-lane tall" : "dash-lane"} key={l.key}>
              <span className="dash-lane-label">
                <i style={{ background: l.color }} />
                {l.label}
              </span>
              <Bars counts={a.lanes[l.key]} color={l.color} start={a.start} bucketMs={a.bucket_ms} unit={l.label.toLowerCase()} />
            </div>
          ))}
          <div className="dash-axis muted small">
            {[0, 0.25, 0.5, 0.75].map((f) => (
              <span key={f}>{fmtClockRange(a.start + (a.end - a.start) * f, a.bucket_ms)}</span>
            ))}
            <span>{fmtClockRange(a.end, a.bucket_ms)}</span>
          </div>
        </div>
      )}
    </section>
  );
}

/** A card's empty or loading line. */
function Empty({ loading, children, ok }: { loading?: boolean; children: ReactNode; ok?: boolean }) {
  if (loading) return <p className="hempty">Loading…</p>;
  return (
    <p className={ok ? "hempty ok" : "hempty"}>
      {ok && <Icon.check />}
      {children}
    </p>
  );
}

function Stat({ label, value, sub, title }: { label: string; value: ReactNode; sub?: ReactNode; title?: string }) {
  return (
    <div className="stat" title={title}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {sub !== undefined && <div className="stat-sub">{sub}</div>}
    </div>
  );
}

/** A big number: compact above 10,000 (the title has it whole). */
function Big({ n }: { n?: number }) {
  if (n === undefined) return <span className="zero">–</span>;
  if (!n) return <span className="zero">0</span>;
  return <span title={fmtNum(n)}>{n >= 10000 ? fmtCompact(n) : fmtNum(n)}</span>;
}

function Totals({ t, hosts, outside }: { t?: HomeTotals; hosts?: number; outside?: number }) {
  return (
    <div className="stats">
      <Stat
        label="Sessions"
        value={<Big n={t?.sessions} />}
        sub={
          t ? t.running > 0 ? <span className="green">{fmtNum(t.running)} running</span> : "none running" : undefined
        }
      />
      <Stat label="LLM calls" value={<Big n={t?.llm_calls} />} />
      <Stat
        label="Commands"
        value={<Big n={t?.commands} />}
        sub={t && `${fmtNum(t.processes)} processes`}
        title="Commands the agents ran for you; processes: every process they started"
      />
      <Stat
        label="Files changed"
        value={<Big n={t?.changes} />}
        sub={outside ? `${fmtNum(outside)} outside folder` : undefined}
        title="Not counting the agents' own files"
      />
      <Stat label="Hosts" value={<Big n={t?.hosts} />} sub={hosts ? `${fmtNum(hosts)} new` : undefined} title="Distinct domains (else IPs)" />
      <Stat
        label="Tokens"
        value={
          t && (t.input_tokens || t.output_tokens) ? (
            <span>
              {fmtCompact(t.input_tokens)}
              <span className="stat-sep"> / </span>
              {fmtCompact(t.output_tokens)}
            </span>
          ) : (
            <Big n={t ? 0 : undefined} />
          )
        }
        sub={t && cachedShare(t.input_tokens, t.cache_read_tokens) ? `in / out · input ${cachedShare(t.input_tokens, t.cache_read_tokens)}` : "in / out"}
        title={t ? tokensTitle(t.input_tokens, t.output_tokens, t.cache_read_tokens) : undefined}
      />
    </div>
  );
}

/** One agent session: its flags, activity, totals and processes to review. */
function AgentCard({ a, grid, newKnown }: { a: HomeAgent; grid: HomeActivity; newKnown: boolean }) {
  const go = useNav();
  const inspect = useInspect();
  const r = a.row;
  const args = argsText(r.args);
  const chips = flagChips(a.flags);
  const red = redCount(a.flags) > 0;
  return (
    <section className={red ? "hcard dash-agent flagged" : "hcard dash-agent"} aria-label={r.agent_name || r.agent}>
      <header className="dash-agent-head">
        <h3>{r.agent_name || r.agent}</h3>
        <StateBadge state={r.state} />
        <span className="cmd-line">
          {progName(r)}
          {args && ` ${args}`}
        </span>
        <span className="muted small tnum">
          <Lasted row={r} />
        </span>
        <span className="grow" />
        {chips.map((x) => (
          <Badge key={x.text} tone={x.tone}>
            {x.text}
          </Badge>
        ))}
        <button className="link" onClick={() => go("sessions", { session: r.session, tab: "timeline" })} title={`Started ${fmtTime(r.started)}`}>
          Timeline
        </button>
      </header>
      <div className="dash-agent-mid">
        <Bars counts={a.strip} marks={a.marks} color="var(--lane-calls)" start={grid.start} bucketMs={grid.bucket_ms} unit="events" />
        <Mini label="Commands" value={fmtNum(r.commands)} />
        <Mini label="Files changed" value={fmtNum(r.changes)} />
        <Mini label="Hosts" value={fmtNum(r.hosts)} />
        <Mini
          label="Tokens in / out"
          value={`${fmtCompact(r.input_tokens)} / ${fmtCompact(r.output_tokens)}`}
          title={tokensTitle(r.input_tokens, r.output_tokens, r.cache_read_tokens)}
        />
      </div>
      {a.review.length === 0 ? (
        <p className="dash-clean">
          <Icon.check />
          {flagTotal(a.flags) > 0
            ? "No process to review. The flags are in the timeline."
            : newKnown
              ? "No flag, no sensitive read and no new host."
              : "No flag and no sensitive read."}
        </p>
      ) : (
        <div className="dash-review-wrap">
          <table className="dash-review">
            <thead>
              <tr>
                <th scope="col">Process to review</th>
                <th scope="col">New hosts</th>
                <th scope="col">Files changed</th>
                <th scope="col">Sensitive reads</th>
                <th scope="col" aria-label="Inspect" />
              </tr>
            </thead>
            <tbody>
              {a.review.map((p) => (
                <ReviewRow key={p.session} p={p} newKnown={newKnown} onInspect={() => inspect(r.session, p.step_ts)} />
              ))}
            </tbody>
          </table>
          {a.review_more > 0 && (
            <button className="link" onClick={() => go("sessions", { session: r.session })}>
              {fmtNum(a.review_more)} more in the session
            </button>
          )}
        </div>
      )}
    </section>
  );
}

function Mini({ label, value, title }: { label: string; value: string; title?: string }) {
  return (
    <div className="dash-mini" title={title}>
      <div className="muted small">{label}</div>
      <div className="dash-mini-value">{value}</div>
    </div>
  );
}

function ReviewRow({ p, newKnown, onInspect }: { p: HomeProc; newKnown: boolean; onInspect: () => void }) {
  const args = argsText(p.args);
  return (
    <tr>
      <th scope="row">
        <div className="dash-proc">
          <b>{p.name || "?"}</b> <span className="pid">{p.pid}</span>
          {p.kinds.map((k) => (
            <Badge key={k} tone={RED.includes(k as HomeFlag["kind"]) ? "red" : "amber"}>
              {FLAG[k as HomeFlag["kind"]]?.label ?? k}
            </Badge>
          ))}
        </div>
        {args && (
          <div className="cmd-line" title={args}>
            {args}
          </div>
        )}
      </th>
      <td>
        {p.new_hosts.length === 0 ? (
          <span className="muted" title={newKnown ? undefined : "New hosts are not known for this range"}>
            {newKnown ? "None" : "Not known"}
          </span>
        ) : (
          p.new_hosts.map((x) => (
            <div key={x.host} className="dash-host" title={x.host}>
              {x.host}
              {x.bytes_out > 0 && <span className="muted"> · {fmtBytes(x.bytes_out)} sent</span>}
            </div>
          ))
        )}
        {p.new_hosts_more > 0 && <div className="muted">+{fmtNum(p.new_hosts_more)} more</div>}
      </td>
      <td className="tnum">{p.changes > 0 ? fmtNum(p.changes) : <span className="muted">None</span>}</td>
      <td>
        {p.sensitive.length === 0 ? (
          <span className="muted">None</span>
        ) : (
          p.sensitive.map((x) => (
            <div key={x} className="dash-path" title={x}>
              {x}
            </div>
          ))
        )}
        {p.sensitive_more > 0 && <div className="muted">+{fmtNum(p.sensitive_more)} more</div>}
      </td>
      <td className="dash-act">
        {p.kinds.length > 0 && (
          <button type="button" className={p.red ? "dash-inspect" : "dash-inspect soft"} onClick={onInspect} title="Open the session's timeline at this step">
            Inspect
          </button>
        )}
      </td>
    </tr>
  );
}

type Slice = { label: string; value: number; color: string };

const RING_COLORS = ["var(--lane-calls)", "var(--lane-cmd)", "var(--lane-net)", "var(--lane-files)", "var(--lane-flags)", "var(--lane-proc)"];

/** A ring diagram with its legend (values and percent). */
function Ring({ title, sub, slices, center, centerSub, fmt, foot }: { title: string; sub: string; slices: Slice[]; center: string; centerSub: string; fmt: (n: number) => string; foot?: ReactNode }) {
  const total = slices.reduce((n, x) => n + x.value, 0);
  let at = 0;
  const stops = slices
    .filter((x) => x.value > 0)
    .map((x) => {
      const from = at;
      at += (x.value / total) * 100;
      return `${x.color} ${from}% ${at}%`;
    });
  const alt = `${title} ${sub}: ${slices.map((x) => `${x.label} ${fmt(x.value)}`).join(", ")}`;
  return (
    <section className="hcard dash-ring-card" aria-label={title}>
      <header className="hcard-head">
        <h2>{title}</h2>
        <span className="muted small">{sub}</span>
      </header>
      {total === 0 ? (
        <Empty>Nothing, in this range.</Empty>
      ) : (
        <div className="dash-ring-body">
          <div className="dash-ring" role="img" aria-label={alt} style={{ background: `conic-gradient(${stops.join(", ")})` }}>
            <div className="dash-ring-hole">
              <b>{center}</b>
              <span className="muted small">{centerSub}</span>
            </div>
          </div>
          <ul className="dash-legend">
            {slices.map((x) => (
              <li key={x.label}>
                <i style={{ background: x.color }} />
                <span className="dash-legend-label" title={x.label}>
                  {x.label}
                </span>
                <span className="tnum">{fmt(x.value)}</span>
                <span className="muted tnum dash-pct">{Math.round((x.value / total) * 100)}%</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {foot && <div className="dash-ring-foot muted small">{foot}</div>}
    </section>
  );
}

/** The SVG path of one series: the line, or the area under it. */
function seriesPath(ys: number[], top: number, area: boolean): string {
  const n = ys.length;
  const pts = ys.map((y, i) => `${n > 1 ? (i / (n - 1)) * 100 : 50},${(100 - (y / top) * 100).toFixed(2)}`);
  return area ? `M0,100 L${pts.join(" L")} L100,100 Z` : `M${pts.join(" L")}`;
}

const HEALTH = ["var(--green)", "var(--lane-flags)", "var(--lane-sens)"];

/** A ranked list as horizontal bars (bytes sent). */
function TopBars({ title, rows, empty }: { title: string; rows: HomeTrafficRow[]; empty: string }) {
  const top = Math.max(1, ...rows.map((r) => r.bytes_out));
  return (
    <div className="dash-top">
      <div className="muted small">{title}</div>
      {rows.length === 0 ? (
        <Empty>{empty}</Empty>
      ) : (
        <ul>
          {rows.map((r) => (
            <li key={r.name} className={r.new && !r.ai ? "new" : undefined} title={`${r.name}: ${fmtBytes(r.bytes_out)} sent, ${fmtBytes(r.bytes_in)} received${r.new ? " · first seen in this range" : ""}`}>
              <span className="dash-top-name">{r.name}</span>
              <span className="dash-top-bar">
                <i style={{ width: `${Math.max(1, (r.bytes_out / top) * 100)}%` }} />
              </span>
              <span className="tnum dash-top-val">
                {fmtBytes(r.bytes_out)}
                {r.new && !r.ai ? " · new" : ""}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/**
 * The network traffic: bytes received and sent over the range, a health
 * strip, the hosts and programs that sent the most, and the host types.
 * The check box switches between the agents' processes and all of them.
 */
function Traffic({ d }: { d?: HomeData }) {
  const [agentsOnly, setAgentsOnly] = useState(true);
  if (!d) return null;
  const a = d.activity;
  const t: HomeTraffic = agentsOnly ? d.network.agents : d.network.all;
  const top = Math.max(1, ...t.in, ...t.out);
  const sent = t.ai_bytes + t.new_bytes + t.other_bytes;
  const types = [
    { label: "AI hosts", value: t.ai_bytes, hosts: t.ai_hosts, color: "var(--lane-net)" },
    { label: "New hosts", value: t.new_bytes, hosts: t.new_hosts, color: "var(--lane-flags)" },
    { label: "Other hosts", value: t.other_bytes, hosts: t.other_hosts, color: "var(--lane-proc)" },
  ].filter((x) => d.network.new_known || x.label !== "New hosts");
  const notPQ = d.flag_counts.not_pq;
  return (
    <section className="hcard dash-traffic" aria-label="Network">
      <header className="hcard-head">
        <h2>Network</h2>
        <span className="muted small">
          {agentsOnly ? "traffic of agent processes" : "traffic of all monitored processes"}
          {d.network.partial && " · the chart does not show the oldest days"}
        </span>
        <span className="muted small" title="Greywatch records the byte totals of a connection, not when each byte moved: about each minute while the connection is open, and at its close. So a short range can show more bytes than moved in it. The newest bytes of an open connection can be a minute late.">
          A connection counts with all its bytes of the day.
        </span>
        <span className="dash-traffic-keys">
          <label className="dash-check">
            <input type="checkbox" checked={agentsOnly} onChange={(e) => setAgentsOnly(e.target.checked)} />
            Agent processes only
          </label>
          <span>
            <i style={{ background: "var(--lane-net)" }} />
            Received <b>{fmtBytes(t.bytes_in)}</b>
          </span>
          <span>
            <i style={{ background: "var(--lane-cmd)" }} />
            Sent <b>{fmtBytes(t.bytes_out)}</b>
          </span>
        </span>
      </header>
      {t.bytes_in + t.bytes_out === 0 ? (
        <Empty>No traffic, in this range.</Empty>
      ) : (
        <>
          <div className="dash-chart">
            <div className="dash-chart-y muted small">
              <span>{fmtBytes(top)}</span>
              <span>{fmtBytes(top / 2)}</span>
              <span>0</span>
            </div>
            <div className="dash-chart-main">
              <svg viewBox="0 0 100 100" preserveAspectRatio="none" role="img" aria-label={`Bytes for each ${fmtDuration(a.bucket_ms)}: ${fmtBytes(t.bytes_in)} received, ${fmtBytes(t.bytes_out)} sent`}>
                <path d={seriesPath(t.in, top, true)} fill="var(--lane-net)" fillOpacity="0.16" />
                <path d={seriesPath(t.in, top, false)} fill="none" stroke="var(--lane-net)" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
                <path d={seriesPath(t.out, top, true)} fill="var(--lane-cmd)" fillOpacity="0.16" />
                <path d={seriesPath(t.out, top, false)} fill="none" stroke="var(--lane-cmd)" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
              </svg>
              <div className="dash-health">
                {t.health.map((v, i) => (
                  <i
                    key={i}
                    style={{ background: HEALTH[v] }}
                    title={`${fmtClockRange(a.start + i * a.bucket_ms, a.bucket_ms)}: ${fmtBytes(t.in[i])} received, ${fmtBytes(t.out[i])} sent${v === 2 ? " · an agent connection was denied or sent credentials over plain HTTP" : v === 1 ? " · a new host" : ""}`}
                  />
                ))}
              </div>
              <div className="dash-axis muted small">
                {[0, 0.25, 0.5, 0.75].map((f) => (
                  <span key={f}>{fmtClockRange(a.start + (a.end - a.start) * f, a.bucket_ms)}</span>
                ))}
                <span>{fmtClockRange(a.end, a.bucket_ms)}</span>
              </div>
            </div>
          </div>
          <div className="dash-tops">
            <TopBars title="Top hosts, by bytes sent" rows={t.top_hosts} empty="No host." />
            <TopBars title="Top programs, by bytes sent" rows={t.top_procs} empty="No program." />
          </div>
          <div className="dash-types">
            <div className="dash-types-bar" role="img" aria-label={`Bytes sent by host type: ${types.map((x) => `${x.label} ${fmtBytes(x.value)}`).join(", ")}`}>
              {sent > 0 && types.map((x) => x.value > 0 && <i key={x.label} style={{ width: `${(x.value / sent) * 100}%`, background: x.color }} />)}
            </div>
            <div className="dash-types-legend small">
              {types.map((x) => (
                <span key={x.label}>
                  <i style={{ background: x.color }} />
                  {x.label}{" "}
                  <span className="muted">
                    {fmtBytes(x.value)} · {fmtNum(x.hosts)} {x.hosts === 1 ? "host" : "hosts"}
                  </span>
                </span>
              ))}
              {notPQ > 0 && <span className="muted">{fmtNum(notPQ)} not post-quantum (agents)</span>}
            </div>
          </div>
        </>
      )}
    </section>
  );
}

/** Tokens by agent, changed files by place. */
function Splits({ d }: { d?: HomeData }) {
  if (!d) return null;
  const t = d.totals;
  const c = d.flag_counts;
  // Tokens: the cards' sessions added up by agent, the largest five; the
  // last slice is the rest, the sessions without a card too (the totals
  // count every session).
  const byAgent = new Map<string, number>();
  for (const a of d.agents) {
    const name = a.row.agent_name || a.row.agent;
    byAgent.set(name, (byAgent.get(name) ?? 0) + a.row.input_tokens + a.row.output_tokens);
  }
  const sorted = [...byAgent.entries()].filter(([, v]) => v > 0).sort((x, y) => y[1] - x[1]);
  const tokens: Slice[] = sorted.slice(0, 5).map(([label, value], i) => ({ label, value, color: RING_COLORS[i] }));
  const others = t.input_tokens + t.output_tokens - tokens.reduce((s, x) => s + x.value, 0);
  if (others > 0) tokens.push({ label: "Other sessions", value: others, color: RING_COLORS[5] });
  const own = t.own_changes;
  // Of the changed files (not the flag count, which has rename targets too).
  const outside = t.outside_changes;
  const changes = t.changes;
  // Sessions with no checked folder: their files are not known to be in or outside it.
  const unknown = Math.min(t.unchecked_changes, changes);
  const cached = cachedShare(t.input_tokens, t.cache_read_tokens);
  return (
    <div className="dash-splits">
      <Ring
        title="Tokens"
        sub="by agent"
        slices={tokens}
        center={fmtCompact(t.input_tokens + t.output_tokens)}
        centerSub="tokens"
        fmt={fmtCompact}
        foot={`${fmtCompact(t.input_tokens)} in${cached ? ` (${cached})` : ""} · ${fmtCompact(t.output_tokens)} out`}
      />
      <Ring
        title="Files"
        sub="changed files by place"
        slices={[
          { label: "In the agent folder", value: Math.max(changes - unknown - outside, 0), color: "var(--lane-files)" },
          { label: "Outside the folder", value: outside, color: "var(--lane-flags)" },
          ...(unknown > 0 ? [{ label: "Folder not known", value: unknown, color: "var(--lane-net)" }] : []),
          { label: "Agent's own files", value: own, color: "var(--lane-proc)" },
        ]}
        center={fmtCompact(changes + own)}
        centerSub="files"
        fmt={fmtNum}
        foot={`${fmtNum(c.sensitive_read)} sensitive ${c.sensitive_read === 1 ? "read" : "reads"} · ${fmtNum(c.fs_deny)} denied`}
      />
    </div>
  );
}
