import type { ReactNode } from "react";
import { api } from "../api/client";
import type { SessionRow } from "../api/sessions";
import type { Home as HomeData, HomeFlag, HomeHealth, HomeTotals, NewDestination } from "../api/timeline";
import { ErrorLine } from "../components";
import { useLiveEvery, useLoad, useLockRev, useLockToggle, useNav, useOnLive, useSessionLive } from "../hooks";
import { Icon } from "../icons";
import { liveEvery, useRange } from "../range";
import { argsText, Badge } from "../ui";
import { cachedShare, fmtBytes, fmtCompact, fmtDuration, fmtNum, fmtTime, fmtWhen, tokensTitle } from "../util";
import { FLAG, Lasted, progName, StateBadge } from "./AgentSessions";

/**
 * The start page: what the agents do now, the range's
 * totals, what needs attention, new destinations, the last sessions and the
 * capture's health. Each card links to its page or drawer.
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
  const d = h.data;
  const loading = !d && h.loading;
  const title = range.long.charAt(0).toUpperCase() + range.long.slice(1);
  return (
    <section className="fill">
      <ErrorLine error={h.error} />
      <div className="pane">
        <div className="home">
          <Card title={title} sub="Agent sessions" wide>
            <Totals t={d?.totals} />
          </Card>
          <AgentsNow rows={d?.running} loading={loading} />
          <Attention rows={d?.attention} loading={loading} range={range.long} />
          <NewDestinations rows={d?.new_destinations} loading={loading} range={range.long} />
          <Recent rows={d?.recent} loading={loading} range={range.long} />
          <Health h={d?.health} loading={loading} />
        </div>
      </div>
    </section>
  );
}

function Card({
  title,
  sub,
  action,
  wide,
  children,
}: {
  title: string;
  sub?: ReactNode;
  action?: ReactNode;
  wide?: boolean;
  children: ReactNode;
}) {
  return (
    <section className={wide ? "hcard wide" : "hcard"} aria-label={title}>
      <header className="hcard-head">
        <h2>{title}</h2>
        {sub && <span className="muted small">{sub}</span>}
        <span className="grow" />
        {action}
      </header>
      {children}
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

function Stat({
  label,
  value,
  sub,
  title,
  tone,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  title?: string;
  tone?: "amber";
}) {
  return (
    <div className={tone ? `stat ${tone}` : "stat"} title={title}>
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

function Totals({ t }: { t?: HomeTotals }) {
  return (
    <div className="stats">
      <Stat
        label="Sessions"
        value={<Big n={t?.sessions} />}
        sub={
          t ? t.running > 0 ? <span className="green">{fmtNum(t.running)} running</span> : "none running" : undefined
        }
      />
      <Stat
        label="Commands"
        value={<Big n={t?.commands} />}
        sub={t && `${fmtNum(t.processes)} processes`}
        title="Commands the agents ran for you; processes: every process they started"
      />
      <Stat label="Files changed" value={<Big n={t?.changes} />} title="Not counting the agents' own files" />
      <Stat label="Hosts" value={<Big n={t?.hosts} />} title="Distinct domains (else IPs)" />
      <Stat label="LLM calls" value={<Big n={t?.llm_calls} />} />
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
      <Stat
        label="Flags"
        value={<Big n={t?.flags} />}
        tone={t && t.flags > 0 ? "amber" : undefined}
        title="Denied operations, secrets in prompts and sensitive reads"
      />
    </div>
  );
}

/** A clickable card row: a button, so Tab reaches it and Enter opens it. */
function Row({ onClick, title, children }: { onClick: () => void; title?: string; children: ReactNode }) {
  return (
    <button type="button" className="hrow" onClick={onClick} title={title}>
      {children}
    </button>
  );
}

function Counts({ r }: { r: SessionRow }) {
  return (
    <span className="hrow-counts">
      <span title="Commands the agent ran for you">
        <b>{fmtNum(r.commands)}</b> cmds
      </span>
      <span title="Files changed">
        <b>{fmtNum(r.changes)}</b> files
      </span>
      <span title="Distinct hosts">
        <b>{fmtNum(r.hosts)}</b> hosts
      </span>
    </span>
  );
}

function SessionLine({ r }: { r: SessionRow }) {
  const args = argsText(r.args);
  return (
    <>
      <span className="hrow-main">
        <span className="hrow-title">
          <span className="agent-name">{r.agent_name || r.agent}</span>
          <StateBadge state={r.state} />
        </span>
        <span className="cmd-line">
          {progName(r)}
          {args && ` ${args}`}
        </span>
      </span>
      <span className="hrow-side">
        <span className="hrow-time">
          <Lasted row={r} />
        </span>
        <Counts r={r} />
      </span>
    </>
  );
}

function AgentsNow({ rows, loading }: { rows?: SessionRow[]; loading: boolean }) {
  const go = useNav();
  const n = rows?.length ?? 0;
  return (
    <Card
      title="Agents now"
      sub={n > 0 ? `${fmtNum(n)} running` : undefined}
      action={
        <button className="link" onClick={() => go("sessions")}>
          All sessions
        </button>
      }
    >
      {n === 0 ? (
        <Empty loading={loading}>No agent is running.</Empty>
      ) : (
        <div className="hlist">
          {rows!.map((r) => (
            <Row
              key={r.session}
              onClick={() => go("sessions", { session: r.session })}
              title={`Open ${r.agent_name || r.agent}`}
            >
              <SessionLine r={r} />
            </Row>
          ))}
        </div>
      )}
    </Card>
  );
}

function Attention({ rows, loading, range }: { rows?: HomeFlag[]; loading: boolean; range: string }) {
  const go = useNav();
  const n = rows?.length ?? 0;
  return (
    <Card title="Needs attention" sub={n > 0 ? <span className="amber">{fmtNum(n)} newest flags</span> : undefined}>
      {n === 0 ? (
        <Empty loading={loading} ok>
          Nothing flagged, {range}.
        </Empty>
      ) : (
        <div className="hlist">
          {rows!.map((f, i) => {
            const k = FLAG[f.kind];
            return (
              <Row
                key={`${i}/${f.ts}/${f.session}`}
                onClick={() =>
                  f.kind === "not_pq"
                    ? go("destinations", { destination: f.detail.split(": ")[0] })
                    : go("sessions", { session: f.root, tab: "timeline", ts: f.step_ts })
                }
                title={f.kind === "not_pq" ? "Open the host's key exchange" : "Open the session's timeline at this step"}
              >
                <span className="hrow-main">
                  <span className="hrow-title">
                    {k ? <Badge tone={k.tone}>{k.label}</Badge> : <Badge>{f.kind}</Badge>}
                    <span className="hrow-proc">
                      {f.name} <span className="pid">{f.pid}</span>
                    </span>
                    {f.agent_name && <span className="muted small">in {f.agent_name}</span>}
                  </span>
                  <span className="cmd-line" title={f.detail}>
                    {f.detail || f.rule}
                  </span>
                </span>
                <span className="hrow-side">
                  <span className="hrow-time" title={fmtTime(f.ts)}>
                    {fmtWhen(f.ts)}
                  </span>
                </span>
              </Row>
            );
          })}
        </div>
      )}
    </Card>
  );
}

function NewDestinations({ rows, loading, range }: { rows?: NewDestination[]; loading: boolean; range: string }) {
  const go = useNav();
  const n = rows?.length ?? 0;
  return (
    <Card
      title="New destinations"
      sub={n > 0 ? `${fmtNum(n)} first seen` : undefined}
      action={
        <button className="link" onClick={() => go("destinations")}>
          All destinations
        </button>
      }
    >
      {n === 0 ? (
        <Empty loading={loading}>No host was reached for the first time, {range}.</Empty>
      ) : (
        <div className="hlist">
          {rows!.map((r) => (
            <Row
              key={r.host}
              onClick={() => go("destinations", { destination: r.host })}
              title={`First seen ${fmtTime(r.first_ts)}`}
            >
              <span className="hrow-main">
                <span className="hrow-title">
                  <span className="hrow-host">{r.host}</span>
                </span>
                <span className="hrow-sub">
                  {r.name ? (
                    <>
                      {r.name} <span className="pid">{r.pid}</span>
                    </>
                  ) : (
                    <span className="muted">Process not known</span>
                  )}
                  {r.agent_name && <span className="muted"> · {r.agent_name}</span>}
                </span>
              </span>
              <span className="hrow-side">
                <span className="hrow-time">{fmtWhen(r.first_ts)}</span>
                <span className="hrow-counts">
                  <span>
                    <b>{fmtNum(r.flows)}</b> {r.flows === 1 ? "flow" : "flows"}
                  </span>
                  {r.bytes_out > 0 && <span>{fmtBytes(r.bytes_out)} sent</span>}
                </span>
              </span>
            </Row>
          ))}
        </div>
      )}
    </Card>
  );
}

function Recent({ rows, loading, range }: { rows?: SessionRow[]; loading: boolean; range: string }) {
  const go = useNav();
  const n = rows?.length ?? 0;
  return (
    <Card
      title="Recent sessions"
      action={
        <button className="link" onClick={() => go("sessions")}>
          All sessions
        </button>
      }
    >
      {n === 0 ? (
        <Empty loading={loading}>No agent session, {range}.</Empty>
      ) : (
        <div className="hlist">
          {rows!.map((r) => (
            <Row
              key={r.session}
              onClick={() => go("sessions", { session: r.session, tab: "timeline" })}
              title={`Open the timeline · started ${fmtTime(r.started)}`}
            >
              <SessionLine r={r} />
            </Row>
          ))}
        </div>
      )}
    </Card>
  );
}

function Health({ h, loading }: { h?: HomeHealth; loading: boolean }) {
  const go = useNav();
  const lock = useLockToggle();
  const lost = (h?.dropped ?? 0) + (h?.failed ?? 0);
  return (
    <Card
      title="Capture health"
      action={
        <button className="link" onClick={() => go("setup")}>
          Setup
        </button>
      }
    >
      {!h ? (
        <Empty loading={loading}>Not known.</Empty>
      ) : (
        <dl className="hkv">
          <dt>Capture</dt>
          <dd>
            <span className={h.recording ? "rec on" : "rec"}>
              <span className="dot" />
              {h.recording ? "Recording" : h.starting ? "Starting…" : "Not recording"}
            </span>
            {h.reason && <div className="muted small">{h.reason}</div>}
          </dd>
          <dt>Store</dt>
          <dd className="hkv-lock">
            <span className="hkv-lockstate">
              {h.locked ? <Icon.lock /> : <Icon.unlock />}
              {h.locked ? "Locked" : "Unlocked"}
            </span>
            <button
              className="lock-toggle"
              disabled={lock.busy}
              onClick={() => void lock.toggle(!h.locked)}
              title={h.locked ? "Unlock sealed content now (asks you to confirm)" : "Lock sealed content now"}
            >
              {lock.busy ? "…" : h.locked ? "Unlock" : "Lock"}
            </button>
            {lock.error && <div className="muted small">{lock.error}</div>}
          </dd>
          <dt>Rows lost</dt>
          <dd className="tnum">
            {lost > 0 ? (
              <span className="red" title="Rows the writer dropped (queue full) or could not store">
                {fmtNum(h.dropped)} dropped · {fmtNum(h.failed)} failed
              </span>
            ) : (
              <span className="green">None</span>
            )}
          </dd>
          <dt>On record</dt>
          <dd className="tnum" title={h.since > 0 ? `Oldest stored event: ${fmtTime(h.since)}` : undefined}>
            {h.since > 0 ? fmtDuration(Date.now() - h.since) : <span className="muted">Nothing stored yet</span>}
          </dd>
          <dt>Store size</dt>
          <dd className="tnum">{fmtBytes(h.store_bytes)}</dd>
        </dl>
      )}
    </Card>
  );
}
