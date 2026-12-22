import { useState } from "react";
import { api } from "../api/client";
import type { AuditCount, AuditSample, Page } from "../api/types";
import { ErrorLine, Table } from "../components";
import { asApiError, useLoad } from "../hooks";
import { useRange } from "../range";
import { countText, Drawer, Segmented } from "../ui";
import { fmtNum, fmtTime, today } from "../util";

type View = "capture" | "changes";

/** The most change rows the view asks for. */
const CHANGE_ROWS = 500;

/** How a change request ended, in words. */
const CHANGE_RESULT: Record<string, string> = {
  change_applied: "Applied",
  change_refused: "Refused",
  change_failed: "Failed",
};

/**
 * The capture audit log: what was not captured, and why. A row opens its samples.
 * Changes: the record of the changes to the settings, profiles and rules (kind "change").
 */
export function Audit() {
  const range = useRange();
  const [view, setView] = useState<View>("capture");
  const [pick, setPick] = useState<{ kind: string; reason: string }>();
  const [day, setDay] = useState(today());
  const [saved, setSaved] = useState<string>();
  const counts = useLoad(() => api.get<Page<AuditCount>>("/v1/audit/counts", { from: range.from() }), [range.key]);
  const samples = useLoad(
    () =>
      pick
        ? api.get<Page<AuditSample>>("/v1/audit/samples", {
            from: range.from(),
            kind: pick.kind,
            reason: pick.reason,
            limit: 200,
          })
        : Promise.resolve(undefined),
    [range.key, pick?.kind, pick?.reason],
  );
  const changes = useLoad(
    () =>
      view === "changes"
        ? api.get<Page<AuditSample>>("/v1/audit/samples", { from: range.from(), kind: "change", limit: CHANGE_ROWS })
        : Promise.resolve(undefined),
    [range.key, view],
  );
  const exportDay = async () => {
    try {
      setSaved(`Saved to ${await api.saveAuditExport(day)}`);
    } catch (e) {
      setSaved(asApiError(e).message);
    }
  };
  // A change is not a capture problem: it has its own view.
  const items = (counts.data?.items ?? []).filter((a) => a.kind !== "change");
  const changed = changes.data?.items ?? [];
  // The counters have every request; the rows of refused and failed ones stop at 20 an hour.
  const total = (reason: string) =>
    (counts.data?.items ?? []).filter((a) => a.kind === "change" && a.reason === reason).reduce((n, a) => n + a.n, 0);
  const shown = (reason: string) => changed.filter((c) => c.reason === reason).length;
  const hiddenRows = ["change_refused", "change_failed"].some((r) => total(r) > shown(r)) && changed.length < CHANGE_ROWS;
  return (
    <>
      <div className="tb">
        <Segmented
          items={[
            { key: "capture", label: "Capture problems" },
            { key: "changes", label: "Changes" },
          ]}
          value={view}
          onChange={(v: View) => {
            setView(v);
            setPick(undefined);
          }}
          label="Audit"
        />
        <label>
          Export day <input type="date" value={day} onChange={(e) => setDay(e.target.value)} />
        </label>
        <button onClick={exportDay}>Export (metadata only)</button>
        {saved && <span className="muted">{saved}</span>}
        <span className="tb-scope">
          {view === "capture" ? "What the capture could not record" : "Changes to the settings, profiles and rules"}, {range.long}
        </span>
        <span className="tb-count">
          {view === "capture" ? countText(items.length, "kind", "kinds") : countText(changed.length, "change", "changes")}
        </span>
      </div>
      <ErrorLine error={view === "capture" ? counts.error : changes.error} />
      {view === "changes" && (
        <div className="pane">
          <p className="muted">
            {fmtNum(total("change_applied"))} applied, {fmtNum(total("change_refused"))} refused, {fmtNum(total("change_failed"))} failed.
            {hiddenRows && " Not all refused or failed requests have a row: Greywatch keeps the first 20 in each hour and counts the others."}
            {changed.length >= CHANGE_ROWS && ` The table shows the newest ${CHANGE_ROWS} entries. Select a shorter time range to see older ones.`}
          </p>
          <Table head={["Time", "Result", "Change", "Program"]} empty={changed.length === 0}>
            {changed.map((c) => (
              <tr key={`${c.day}/${c.id}`}>
                <td className="nowrap">{fmtTime(c.ts)}</td>
                <td>{CHANGE_RESULT[c.reason] ?? c.reason}</td>
                <td>{c.detail}</td>
                <td className="path">{c.exe}</td>
              </tr>
            ))}
          </Table>
        </div>
      )}
      <div className="pane" style={view === "capture" ? undefined : { display: "none" }}>
        <Table head={["Kind", "Reason", "Host", "Count"]} num={["Count"]} empty={items.length === 0}>
          {items.map((a, i) => (
            <tr
              key={i}
              className={pick?.kind === a.kind && pick.reason === a.reason ? "click sel" : "click"}
              onClick={() => setPick({ kind: a.kind, reason: a.reason })}
            >
              <td>{a.kind}</td>
              <td>{a.reason}</td>
              <td>{a.host}</td>
              <td className="num">{fmtNum(a.n)}</td>
            </tr>
          ))}
        </Table>
      </div>
      {pick && (
        <Drawer wide key={`${pick.kind}/${pick.reason}`} title={`Samples: ${pick.kind} / ${pick.reason}`} onClose={() => setPick(undefined)}>
          <ErrorLine error={samples.error} />
          <Table
            head={["Time", "Program", "Host", "Path", "Detail", "Code"]}
            empty={samples.data?.items.length === 0}
          >
            {samples.data?.items.map((s) => (
              <tr key={`${s.day}/${s.id}`}>
                <td className="nowrap">{fmtTime(s.ts)}</td>
                <td className="path">{s.exe}</td>
                <td>{s.host}</td>
                <td className="path">{s.path}</td>
                <td>{s.detail}</td>
                <td>{s.code || ""}</td>
              </tr>
            ))}
          </Table>
        </Drawer>
      )}
    </>
  );
}
