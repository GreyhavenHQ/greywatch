import { api } from "../api/client";
import type { Status as StatusT } from "../api/types";
import { ErrorLine, Table } from "../components";
import { useLive, useLoad } from "../hooks";
import { fmtBytes, fmtNum } from "../util";

/** Capture health: the store and writer, and what the capture could not record (last 24 hours). */
export function Health() {
  const live = useLive();
  const s = useLoad(() => api.get<StatusT>("/v1/status"), [live]);
  const st = s.data;
  const lost = (st?.writer?.dropped ?? 0) + (st?.writer?.failed ?? 0);
  return (
    <>
      <ErrorLine error={s.error} />
      <div className="pane">
        {st && (
          <>
            <div className="cards">
              {/* A local build is always local, so no card. */}
              {st.mode !== "local" && <Card label="Mode" value={st.mode.charAt(0).toUpperCase() + st.mode.slice(1)} />}
              <Card label="Store size" value={fmtBytes(st.store_bytes)} />
              <Card label="Rows written" value={fmtNum(st.writer?.written ?? 0)} />
              <Card label="Rows lost" value={fmtNum(lost)} warn={lost > 0} />
            </div>
            <h2>Capture problems, last 24 hours</h2>
            <p className="muted">What the capture could not record, and why (details in Capture audit).</p>
            <Table head={["Kind", "Reason", "Host", "Count"]} num={["Count"]} empty={st.audit_24h.length === 0}>
              {st.audit_24h.map((a, i) => (
                <tr key={i}>
                  <td>{a.kind}</td>
                  <td>{a.reason}</td>
                  <td>{a.host}</td>
                  <td className="num">{fmtNum(a.n)}</td>
                </tr>
              ))}
            </Table>
          </>
        )}
      </div>
    </>
  );
}

function Card({ label, value, warn }: { label: string; value: string; warn?: boolean }) {
  return (
    <div className={warn ? "card warn" : "card"}>
      <div className="muted">{label}</div>
      <div className="big">{value}</div>
    </div>
  );
}
