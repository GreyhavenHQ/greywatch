import { type ReactNode, useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import type { Entry, Page, Settings as SettingsT, Status } from "../api/types";
import { ErrorLine } from "../components";
import { asApiError, type Focus, lockChanged, useLiveEvery, useLoad, useLockRev } from "../hooks";
import { Icon } from "../icons";
import { saveOnLeave, Segmented } from "../ui";
import { fmtClock, fmtNum, fmtWhen, IS_MAC, settingsNote, THIS_COMPUTER, UNLOCK_PROMPT } from "../util";
import { AIModel, AISwitches } from "./AISettings";
import { BodyCaptureSettings } from "./BodyCapture";
import { FileReadsSettings } from "./FileReads";

/** macOS: sources the file the host writes for one shell (RuntimeCAEnv.swift, ca-env.sh). */
const CA_ENV_LINE = '. "$HOME/Library/Group Containers/group.co.greywatch/data/ca-env.sh"';

const KINDS: Record<string, string> = { net: "Network", http: "HTTP", fs: "Files", audit: "Capture audit" };

/**
 * changed: the fields of next that are not as in base. A save sends only
 * these: the server keeps a field the body leaves out (retention days merge
 * by kind), so a value that is old on this page is not sent back. A kind
 * without a saved retention shows 0, and the disk limit shows full GB: the
 * same number typed again is not a change. A list goes as a whole.
 */
function changed(base: SettingsT, next: SettingsT): Partial<SettingsT> {
  const out: Partial<SettingsT> = {};
  for (const k of Object.keys(next) as (keyof SettingsT)[]) {
    if (k === "retention_days" || k === "disk_cap_bytes") continue;
    if (JSON.stringify(next[k]) !== JSON.stringify(base[k])) (out as Record<string, unknown>)[k] = next[k];
  }
  const days: Record<string, number> = {};
  for (const k of Object.keys(KINDS)) {
    const v = next.retention_days[k] ?? 0;
    if (v !== (base.retention_days[k] ?? 0)) days[k] = v;
  }
  if (Object.keys(days).length > 0) out.retention_days = days;
  const gb = (st: SettingsT) => Math.round(st.disk_cap_bytes / 2 ** 30);
  if (gb(next) !== gb(base)) out.disk_cap_bytes = next.disk_cap_bytes;
  return out;
}

type Tab = "data" | "decryption" | "bodies" | "reads" | "ai";
const TABS: { key: Tab; label: string }[] = [
  { key: "data", label: "Data" },
  { key: "decryption", label: "Decryption" },
  { key: "bodies", label: "Body capture" },
  { key: "reads", label: "File reads" },
  { key: "ai", label: "AI" },
];
const ids = (t: Tab) => ({ tab: `settings-tab-${t}`, panel: `settings-panel-${t}` });

/**
 * One tab's settings. All panels stay mounted (the closed ones hidden), so
 * a tab change keeps what the user typed in a panel with its own state.
 */
function Panel({ k, tab, children }: { k: Tab; tab: Tab; children: ReactNode }) {
  return (
    <div role="tabpanel" id={ids(k).panel} aria-labelledby={ids(k).tab} hidden={k !== tab}>
      {children}
    </div>
  );
}

/**
 * Settings, one tab for each category. Each change saves at once (there is
 * no Save button): a switch on its click, a number when the focus leaves its
 * field or on Enter. The retention fields and the disk limit are one group:
 * they save together (one confirmation) when the focus leaves the group.
 * focus: a tab to open ("ai", "decryption", …).
 */
export function Settings({ focus }: { focus?: Focus }) {
  const [tab, setTab] = useState<Tab>(() =>
    focus && "tab" in focus && TABS.some((t) => t.key === focus.tab) ? (focus.tab as Tab) : "data",
  );
  const s = useLoad(() => api.get<SettingsT>("/v1/settings"), []);
  const live = useLiveEvery(5000);
  const lockRev = useLockRev();
  const status = useLoad(() => api.get<Status>("/v1/status"), [live, lockRev]);
  const learned = useLoad(() => api.get<Page<Entry>>("/v1/bypass"), []);
  const [form, setForm] = useState<SettingsT>();
  // base: the saved settings. form is base with a number the user types now.
  const [base, setBase] = useState<SettingsT>();
  const [error, setError] = useState<ApiError>();
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setForm(s.data);
    setBase(s.data);
  }, [s.data]);
  if (!form || !base) return <ErrorLine error={s.error} />;
  // commit saves the form (with patch on it): it sends only the fields
  // that are not as saved, and nothing when there is none. A save that fails (the user cancelled the confirmation) puts
  // the saved settings back in the form.
  const commit = async (patch?: Partial<SettingsT>) => {
    const next = { ...form, ...patch };
    if (busy) return;
    const body = changed(base, next);
    if (Object.keys(body).length === 0) {
      setForm(base);
      return;
    }
    setForm(next);
    setBusy(true);
    setSaved(false);
    setError(undefined);
    try {
      const st = await api.put<SettingsT>("/v1/settings", body);
      setForm(st);
      setBase(st);
      setError(undefined);
      setSaved(true);
      status.reload(); // the settings in force ("now on/off")
    } catch (e) {
      const err = asApiError(e);
      setForm(base);
      if (err.code !== "changed_meanwhile") {
        setError(err);
        return;
      }
      // Another save came during the prompt: the same
      // body again would revert it. The form gets the new settings.
      try {
        const fresh = await api.get<SettingsT>("/v1/settings");
        setForm(fresh);
        setBase(fresh);
        setError(
          new ApiError(err.status, err.code, "The settings changed while you confirmed. The page now shows them: make your change again."),
        );
      } catch (e2) {
        setError(asApiError(e2));
      }
    } finally {
      setBusy(false);
    }
  };
  const lock = async () => {
    try {
      await api.post("/v1/lock");
    } catch (e) {
      setError(asApiError(e));
    }
    lockChanged(); // here and in the sidebar
  };
  // The next change asks again, before the 5 minutes are over.
  const endGrace = async () => {
    try {
      await api.post("/v1/grace/end");
      setError(undefined);
    } catch (e) {
      setError(asApiError(e));
    }
    status.reload();
  };
  // set: a number while the user types it; commit saves it.
  const set = (patch: Partial<SettingsT>) => {
    setForm({ ...form, ...patch });
    setSaved(false);
  };
  // A tab change drops the error of a save on the tab before.
  const openTab = (t: Tab) => {
    setTab(t);
    setError(undefined);
  };
  const leave = saveOnLeave(() => void commit());
  return (
    <section className="fill">
      <div className="tb">
        <Segmented label="Settings" items={TABS} value={tab} onChange={openTab} ids={ids} />
        <span className="tb-count">{busy ? "Saving…" : saved ? "Saved." : "Each change saves at once."}</span>
      </div>
      <p className="muted settings-note">
        {settingsNote(status.data?.confirm_grace_seconds)}
        {status.data?.confirm_grace_until && (
          <>
            {" "}
            You confirmed a change: this counts until {fmtClock(status.data.confirm_grace_until)}.{" "}
            <button className="link" onClick={endGrace}>
              Ask again now
            </button>
          </>
        )}
      </p>
      <ErrorLine error={error} />
      <div className="pane settings" inert={busy}>
        <Panel k="data" tab={tab}>
          <h2>Data</h2>
          <h3>Keep data for</h3>
          <div className="form" {...leave}>
            {Object.keys(KINDS).map((k) => (
              <label key={k}>
                <span>{KINDS[k]}</span>
                <input
                  type="number"
                  min={0}
                  max={3650}
                  value={form.retention_days[k] ?? 0}
                  onChange={(e) => set({ retention_days: { ...form.retention_days, [k]: Number(e.target.value) } })}
                />{" "}
                days (0 = until the disk limit)
              </label>
            ))}
            <label>
              <span>Disk limit</span>
              <input
                type="number"
                min={0}
                step={1}
                value={Math.round(form.disk_cap_bytes / 2 ** 30)}
                onChange={(e) => set({ disk_cap_bytes: Number(e.target.value) * 2 ** 30 })}
              />{" "}
              GB (oldest days go first; 0 = no limit)
            </label>
          </div>
          <h3>Conversation search</h3>
          <label className="check">
            <input
              type="checkbox"
              checked={form.conversation_search}
              onChange={(e) => void commit({ conversation_search: e.target.checked })}
            />{" "}
            Search conversation text
          </label>
          <p className="muted">
            The search index keeps conversation words unencrypted on {THIS_COMPUTER}. Off by default because conversations
            are encrypted.
          </p>
        </Panel>
        <Panel k="decryption" tab={tab}>
          <h2>Decryption</h2>
          <h3>Sealed content</h3>
          <div className="lockrow">
            {status.data?.locked ? <Icon.lock /> : <Icon.unlock />}
            <strong>{status.data === undefined ? "…" : status.data.locked ? "Locked" : "Unlocked"}</strong>
            {status.data && !status.data.locked && <button onClick={lock}>Lock now</button>}
          </div>
          <p className="muted">
            HTTP bodies, conversations and AI results are stored encrypted. Opening them asks for {UNLOCK_PROMPT}; the
            store then stays unlocked for 5 minutes, or until you lock it.
          </p>
          <h3>Apps that reject the capture certificate</h3>
          <label className="check">
            <input
              type="checkbox"
              checked={form.keylog_capture}
              onChange={(e) => void commit({ keylog_capture: e.target.checked })}
            />{" "}
            Capture these apps with the key log
          </label>{" "}
          {status.data && status.data.settings.keylog_capture !== form.keylog_capture && (
            <span className="muted small">(now {status.data.settings.keylog_capture ? "on" : "off"})</span>
          )}
          <p className="muted">
            Some apps pin their server certificate, so Greywatch cannot read their traffic and lets it pass. When this is
            on, apps that support it (Chrome, Firefox, Node tools) write their TLS keys to a file that Greywatch reads and
            empties at once; Greywatch then decrypts those apps' recorded traffic on {THIS_COMPUTER}. Most Electron apps,
            Claude Desktop among them, do not write keys. While it is on, every app that supports it writes keys for all its
            connections, browsers too. Restart an app after you turn this on.
          </p>
          {learned.data && learned.data.items.length > 0 && (
            <ul className="learned">
              {learned.data.items.map((e) => (
                <li key={`${e.exe}|${e.host}`}>
                  <span className="mono">{e.exe}</span> → {e.host} <span className="muted">({e.reason})</span>
                  {base.ca_env_session && !e.vars && e.reason !== "client_cert_requested" && (
                    <span className="muted"> – tried again when it starts with the certificate variables</span>
                  )}
                  {!!e.retry && (
                    <span className="muted" title="Greywatch reads one connection of the app again. If the app accepts the certificate, this entry is removed.">
                      {" "}
                      – tested again after {fmtWhen(e.retry)}
                      {e.tries ? ` (refused ${fmtNum(e.tries)} ${e.tries === 1 ? "time" : "times"})` : ""}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          )}
            {IS_MAC && (
            <>
              <h3>Python and OpenSSL tools</h3>
              <label className="check">
                <input
                  type="checkbox"
                  checked={form.ca_env_session}
                  onChange={(e) => void commit({ ca_env_session: e.target.checked })}
                />{" "}
                Set the certificate variables for all apps
              </label>{" "}
              {form.ca_env_session && base.ca_env_session && status.data?.ca_env === "other" && (
                <span className="muted small">(not set: a variable already has another value)</span>
              )}
              {form.ca_env_session && base.ca_env_session && status.data?.ca_env === "untrusted" && (
                <span className="muted small">(not set: the capture certificate is not trusted)</span>
              )}
              {form.ca_env_session && base.ca_env_session && status.data?.ca_env === "failed" && (
                <span className="muted small">(not set: Greywatch could not write the certificate file)</span>
              )}
              <p className="muted">
                Python and OpenSSL tools do not read the keychain, so they reject the capture certificate. Greywatch then
                lets their traffic pass and records no content for them.
              </p>
              <p className="muted">
                <strong>On:</strong> Greywatch sets <span className="mono">SSL_CERT_FILE</span> and{" "}
                <span className="mono">REQUESTS_CA_BUNDLE</span> for every app and terminal that starts after. They point
                to a file with the certificates {THIS_COMPUTER} trusts and the capture certificate. These variables replace
                the certificate list of a tool: a tool with its own list (a company certificate that is not in the
                keychain) can stop connecting. Greywatch does not change a variable that already has another value.
                Restart an app or a terminal after you turn this on.
              </p>
                <>
                  <p className="muted">
                    <strong>Off (default):</strong> Greywatch sets nothing for these tools. To set the same variables in
                    one terminal only, run this line in it (or add it to <span className="mono">~/.zshrc</span> for each
                    new terminal):
                  </p>
                  <pre className="pre mono">{CA_ENV_LINE}</pre>
                  <p className="muted">
                    Greywatch writes that file while the capture certificate is trusted. With the switch on, the line is
                    not necessary. Node tools (Claude Code, Codex CLI, Gemini CLI) need neither: Greywatch always sets
                    their variable.
                  </p>
                </>
            </>
          )}
          <h3>Post-quantum alerts</h3>
          <p className="muted">
            Greywatch alerts when a connection to an AI service has no post-quantum key exchange (Destinations shows every
            host). These hosts do not alert; their key exchange is still recorded.
          </p>
          {(form.pq_ignore_hosts ?? []).length === 0 ? (
            <p className="muted">None. Use "Don't alert for this host" in a connection's key exchange.</p>
          ) : (
            <ul className="learned">
              {(form.pq_ignore_hosts ?? []).map((h) => (
                <li key={h}>
                  <span className="mono">{h}</span>{" "}
                  <button
                    onClick={() => void commit({ pq_ignore_hosts: (form.pq_ignore_hosts ?? []).filter((x) => x !== h) })}
                  >
                    Remove
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel k="bodies" tab={tab}>
          <BodyCaptureSettings />
        </Panel>
        <Panel k="reads" tab={tab}>
          <FileReadsSettings />
        </Panel>
        <Panel k="ai" tab={tab}>
          <AISwitches form={form} set={set} commit={(p) => void commit(p)} />
          <AIModel />
        </Panel>
      </div>
    </section>
  );
}
