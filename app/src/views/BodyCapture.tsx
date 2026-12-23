import { useState } from "react";
import { api, ApiError } from "../api/client";
import type {
  BodyApp,
  BodyCapture,
  BodyCapturePut,
  CaptureApp,
} from "../api/types";
import { ErrorLine } from "../components";
import { asApiError, useLoad } from "../hooks";

/** Applies to new connections: an open connection keeps its decision. */
const NEW_CONNECTIONS =
  "It applies to new connections; restart the app to cover open ones.";

/** Apps that pin their certificates fail once, then pass through. */
const PINNED_NOTE =
  "Apps that pin their certificates fail once, then Greywatch lets them pass without bodies.";

/** The sizes to choose from: profile.DefaultMaxBodyBytes to LimitMaxBodyBytes. */
const BODY_SIZES = [256, 512, 1024, 2048].map((k) => k * 1024);

/** "256 KiB", "2 MiB"; a size set in Profiles can be any other one. */
function sizeText(n: number): string {
  const kib = n / 1024;
  return kib >= 1024 ? `${+(kib / 1024).toFixed(2)} MiB` : `${+kib.toFixed(2)} KiB`;
}

/** The match of an app's profile, for the list. */
function matchText(a: BodyApp): string {
  const parts: string[] = [];
  if (a.signing_id) parts.push(`signing id ${a.signing_id}`);
  if (a.team_id) parts.push(`team ${a.team_id}`);
  if (a.path) parts.push(a.path);
  return parts.join(", ") || a.id;
}

/** A partial change: only the fields sent (a stale list never undoes another change). */
function putCapture(put: BodyCapturePut) {
  return api.put<BodyCapture>("/v1/capture", put);
}

/**
 * Settings → Body capture: the default profile's "all hosts"
 * switch and the apps with body capture. Changes apply at once (they edit
 * the local profiles file, not the settings).
 */
export function BodyCaptureSettings() {
  const c = useLoad(() => api.get<BodyCapture>("/v1/capture"), []);
  const [data, setData] = useState<BodyCapture>();
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const cur = data ?? c.data;
  const apply = async (put: BodyCapturePut) => {
    if (!cur) return;
    setBusy(true);
    try {
      setData(await putCapture(put));
      setError(undefined);
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <h2>Body capture</h2>
      <p className="muted">
        Greywatch keeps request and response bodies for AI services by default;
        other traffic is recorded without bodies. Changes here apply at once.{" "}
        {NEW_CONNECTIONS}
      </p>
      <ErrorLine error={error ?? c.error} />
      {cur && (
        <>
          <label className="check">
            <input
              type="checkbox"
              checked={cur.all_bodies}
              disabled={busy}
              onChange={(e) => void apply({ all_bodies: e.target.checked })}
            />{" "}
            Capture bodies for all hosts
          </label>
          <p className="muted small">
            For programs that no profile of yours matches (the default profile).
            A profile of yours keeps its own setting.
          </p>
          {cur.all_bodies && (
            <p className="note">
              Their TLS connections are intercepted and the bodies are kept.{" "}
              {PINNED_NOTE} Disk use grows faster.
            </p>
          )}
          {/* A host from before this setting does not send the size. */}
          {cur.max_body_bytes !== undefined && (
            <>
              <label>
                Maximum body size{" "}
                <select
                  value={cur.max_body_bytes}
                  disabled={busy}
                  onChange={(e) => void apply({ max_body_bytes: Number(e.target.value) })}
                >
                  {[...new Set([...BODY_SIZES, cur.max_body_bytes])]
                    .sort((a, b) => a - b)
                    .map((n) => (
                      <option key={n} value={n}>
                        {sizeText(n)}
                      </option>
                    ))}
                </select>
              </label>
              <p className="muted small">
                For each request body and each response body. A longer body is
                cut: its first part is kept, and the last 128 KiB of a request.
                Apps captured with the key log (Decryption) have fixed limits
                of their own.
              </p>
              <p className="muted small">
                A larger size uses more disk and memory. When many large bodies
                arrive at the same time, Greywatch can lose some requests.
              </p>
            </>
          )}
          <h3>Apps with body capture</h3>
          {cur.apps.length === 0 ? (
            <p className="muted">
              None. Turn it on for an app in its Processes drawer.
            </p>
          ) : (
            <ul className="learned">
              {cur.apps.map((a) => (
                <li key={a.id}>
                  <strong>{a.name}</strong>{" "}
                  <span className="muted mono small">{matchText(a)}</span>{" "}
                  <button
                    disabled={busy}
                    title={
                      a.created
                        ? "Remove this app's profile"
                        : "Turn off body capture in this profile"
                    }
                    onClick={() => void apply({ remove: [a.id] })}
                  >
                    Remove
                  </button>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </>
  );
}

/**
 * The Processes drawer's switch: body capture for the program of a process
 * (a rule on its signing id, team id or path, not this one run).
 */
export function AppBodiesSwitch({
  session,
  pid,
}: {
  session: string;
  pid: number;
}) {
  const c = useLoad(
    () => api.get<BodyCapture>("/v1/capture", { session }),
    [session],
  );
  const [data, setData] = useState<BodyCapture>();
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const cur = data ?? c.data;
  if (c.error?.code === "not_found" && !cur) return null; // no local profiles file on this host
  const owner = cur?.owner;
  const on = owner?.bodies === "all";
  // Body hosts or a script rule: the switch cannot say or change it.
  const locked = owner?.bodies === "hosts" || !!owner?.ambiguous;
  const toggle = async (want: boolean) => {
    if (!cur || !owner) return;
    setBusy(true);
    try {
      const body: CaptureApp = { pid, session };
      const next = want
        ? await api.post<BodyCapture>("/v1/capture/app", body)
        : await putCapture({ remove: [owner.id] });
      setData(next);
      setError(undefined);
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  let note = "";
  if (owner?.bodies === "hosts")
    note = ` Profile ${owner.id} keeps bodies for its listed hosts; change it in Profiles.`;
  else if (owner?.ambiguous)
    note = ` Profile ${owner.ambiguous} may match this app through its script rule; change it in Profiles.`;
  else if (owner?.bodies === "default" && cur?.all_bodies)
    note = ' Bodies are on now through "all hosts" (Settings).';
  return (
    <div className="appbodies">
      <label className="check">
        <input
          type="checkbox"
          checked={on}
          disabled={!owner || busy || locked}
          onChange={(e) => void toggle(e.target.checked)}
        />{" "}
        Capture bodies for this app
      </label>
      <p className="muted small">
        Intercepts this app's TLS connections and keeps the bodies.{" "}
        {PINNED_NOTE} {NEW_CONNECTIONS}
        {note}
      </p>
      <ErrorLine
        error={error ?? (c.error?.code === "not_found" ? undefined : c.error)}
      />
    </div>
  );
}
