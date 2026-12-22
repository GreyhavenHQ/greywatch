import { useState } from "react";
import { api, ApiError } from "../api/client";
import type { BodyCapture, BodyCapturePut } from "../api/types";
import { ErrorLine } from "../components";
import { asApiError, useLoad, useNav } from "../hooks";

/** The default profile's file reads: capture.get and capture.put. */
function useAllReads() {
  const c = useLoad(() => api.get<BodyCapture>("/v1/capture"), []);
  const [data, setData] = useState<BodyCapture>();
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const cur = data ?? c.data;
  // A host from before the switch has no all_reads (and refuses it in a put).
  const supported = typeof cur?.all_reads === "boolean";
  const set = async (on: boolean) => {
    setBusy(true);
    try {
      const put: BodyCapturePut = { all_reads: on };
      setData(await api.put<BodyCapture>("/v1/capture", put));
      setError(undefined);
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  return { cur, supported, error: error ?? c.error, busy, set };
}

const OLD_HOST = "This switch needs a newer Greywatch: update it, or turn on fs_reads in Setup → Profiles.";

const LOAD_NOTE =
  "Reads are most of the file activity (millions a day on a busy computer): the store grows faster and the capture uses more CPU.";

/**
 * Settings → File reads: "Record reads of all files" (the default
 * profile's fs_reads). It applies at once (it edits the local profiles
 * file, not the settings).
 */
export function FileReadsSettings() {
  const { cur, supported, error, busy, set } = useAllReads();
  const go = useNav();
  return (
    <>
      <h2>File reads</h2>
      <p className="muted">
        Greywatch keeps every file change, and reads of sensitive files (keys, credentials, keychains, browser logins) by
        every program. Reads of other files are kept only when you turn them on. Changes here apply at once.
      </p>
      <ErrorLine error={error} />
      {cur && !supported && <p className="note">{OLD_HOST}</p>}
      {cur && supported && (
        <>
          <label className="check">
            <input type="checkbox" checked={cur.all_reads} disabled={busy} onChange={(e) => void set(e.target.checked)} /> Record
            reads of all files
          </label>
          <p className="muted small">
            For programs that no profile of yours matches (the default profile). The reads go to Files → Reads.
          </p>
          {cur.all_reads && <p className="note">{LOAD_NOTE}</p>}
          {cur.all_reads && <ReadsNotes cur={cur} />}
          <p className="small">
            <button className="link" onClick={() => go("docs", { tab: "profiles" })}>
              How profiles decide what is recorded
            </button>
          </p>
        </>
      )}
    </>
  );
}

/** While the switch is on: why it may not cover a program (the default profile is off, or a profile of the user's owns it). */
function ReadsNotes({ cur }: { cur: BodyCapture }) {
  return (
    <>
      {cur.default_disabled && (
        <p className="note">The default profile is off in your profiles file, so this switch has no effect.</p>
      )}
      {cur.reads_off.length > 0 && (
        <p className="muted small">
          These profiles of yours keep their own setting (no reads): {cur.reads_off.join(", ")}. Turn on file reads in
          them in Setup → Profiles.
        </p>
      )}
    </>
  );
}

/** The Files → Reads toolbar toggle: the same switch, with its cost in the title. */
export function AllReadsToggle() {
  const { cur, supported, error, busy, set } = useAllReads();
  if (!cur || !supported) return null;
  const title = cur.all_reads
    ? "Reads of all files are recorded (default profile). Click to keep only sensitive reads and profiles with file reads on."
    : `Record reads of all files (default profile). ${LOAD_NOTE}`;
  return (
    <>
      <button className={cur.all_reads ? "toggle on" : "toggle"} disabled={busy} title={title} onClick={() => void set(!cur.all_reads)}>
        All reads
      </button>
      {error && (
        <span className="red small" title={error.message}>
          Not changed: {error.message}
        </span>
      )}
    </>
  );
}
