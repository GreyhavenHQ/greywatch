import { useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import type { Profiles as ProfilesT } from "../api/types";
import { ErrorLine } from "../components";
import { asApiError, useLoad, useNav } from "../hooks";
import { Badge } from "../ui";
import { CONFIRM_NOTE } from "../util";

/**
 * The local layer file, as JSON: the advanced editor. File
 * rules have forms on the Rules page. The host validates
 * the file before saving.
 */
export function Profiles() {
  const go = useNav();
  const p = useLoad(() => api.get<ProfilesT>("/v1/profiles"), []);
  const [text, setText] = useState("");
  const [error, setError] = useState<ApiError>();
  const [note, setNote] = useState<string>();
  useEffect(() => {
    if (p.data) setText(p.data.file === null ? "" : JSON.stringify(p.data.file, null, 2));
  }, [p.data]);
  const save = async () => {
    setNote(undefined);
    let file: unknown = null;
    if (text.trim()) {
      try {
        file = JSON.parse(text);
      } catch (e) {
        setError(new ApiError(0, "bad_json", `Not valid JSON: ${String(e)}`));
        return;
      }
    }
    try {
      await api.put<ProfilesT>("/v1/profiles", { file });
      setError(undefined);
      setNote("Saved. The capture uses it now.");
    } catch (e) {
      setError(asApiError(e));
    }
  };
  return (
    <>
      <p className="muted">
        <Badge>Advanced</Badge> The profiles file as JSON. To set file rules, use the{" "}
        <button className="link" onClick={() => go("rules")}>
          Rules page
        </button>
        .{" "}
        Every program is monitored by the default profile. Add profiles to turn on file reads, body capture or rules for
        some programs. Empty = defaults only.{" "}
        <button className="link" onClick={() => go("docs", { tab: "profiles" })}>
          How to use profiles
        </button>
      </p>
      <ErrorLine error={p.error} />
      <textarea className="editor grow" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
      <div className="actions">
        <button onClick={save}>Save</button> <span className="muted">{note || CONFIRM_NOTE}</span>
      </div>
      <ErrorLine error={error} />
    </>
  );
}
