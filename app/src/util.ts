/**
 * The cached share of input tokens, for display: "85% cached" ("" when
 * none). The providers report it; it is part of the input count.
 */
export function cachedShare(input: number, cached?: number): string {
  if (!cached || !input) return "";
  return `${Math.round((cached / input) * 100)}% cached`;
}

/** Hover text of a token count with its cache split. */
export function tokensTitle(input: number, output: number, read?: number, write?: number): string {
  let s = `${fmtNum(input)} tokens in`;
  if (read) s += ` (${fmtNum(read)} read from the provider's cache)`;
  if (write) s += ` (${fmtNum(write)} written to it)`;
  return `${s} / ${fmtNum(output)} out`;
}

export function fmtTime(ms: number): string {
  if (!ms) return "";
  const d = new Date(ms);
  return d.toLocaleString(undefined, {
    month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

/** The time of day, "21:45". */
export function fmtClock(ms: number): string {
  return new Date(ms).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const u = ["KB", "MB", "GB", "TB"];
  let v = n;
  let i = -1;
  do {
    v /= 1024;
    i++;
  } while (v >= 1024 && i < u.length - 1);
  return `${v.toFixed(v < 10 ? 1 : 0)} ${u[i]}`;
}

export function fmtNum(n: number): string {
  return n.toLocaleString();
}

let compact: Intl.NumberFormat | undefined;

/** A count in short form: 950, 12K, 1.4M. */
export function fmtCompact(n: number): string {
  compact ??= new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
  return compact.format(n);
}

/** A duration as its two largest units: "42s", "12m 5s", "1h 12m", "4d 20h". */
export function fmtDuration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}

/** A time of today as "14:02"; of another day with its date ("Nov 24, 14:02"). */
export function fmtWhen(ms: number): string {
  if (!ms) return "";
  const d = new Date(ms);
  const t = d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  if (d.toDateString() === new Date().toDateString()) return t;
  return `${d.toLocaleDateString(undefined, { month: "short", day: "numeric" })}, ${t}`;
}

/** Bytes shown as hex for a binary body (the first part only). */
const HEX_PREVIEW = 1024;

/**
 * Go []byte arrives as base64. Shows UTF-8 text (JSON pretty-printed), or,
 * for binary data, its size and a hex dump of the first bytes.
 */
export function bodyText(b64?: string): string {
  if (!b64) return "";
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return prettyJSON(text);
  } catch {
    const shown = bytes.subarray(0, HEX_PREVIEW);
    const more = bytes.length > shown.length ? `\n… (${bytes.length - shown.length} more bytes)` : "";
    return `(${bytes.length} bytes of binary data)\n\n${hexDump(shown)}${more}`;
  }
}

/** hexDump renders bytes as offset, hex and printable ASCII, 16 per line. */
export function hexDump(bytes: Uint8Array): string {
  const lines: string[] = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const row = bytes.subarray(off, off + 16);
    const hex = Array.from(row, (b) => b.toString(16).padStart(2, "0")).join(" ");
    const ascii = Array.from(row, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${off.toString(16).padStart(8, "0")}  ${hex.padEnd(47)}  ${ascii}`);
  }
  return lines.join("\n");
}

export function prettyJSON(text: string): string {
  const t = text.trim();
  if (!(t.startsWith("{") || t.startsWith("["))) return text;
  try {
    return JSON.stringify(JSON.parse(t), null, 2);
  } catch {
    return text;
  }
}

export function today(): string {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

const UA = typeof navigator !== "undefined" ? navigator.userAgent : "";

/** macOS: the WebView's user agent does not name Linux. */
export const IS_MAC = !/Linux/.test(UA);

/**
 * Programs that keep their own certificate list (Python, OpenSSL tools): the
 * certificate-variables switch in Settings is for them, key-log capture is
 * not. exe is a path, maybe with " script:…" after it. Linux sets the
 * variables for the whole system and has no switch.
 */
export function wantsCertVariables(exe: string | undefined): boolean {
  if (!IS_MAC) return false;
  const name = (exe ?? "").replace(/ script:.*$/, "").split("/").pop() ?? "";
  return /^(python|pythonw|pypy|ruby|perl|php|openssl|wget|curl|uvx?|pip|aws)[\d.]*(t|w)?$/i.test(name);
}

/** What texts call the computer Greywatch runs on. */
export const THIS_COMPUTER = IS_MAC ? "this Mac" : "this computer";

/**
 * How this system confirms the user before sealed content opens: Touch ID or
 * the password on macOS; on Linux the system password prompt (polkit; WebKitGTK's user agent names Linux).
 */
export const UNLOCK_PROMPT = /Linux/.test(UA) ? "your password in the system prompt" : "Touch ID or your password";

/** Every change of what is recorded or kept asks first. */
export const CONFIRM_NOTE = `Every change asks for ${UNLOCK_PROMPT} first.`;

/**
 * The Settings page: one confirmation counts for graceSeconds (Status), with
 * exceptions (internal/local/api/grace.go). A host from before it has none: each change
 * asks.
 */
export function settingsNote(graceSeconds: number | undefined): string {
  if (!graceSeconds) return CONFIRM_NOTE;
  const min = Math.round(graceSeconds / 60);
  return `The first change asks for ${UNLOCK_PROMPT}. Then Greywatch does not ask again for ${min} minutes, except for the AI switches and token cap, and for changes that record, keep or report less than before.`;
}

/**
 * old with the items of add whose key it does not have yet: offset paging over
 * live data can return a row again (React needs unique keys).
 */
export function appendUnique<T>(old: T[], add: T[], key: (t: T) => string): T[] {
  const seen = new Set(old.map(key));
  const out = old.slice();
  for (const x of add) {
    const k = key(x);
    if (!seen.has(k)) {
      seen.add(k);
      out.push(x);
    }
  }
  return out;
}
