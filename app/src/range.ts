import { createContext, useContext } from "react";

/** The app-wide time range: every page and the sidebar counts use it. */
export type RangeKey = "15m" | "1h" | "24h" | "today" | "week" | "all";

export const RANGE_KEYS: RangeKey[] = ["15m", "1h", "24h", "today", "week", "all"];

const LABEL: Record<RangeKey, { short: string; long: string }> = {
  "15m": { short: "15m", long: "last 15 minutes" },
  "1h": { short: "1h", long: "last hour" },
  "24h": { short: "24h", long: "last 24 hours" },
  today: { short: "Today", long: "today" },
  week: { short: "Week", long: "last 7 days" },
  all: { short: "All", long: "all time" },
};

/**
 * How often a page re-reads totals over the range while new rows arrive. A
 * long range costs the host seconds per read (Home over 24 hours: 2.4 s of
 * CPU, read every 5 s, so the host never rested), and its totals barely
 * move in a few seconds.
 */
export function liveEvery(k: RangeKey): number {
  switch (k) {
    case "15m":
    case "1h":
      return 5000;
    case "24h":
    case "today":
      return 30000;
    default:
      return 60000;
  }
}

export function rangeShort(k: RangeKey): string {
  return LABEL[k].short;
}

export function rangeLong(k: RangeKey): string {
  return LABEL[k].long;
}

/**
 * The query bounds of a range, computed now (a page re-queries with fresh
 * bounds): from in unix ms; undefined = no lower bound (All). The ranges end
 * now, so no `to`.
 */
export function rangeFrom(k: RangeKey, now = Date.now()): number | undefined {
  switch (k) {
    case "15m":
      return now - 15 * 60e3;
    case "1h":
      return now - 3600e3;
    case "24h":
      return now - 86400e3;
    case "today": {
      const d = new Date(now);
      d.setHours(0, 0, 0, 0);
      return d.getTime();
    }
    case "week":
      return now - 7 * 86400e3;
    case "all":
      return undefined;
  }
}

const STORE_KEY = "range";

export function loadRange(): RangeKey {
  try {
    const v = localStorage.getItem(STORE_KEY);
    if (v && (RANGE_KEYS as string[]).includes(v)) return v as RangeKey;
  } catch {
    // storage unavailable
  }
  return "1h";
}

export function saveRange(k: RangeKey) {
  try {
    localStorage.setItem(STORE_KEY, k);
  } catch {
    // storage unavailable
  }
}

export const RangeContext = createContext<{ key: RangeKey; set: (k: RangeKey) => void }>({
  key: "1h",
  set: () => {},
});

/** The current range: key (a hook dependency) and from() (the bound, computed per query). */
export function useRange() {
  const { key, set } = useContext(RangeContext);
  return { key, set, from: () => rangeFrom(key), long: rangeLong(key) };
}
