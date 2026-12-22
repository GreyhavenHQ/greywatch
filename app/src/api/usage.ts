// The CPU and memory of Greywatch's processes, from the
// shell's app_usage command (the host's processes and the app's own).
import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import type { ProcUsage as HostProc } from "./types";

/** usage.get's process, and whether the host (not this app) runs it. */
export type ProcUsage = HostProc & { host: boolean };

export type AppUsage = {
  processes: ProcUsage[];
  cpu: number;
  mem: number;
  /** "core": 100 % is one core. */
  scale: "core";
  host_error?: string;
};

/** The sidebar's update speed. */
export const USAGE_EVERY_MS = 1000;

/**
 * Reads app_usage every USAGE_EVERY_MS while the window is visible. The next
 * read starts after the last one ends, so slow answers never pile up.
 */
export function useAppUsage(): AppUsage | undefined {
  const [usage, setUsage] = useState<AppUsage>();
  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let running = false;
    const tick = async () => {
      timer = undefined;
      if (stop || document.hidden || running) return;
      running = true;
      try {
        const u = await invoke<AppUsage>("app_usage");
        if (!stop) setUsage(u);
      } catch {
        if (!stop) setUsage(undefined);
      } finally {
        running = false;
      }
      if (!stop && !document.hidden) timer = setTimeout(tick, USAGE_EVERY_MS);
    };
    const onVisible = () => {
      if (!document.hidden && timer === undefined) void tick();
    };
    document.addEventListener("visibilitychange", onVisible);
    void tick();
    return () => {
      stop = true;
      if (timer !== undefined) clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, []);
  return usage;
}

export function fmtPct(n: number): string {
  return `${n.toFixed(n < 10 ? 1 : 0)}%`;
}

/** The tooltip: one line per part (same-named processes added up). */
export function usageLines(u: AppUsage, fmtBytes: (n: number) => string): string {
  const parts = new Map<string, { cpu: number; mem: number; n: number; host: boolean }>();
  for (const p of u.processes) {
    const k = `${p.host ? "h" : "a"}:${p.name}`;
    const e = parts.get(k) ?? { cpu: 0, mem: 0, n: 0, host: p.host };
    e.cpu += p.cpu ?? 0;
    e.mem += p.mem;
    e.n++;
    parts.set(k, e);
  }
  const lines: string[] = [];
  if (u.host_error) lines.push(`* The host's processes are not counted: ${u.host_error}`);
  lines.push(...[...parts.entries()].map(([k, e]) => {
    const name = k.slice(2) + (e.n > 1 ? ` (${e.n})` : "");
    return `${name}: CPU ${fmtPct(e.cpu)}, memory ${fmtBytes(e.mem)}`;
  }));
  lines.push("CPU: percent of one processor core");
  return lines.join("\n");
}
