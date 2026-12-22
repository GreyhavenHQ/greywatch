import { invoke } from "@tauri-apps/api/core";
import { useSyncExternalStore } from "react";

// The user's home folder (the shell's home_dir, in the store's path
// form): paths under it show as "~". Unknown (no shell
// answer): paths stay whole; no other user's folder becomes "~".
let home: string | undefined;
let ready: Promise<void> | undefined;
const subs = new Set<() => void>();

/** Asks the shell for the home folder once; resolves when it answered. */
export function loadHome(): Promise<void> {
  ready ??= invoke<string | null>("home_dir").then(
    (h) => {
      if (!h) return;
      home = h;
      subs.forEach((f) => f());
    },
    () => {
      // no shell (or an old one): paths stay whole
    },
  );
  return ready;
}

/** The home folder, when known. */
export function homeDir(): string | undefined {
  return home;
}

function subscribe(cb: () => void): () => void {
  void loadHome();
  subs.add(cb);
  return () => {
    subs.delete(cb);
  };
}

/** The home folder; the component renders again when it is known. */
export function useHome(): string | undefined {
  return useSyncExternalStore(subscribe, homeDir);
}

/** p with the home folder h (default: the shell's) as "~"; p itself when h is unknown or p is not under it. */
export function tildePath(p: string, h: string | undefined = home): string {
  if (!h) return p;
  if (p === h) return "~";
  return p.startsWith(h + "/") ? "~" + p.slice(h.length) : p;
}
