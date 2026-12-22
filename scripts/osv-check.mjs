#!/usr/bin/env node
// Check locked dependency versions against OSV.dev (known vulnerabilities and
// OpenSSF known-malicious packages, MAL-…). Exits 1 when any locked version
// has an entry not accepted in scripts/osv-allow.json, 2 when OSV cannot be
// reached. MAL- entries are never accepted.
//
//   node scripts/osv-check.mjs app/package-lock.json app/src-tauri/Cargo.lock
//
// No dependencies: CI runs it right after checkout.
import { readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const allowFile = join(dirname(fileURLToPath(import.meta.url)), "osv-allow.json");
const allow = JSON.parse(readFileSync(allowFile, "utf8")).allow ?? {};
const today = new Date().toISOString().slice(0, 10);
function accepted(id) {
  const a = allow[id];
  return !id.startsWith("MAL-") && a && a.reason && a.expires && a.expires >= today;
}

function npmLock(path) {
  const lock = JSON.parse(readFileSync(path, "utf8"));
  const out = [];
  for (const [key, v] of Object.entries(lock.packages ?? {})) {
    if (!key || !v.version || v.link) continue; // the root project / workspace links
    out.push({ name: key.replace(/^.*node_modules\//, ""), version: v.version, ecosystem: "npm" });
  }
  return out;
}

function cargoLock(path) {
  const out = [];
  for (const block of readFileSync(path, "utf8").split("[[package]]").slice(1)) {
    const name = /^name = "([^"]+)"/m.exec(block)?.[1];
    const version = /^version = "([^"]+)"/m.exec(block)?.[1];
    // Only crates from crates.io; path crates (this project) have no source.
    if (name && version && /^source = "registry\+/m.test(block)) out.push({ name, version, ecosystem: "crates.io" });
  }
  return out;
}

const files = process.argv.slice(2);
if (files.length === 0) {
  console.error("usage: osv-check.mjs <package-lock.json|Cargo.lock>...");
  process.exit(2);
}
const pkgs = files.flatMap((f) => (basename(f) === "Cargo.lock" ? cargoLock(f) : npmLock(f)));

let found = 0;
for (let i = 0; i < pkgs.length; i += 1000) {
  const batch = pkgs.slice(i, i + 1000);
  let res;
  try {
    res = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries: batch.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) }),
    });
  } catch (e) {
    console.error(`OSV unreachable: ${e.message}`);
    process.exit(2);
  }
  if (!res.ok) {
    console.error(`OSV answered ${res.status}`);
    process.exit(2);
  }
  const { results } = await res.json();
  results.forEach((r, j) => {
    const ids = (r.vulns ?? []).map((v) => v.id);
    if (!ids.length) return;
    const p = batch[j];
    const open = ids.filter((id) => !accepted(id));
    if (!open.length) {
      console.log(`accepted: ${p.ecosystem} ${p.name}@${p.version}: ${ids.join(", ")} (osv-allow.json)`);
      return;
    }
    found++;
    const kind = open.some((id) => id.startsWith("MAL-")) ? "MALICIOUS" : "vulnerable";
    console.log(`${kind}: ${p.ecosystem} ${p.name}@${p.version}: ${open.join(", ")} (https://osv.dev/vulnerability/${open[0]})`);
  });
}
console.log(`OSV: checked ${pkgs.length} locked versions, ${found} with open entries`);
process.exit(found ? 1 : 0);
