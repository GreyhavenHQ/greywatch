#!/usr/bin/env python3
"""Write THIRD-PARTY-LICENSES.txt: the licenses of the code that the Greywatch
installers contain and that is not Greywatch's own.

    scripts/third-party-licenses.py [--check]

Sources:
  Go     the modules that the programs import, for each system of GOOSES,
         read from the module cache (run `go mod download` first)
  npm    the non-dev packages of app/package-lock.json, read from
         app/node_modules (run `just deps` in app first)
  Rust   the normal dependencies of app/src-tauri for the release targets,
         from `cargo metadata` (run `cargo fetch` first)

Run it again when a dependency changes. --check writes nothing and fails if
the file is out of date.
"""
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "THIRD-PARTY-LICENSES.txt")
GOOSES = ["linux", "darwin"]
RUST_TARGETS = [
    "aarch64-apple-darwin", "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu",
]

LICENSE_FILE = re.compile(r"^(licen[sc]e|copying|notice|unlicense)([-_.].*)?$", re.I)



def run(args, cwd=ROOT, env=None):
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run(args, cwd=cwd, env=e, check=True, capture_output=True, text=True).stdout


def texts(directory):
    """The license files at the top of directory: [(file name, text)]."""
    out = []
    if not directory or not os.path.isdir(directory):
        return out
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if LICENSE_FILE.match(name) and os.path.isfile(path):
            with open(path, errors="replace") as f:
                out.append((name, f.read().replace("\r\n", "\n").strip() + "\n"))
    return out


def guess(found):
    """A license id from the text, for Go modules (go.mod has no field)."""
    t = " ".join(text for _, text in found)
    for needle, name in [
        ("Apache License", "Apache-2.0"), ("Mozilla Public License", "MPL-2.0"),
        ("Permission is hereby granted, free of charge", "MIT"),
        ("Redistribution and use in source and binary forms", "BSD"),
        ("Permission to use, copy, modify, and/or distribute", "ISC"),
    ]:
        if needle in t:
            return name
    return "see text"


def go_components(gooses):
    mods = {}
    for goos in gooses:
        packages = ["./..."]
        out = run(["go", "list", "-deps", "-f",
                   "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}", *packages],
                  env={"GOOS": goos, "GOFLAGS": "-mod=mod", "GOWORK": "off"})
        for line in out.splitlines():
            if line.strip():
                path, version, directory = line.split("\t")
                mods[path] = (version, directory)
    comps = []
    for path in sorted(mods):
        version, directory = mods[path]
        found = texts(directory)
        comps.append((path, version, guess(found) if found else "UNKNOWN", found))
    return comps


def npm_components():
    app = os.path.join(ROOT, "app")
    with open(os.path.join(app, "package-lock.json")) as f:
        lock = json.load(f)
    comps = []
    for key, entry in sorted(lock["packages"].items()):
        if not key.startswith("node_modules/") or entry.get("dev") or entry.get("devOptional"):
            continue
        name = key.split("node_modules/")[-1]
        directory = os.path.join(app, key)
        if not os.path.isdir(directory):
            sys.exit(f"{key} is not installed: run `just deps` in app")
        with open(os.path.join(directory, "package.json")) as f:
            installed = json.load(f).get("version")
        if installed != entry.get("version"):
            sys.exit(f"{key} is {installed}, the lock file has {entry.get('version')}: run `just deps` in app")
        comps.append((name, entry.get("version", ""), entry.get("license", "UNKNOWN"), texts(directory)))
    return comps


def rust_components(targets):
    crates = {}
    manifest = os.path.join(ROOT, "app", "src-tauri")
    for target in targets:
        meta = json.loads(run(["cargo", "metadata", "--format-version", "1", "--locked",
                               "--filter-platform", target], cwd=manifest))
        packages = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        seen, todo = set(), [meta["resolve"]["root"]]
        while todo:
            pid = todo.pop()
            if pid in seen:
                continue
            seen.add(pid)
            for dep in nodes[pid]["deps"]:
                # Normal dependencies only: build and dev dependencies are
                # not in the shipped binary.
                if any(k["kind"] is None for k in dep["dep_kinds"]):
                    todo.append(dep["pkg"])
        seen.discard(meta["resolve"]["root"])
        for pid in seen:
            p = packages[pid]
            if p["source"] is None:
                continue  # a path dependency: our own code
            crates[(p["name"], p["version"])] = (p.get("license") or "UNKNOWN", os.path.dirname(p["manifest_path"]))
    return [(name, version, lic, texts(directory))
            for (name, version), (lic, directory) in sorted(crates.items())]


def render(sections):
    lines = [
        "Third-party licenses",
        "====================",
        "",
        "The Greywatch installers contain code from the components below.",
        "Part 1 lists each component with its license. Part 2 has the license",
        "texts; a text that many components share is there one time.",
        "",
        "Generated by scripts/third-party-licenses.py. Do not edit.",
        "",
        "Part 1: components",
        "------------------",
    ]
    by_text = {}   # sha -> (text, [component labels])
    missing = []
    for title, comps in sections:
        lines += ["", f"{title} ({len(comps)})", ""]
        for name, version, lic, found in comps:
            label = f"{name} {version}".strip()
            lines.append(f"  {label}  [{lic}]")
            if not found:
                missing.append(f"{title}: {label} [{lic}]")
            for _, text in found:
                sha = hashlib.sha256(text.encode()).hexdigest()
                by_text.setdefault(sha, (text, []))[1].append(label)
    lines += ["", "Part 2: license texts", "---------------------"]
    for sha in sorted(by_text, key=lambda s: (by_text[s][1][0].lower(), s)):
        text, labels = by_text[sha]
        lines += ["", "=" * 78, "Applies to: " + ", ".join(sorted(set(labels))), "=" * 78, "", text.rstrip("\n")]
    return "\n".join(lines) + "\n", missing


def sections(gooses, targets):
    return [
        ("Go modules (daemons, services, greywatch-ai)", go_components(gooses)),
        ("Rust crates (desktop app)", rust_components(targets)),
        ("npm packages (desktop app)", npm_components()),
    ]


def main():
    check = "--check" in sys.argv[1:]
    outputs = [(OUT, sections(GOOSES, RUST_TARGETS))]
    for out, parts in outputs:
        body, missing = render(parts)
        name = os.path.basename(out)
        for m in missing:
            print(f"{name}: no license file found:", m, file=sys.stderr)
        if check:
            with open(out) as f:
                if f.read() != body:
                    sys.exit(f"{name} is out of date: run scripts/third-party-licenses.py")
            continue
        with open(out, "w") as f:
            f.write(body)
        print(f"wrote {out} ({len(body) // 1024} KiB)")


if __name__ == "__main__":
    main()
