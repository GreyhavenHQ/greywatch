#!/usr/bin/env bash
# fs-bench.sh: what Linux file monitoring with the local layer costs.
# Runs three workloads as the calling user, each
# with the monitor off and in the modes of fsbench (cmd/fsbench):
#   raw            only fanotify with the same marks, events dropped
#                  (the kernel's share; not in the default MODES)
#   count          monitor, frames counted only
#   store          monitor + the per-user store (as greywatchd)
# Prints one JSON line per (workload, mode) to $OUT and a summary table.
#
# Run as a user in scope (uid >= 1000) with passwordless sudo:
#   ./fs-bench.sh ./fsbench
# Another fanotify listener (an installed greywatchd) may run; it costs the
# same in every mode.
set -euo pipefail

FSBENCH=$(realpath "${1:-./fsbench}")
REPS=${REPS:-3}
MODES=${MODES:-"off count store"}
WORKLOADS=${WORKLOADS:-"untar spawn edit"}
WORK=${WORK:-$HOME/.fsbench-work}
SRC=${SRC:-/usr/lib/python3}
TARBALL=${TARBALL:-/tmp/fsbench-src.tar}
OUT=${OUT:-fs-bench-$(date +%Y%m%d-%H%M%S).jsonl}

[ "$(id -u)" -ge 1000 ] || { echo "run as a user in scope (uid >= 1000)" >&2; exit 1; }
sudo -n true || { echo "needs passwordless sudo" >&2; exit 1; }
[ -x "$FSBENCH" ] || { echo "no fsbench binary at $FSBENCH" >&2; exit 1; }
mkdir -p "$WORK"
[ -f "$TARBALL" ] || tar -cf "$TARBALL" -C "$(dirname "$SRC")" "$(basename "$SRC")"
FILES=$(tar -tf "$TARBALL" | wc -l)

# Workloads. Each cleans up after itself; deletes are part of the cost.
w_untar() { mkdir -p "$WORK/u"; tar -xf "$TARBALL" -C "$WORK/u"; rm -rf "$WORK/u"; }
w_spawn() {
  mkdir -p "$WORK/s"
  seq 3000 | xargs -P8 -I{} sh -c 'echo {} > "$0/f{}"' "$WORK/s"
  rm -rf "$WORK/s"
}
w_edit() {
  python3 - "$WORK/e" <<'PY'
import os, sys
d = sys.argv[1]
os.makedirs(d, exist_ok=True)
for i in range(5000):  # an editor's save: write a temp file, rename it over
    p = os.path.join(d, f"doc{i % 50}.txt")
    with open(p + ".tmp", "w") as f:
        f.write("x" * 512)
    os.replace(p + ".tmp", p)
PY
  rm -rf "$WORK/e"
}

now_ms() { date +%s%3N; }

start_bench() {
  local args=()
  case $1 in
    raw) args=(-raw) ;;
    count) args=(-store=false) ;;
  esac
  [ -z "${PROFILE_DIR:-}" ] || args+=(-cpuprofile "$PROFILE_DIR/$wl-$1.pprof")
  sudo -n "$FSBENCH" "${args[@]}" >/tmp/fsbench.out 2>/tmp/fsbench.err &
  BENCH_PID=$!
  for _ in $(seq 100); do
    grep -q "fsbench: ready" /tmp/fsbench.err 2>/dev/null && return 0
    kill -0 "$BENCH_PID" 2>/dev/null || break
    sleep 0.1
  done
  echo "fsbench did not start:" >&2; cat /tmp/fsbench.err >&2; exit 1
}

stop_bench() {
  sleep 1 # let the last events arrive
  sudo -n pkill -INT -x fsbench
  wait "$BENCH_PID" || true
}

echo "workloads: $WORKLOADS (untar: $FILES entries); modes: $MODES; $REPS reps; results: $OUT" >&2
for wl in $WORKLOADS; do
  for mode in $MODES; do
    [ "$mode" = off ] || start_bench "$mode"
    ms=()
    for _ in $(seq "$REPS"); do
      sync
      sudo -n sh -c 'echo 3 > /proc/sys/vm/drop_caches'
      t0=$(now_ms)
      "w_$wl"
      sync
      ms+=($(($(now_ms) - t0)))
    done
    stats=null
    if [ "$mode" != off ]; then
      stop_bench
      stats=$(cat /tmp/fsbench.out)
    fi
    printf '{"workload":"%s","mode":"%s","reps":%d,"ms":[%s],"bench":%s}\n' \
      "$wl" "$mode" "$REPS" "$(IFS=,; echo "${ms[*]}")" "$stats" | tee -a "$OUT" >&2
  done
done

python3 - "$OUT" <<'PY'
import json, statistics, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
base = {r["workload"]: statistics.median(r["ms"]) for r in rows if r["mode"] == "off"}
print(f'{"workload":8} {"mode":14} {"median ms":>9} {"overhead":>8} {"cpu ms/rep":>10} {"frames/rep":>10} {"store KB/rep":>12} {"overflow":>8} {"dropped":>7} {"rss MB":>6}')
for r in rows:
    med = statistics.median(r["ms"])
    b = r["bench"] or {}
    n = r["reps"]
    over = f'{(med / base[r["workload"]] - 1) * 100:+.0f}%' if r["workload"] in base else "-"
    cpu = (b.get("cpu_user_ms", 0) + b.get("cpu_sys_ms", 0)) / n if b else 0
    fs = b.get("fs", {})
    w = b.get("writer", {})
    print(f'{r["workload"]:8} {r["mode"]:14} {med:9.0f} {over:>8} {cpu:10.0f} {b.get("local_frames", 0) / n:10.0f} '
          f'{b.get("store_bytes", 0) / n / 1024:12.0f} {fs.get("overflow", 0):8} {w.get("dropped", 0):7} {b.get("max_rss_kb", 0) / 1024:6.0f}')
PY
