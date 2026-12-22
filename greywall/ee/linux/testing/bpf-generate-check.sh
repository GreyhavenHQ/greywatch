#!/usr/bin/env bash
# Regenerate the checked-in BPF objects and Go bindings with the pinned test
# image and fail if they differ from the committed files.
set -euo pipefail
repo_dir=$(cd "$(dirname "$0")/../../.." && pwd)
# greywall/ is a subtree; go.mod is one level up, so the
# container gets the whole repo and works in /w/greywall.
top=$(git -C "$repo_dir" rev-parse --show-toplevel)
image=${GREYWATCH_TEST_IMAGE:-greywatch-ee-test}
docker build -q -t "$image" "$repo_dir/ee/linux/testing" >/dev/null
# The private greyproxy module is resolved with the caller's git URL rewrite.
container=$(docker create -w /w/greywall -e GOFLAGS=-buildvcs=false -e GOWORK=off \
  -e GOPRIVATE="${GOPRIVATE:-}" -e GIT_CONFIG_COUNT -e GIT_CONFIG_KEY_0 -e GIT_CONFIG_VALUE_0 \
  "$image" go generate ./ee/linux/...)
trap 'docker rm -f "$container" >/dev/null' EXIT
# Copy through the Docker API: the daemon may not share the worker's filesystem.
git -C "$top" ls-files -z | tar -C "$top" --null -T - -cf - | docker cp - "$container:/w"
docker start -a "$container"
out=$(mktemp -d)
trap 'docker rm -f "$container" >/dev/null; rm -rf "$out"' EXIT
docker cp "$container:/w/greywall/ee/linux/internal" "$out"
status=0
while IFS= read -r generated; do
  if ! cmp -s "$repo_dir/ee/linux/internal/$generated" "$out/internal/$generated"; then
    echo "stale generated BPF file: ee/linux/internal/$generated (run: just -f ee/linux/justfile bpf-gen)" >&2
    status=1
  fi
done < <(cd "$out/internal" && find . -name '*_bpfel.go' -o -name '*_bpfel.o' -o -name '*_bpfel_test.go' -o -name '*_bpfel_test.o' | sed 's|^\./||')
exit "$status"
