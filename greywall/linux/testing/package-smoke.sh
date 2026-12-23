#!/usr/bin/env bash
# Exercise real package scripts in a disposable container. Systemd boot/crash
# behavior is tested separately by package-lifecycle.sh in a disposable VM.
set -euo pipefail
cd "$(dirname "$0")/../.."
arch=$(docker info --format '{{.Architecture}}')
case "$arch" in aarch64|arm64) arch=arm64 ;; x86_64|amd64) arch=amd64 ;; *) exit 2 ;; esac
scratch=$(mktemp -d)
image="greywatch-package-$(basename "$scratch" | tr '[:upper:].' '[:lower:]-')"
trap 'rm -rf "$scratch"; docker image rm "$image" >/dev/null 2>&1 || true' EXIT
if [[ ${1:-} == --release-dir ]]; then
    release_dir=$(realpath "${2:?release directory required}")
    (cd "$release_dir" && sha256sum -c SHA256SUMS)
    while read -r digest name; do
        case "$name" in *_"$arch".deb) cp "$release_dir/$name" "$scratch/" ;; esac
    done < "$release_dir/SHA256SUMS"
    cat > "$scratch/Dockerfile" <<'DOCKER'
FROM ubuntu@sha256:4fbb8e6a8395de5a7550b33509421a2bafbc0aab6c06ba2cef9ebffbc7092d90
COPY *.deb /packages/
COPY test.sh /test.sh
RUN apt-get update
CMD ["/bin/bash", "/test.sh"]
DOCKER
    cat > "$scratch/test.sh" <<'TEST'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get install -y --no-install-recommends /packages/*.deb
/usr/bin/greywatchd --version
/usr/bin/greywatchctl --help
printf 'file of an earlier package' > /etc/greywatch/enroll.json
printf 'administrator data' > /etc/greywatch/keep-me
apt-get remove -y greywatch-server
test -f /var/lib/greywatch/.package-removed
apt-get install -y --no-install-recommends /packages/*.deb
apt-get purge -y greywatch-server
test ! -e /var/lib/greywatch
test ! -e /etc/greywatch/enroll.json
test -f /etc/greywatch/keep-me
TEST
    docker build -t "$image" "$scratch"
    docker run --rm --cap-add NET_ADMIN "$image"
    (cd "$release_dir" && sha256sum -c SHA256SUMS)
    exit 0
fi
for version in 0.0.1 0.0.2; do
    VERSION=$version ARCHES=$arch linux/packaging/build.sh
    cp linux/out/greywatch-server*_${version}_${arch}.deb "$scratch/"
done
cat > "$scratch/Dockerfile" <<'DOCKER'
FROM ubuntu@sha256:4fbb8e6a8395de5a7550b33509421a2bafbc0aab6c06ba2cef9ebffbc7092d90
COPY *.deb /packages/
RUN apt-get update
CMD ["/bin/bash", "/test.sh"]
DOCKER
cat > "$scratch/test.sh" <<'TEST'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get install -y --no-install-recommends /packages/*_0.0.1_*.deb
/usr/bin/greywatchd --version | grep '0.0.1'
printf preserved > /var/lib/greywatch/package-test
apt-get install -y --no-install-recommends /packages/*_0.0.2_*.deb
/usr/bin/greywatchd --version | grep '0.0.2'
test "$(cat /var/lib/greywatch/package-test)" = preserved
apt-get purge -y greywatch-server
test ! -e /var/lib/greywatch
test ! -e /usr/bin/greywatchd
TEST
cat >> "$scratch/Dockerfile" <<'DOCKER'
COPY test.sh /test.sh
DOCKER
docker build -t "$image" "$scratch"
docker run --rm --cap-add NET_ADMIN "$image"
