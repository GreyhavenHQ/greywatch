#!/usr/bin/env bash
# Verify the release-download path on a disposable VM after package lifecycle tests.
set -euo pipefail
[[ ${GREYWATCH_VM_TESTS:-} == 1 && $EUID == 0 ]] || exit 2
repo=$(cd "$(dirname "$0")/../../.." && pwd)
case $(uname -m) in aarch64) arch=arm64 ;; x86_64) arch=amd64 ;; *) exit 2 ;; esac
if command -v apt-get >/dev/null; then format=deb; else format=rpm; fi
scratch=$(mktemp -d)
server=
cleanup() { [[ -z $server ]] || kill "$server" 2>/dev/null || true; rm -rf "$scratch"; }
trap cleanup EXIT
mkdir "$scratch/linux-ee-v0.0.3"
name=greywatch-ee_0.0.3_$arch.$format
cp "$repo/ee/linux/out/$name" "$scratch/linux-ee-v0.0.3/$name"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=127.0.0.1' \
    -addext 'subjectAltName=IP:127.0.0.1' -keyout "$scratch/key.pem" -out "$scratch/cert.pem" >/dev/null 2>&1
python3 - "$scratch" <<'PY' &
import http.server,ssl,sys,os
os.chdir(sys.argv[1])
server=http.server.ThreadingHTTPServer(('127.0.0.1',9444),http.server.SimpleHTTPRequestHandler)
tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain('cert.pem','key.pem')
server.socket=tls.wrap_socket(server.socket,server_side=True);server.serve_forever()
PY
server=$!
export CURL_CA_BUNDLE=$scratch/cert.pem
for _ in $(seq 1 50); do
    if curl -fsS https://127.0.0.1:9444/ >/dev/null 2>&1; then break; fi
    sleep .1
done
# A corrupted release must be rejected before the package manager runs.
printf '%064d  %s\n' 0 "$name" > "$scratch/linux-ee-v0.0.3/SHA256SUMS"
if "$repo/ee/linux/install.sh" --version 0.0.3 --base-url https://127.0.0.1:9444; then
    echo 'Installer accepted an invalid checksum' >&2; exit 1
fi
(cd "$scratch/linux-ee-v0.0.3" && sha256sum "$name" > SHA256SUMS)
"$repo/ee/linux/install.sh" --version 0.0.3 --base-url https://127.0.0.1:9444
if [[ $format == deb ]]; then apt-get purge -y greywatch-ee; else dnf remove -y greywatch-ee; fi
printf 'DOWNLOAD INSTALLER OK\n'
