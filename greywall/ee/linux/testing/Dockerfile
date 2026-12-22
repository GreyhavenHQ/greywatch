# Test image for the Linux EE endpoint: Go plus the runtime tools the
# privileged integration tests exercise (nftables, NSS certutil, curl).
# The BPF toolchain is pinned so checked-in objects regenerate byte for byte.
ARG BASE_IMAGE=golang@sha256:9fdc884aacc3bec89b20ffc69f4bb369c78210e3e4f600387b5128b12c199f81
FROM ${BASE_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends \
      nftables iproute2 curl ca-certificates libnss3-tools procps python3 openssl \
      clang=1:14.0-55.7~deb12u1 clang-14=1:14.0.6-12 llvm=1:14.0-55.7~deb12u1 llvm-14=1:14.0.6-12 \
      libbpf-dev linux-libc-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /w/greywall

COPY entrypoint.sh /usr/local/bin/greywatch-test-entrypoint
ENTRYPOINT ["/bin/sh", "/usr/local/bin/greywatch-test-entrypoint"]
