# Source this before `tauri build --target aarch64-unknown-linux-gnu` on an
# amd64 Debian/Ubuntu host prepared by cross-deps-linux-arm64.sh: the linker,
# the C compilers and pkg-config look at the arm64 libraries only.
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
export CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++
export PKG_CONFIG_ALLOW_CROSS=1
export PKG_CONFIG_LIBDIR=/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig
