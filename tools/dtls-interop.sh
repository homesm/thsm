#!/bin/sh
# Interoperability run of thsm-crypto's DTLS (TLS_ECJPAKE_WITH_AES_128_CCM_8) against mbedTLS
# 3.6, client and server both ways, over UDP on loopback inside one container of HomeSM's
# builder image (which has gcc). The mbedTLS library is compiled from a source tree with
# MBEDTLS_KEY_EXCHANGE_ECJPAKE_ENABLED, with a small peer (tools/dtls-interop/mbedtls_peer.c)
# set up as OpenThread sets up mbedTLS; thsm's side is the dtls_interop example. The cases and
# the checks are in tools/dtls-interop/run.sh.
#
# Usage: MBEDTLS_DIR=<mbedTLS 3.6 source tree> sh tools/dtls-interop.sh
#   e.g. MBEDTLS_DIR=../ot-br-posix/third_party/openthread/repo/third_party/mbedtls/repo
# Optional: THSM_TARGET (cargo target volume, as tools/cargo.sh).
set -eu
here=$(cd "$(dirname "$0")/.." && pwd -W 2>/dev/null || pwd)
: "${MBEDTLS_DIR:?set MBEDTLS_DIR to an mbedTLS 3.6 source tree}"
mbedtls=$(cd "$MBEDTLS_DIR" && (pwd -W 2>/dev/null || pwd))
cache="${THSM_TARGET:-thsm-target}"
MSYS_NO_PATHCONV=1 exec docker run --rm --label thsm.ephemeral=1 \
  -v "$here:/src/thsm" \
  -v "$mbedtls:/mbedtls:ro" \
  -v homesm-cargo-registry:/usr/local/cargo/registry \
  -v "$cache:/target" \
  -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}" \
  -e CARGO_TARGET_DIR=/target \
  -e RUSTUP_TOOLCHAIN=1.99.1-x86_64-unknown-linux-gnu \
  -w /src/thsm \
  homesm-build:4 sh tools/dtls-interop/run.sh
