#!/bin/sh
# HomeSM with thsm as its Thread module, end to end (tools/sim/homesm_e2e.py), in the simulator
# image (tools/otsim/Dockerfile). Needs a static HomeSM (HOMESM_BIN_DIR: a folder with `homesm`,
# e.g. from `HOMESM_TARGET=homesm-target-4 sh packaging/run.sh cargo zigbuild --profile dev-fast
# --target x86_64-unknown-linux-musl -p homesm` in the HomeSM tree, copied out of its volume) and
# thsm's module role built for x86_64-unknown-linux-musl in the thsm-target volume, with the
# feature simulated-radio unless RADIO names a real one. Logs are in
# the container's /work (KEEP=1 keeps it).
set -u
here=$(cd "$(dirname "$0")" && pwd)
target=${THSM_TARGET:-thsm-target}
bindir=${HOMESM_BIN_DIR:?give HOMESM_BIN_DIR, the folder holding a static homesm}
export MSYS_NO_PATHCONV=1
docker rm -f thsm-homesm >/dev/null 2>&1
# Real radios: RADIO (the network's, e.g. tcp://192.168.1.62:6638), CHANNEL, JOINER_RCP (host:port
# of the joiner's RCP). HOLD keeps HomeSM running that many seconds afterwards; PUBLISH (a host
# port) publishes its web UI on 127.0.0.1.
publish=""
listen=127.0.0.1:18090
if [ -n "${PUBLISH:-}" ]; then
  publish="-p 127.0.0.1:$PUBLISH:18090"
  listen=0.0.0.0:18090
fi
# shellcheck disable=SC2086
docker run -d --name thsm-homesm --label thsm.ephemeral=1 --cap-add NET_ADMIN --cap-add NET_RAW \
  --device /dev/net/tun --sysctl net.ipv6.conf.all.disable_ipv6=0 $publish \
  -v "$target":/t:ro -v "$here/sim":/sim:ro -v "$bindir":/homesm:ro thsm-otsim:1 sleep 7200 >/dev/null || exit 1
docker exec -e HOMESM_LOG="${HOMESM_LOG:-info}" -e LISTEN="$listen" -e RADIO="${RADIO:-}" \
  -e CHANNEL="${CHANNEL:-15}" -e JOINER_RCP="${JOINER_RCP:-}" -e HOLD="${HOLD:-0}" \
  thsm-homesm python3 -I /sim/homesm_e2e.py
code=$?
if [ "$code" != 0 ]; then
  echo "== HomeSM log (last 60 lines)"
  docker exec thsm-homesm tail -60 /work/homesm.log
fi
[ "${KEEP:-0}" = 1 ] || docker rm -f thsm-homesm >/dev/null
exit $code
