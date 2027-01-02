#!/bin/sh
# thsm against stock OpenThread, simulated: thsm drives OpenThread's simulated RCP and OpenThread
# CLI nodes join it (tools/sim/interop.py). Needs the image from tools/otsim/Dockerfile
# (`docker build -t thsm-otsim:1 tools/otsim`) and a debug build in the thsm-target volume
# (`sh tools/cargo.sh cargo build --features simulated-radio`). Logs land in the container's /work; the container is removed
# at the end unless KEEP=1.
set -u
here=$(cd "$(dirname "$0")" && pwd)
target=${THSM_TARGET:-thsm-target}
export MSYS_NO_PATHCONV=1
docker rm -f thsm-sim >/dev/null 2>&1
docker run -d --name thsm-sim --label thsm.ephemeral=1 --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.all.forwarding=1 \
  -v "$target":/t:ro -v "$here/sim":/sim:ro thsm-otsim:1 sleep 3600 >/dev/null || exit 1
docker exec -e THSM_LOG="${THSM_LOG:-info}" -e QUICK="${QUICK:-}" thsm-sim python3 -I /sim/interop.py
code=$?
if [ "$code" != 0 ]; then
  echo "== thsm log (last 80 lines)"
  docker exec thsm-sim tail -80 /work/thsm.log
fi
[ "${KEEP:-0}" = 1 ] || docker rm -f thsm-sim >/dev/null
exit $code
