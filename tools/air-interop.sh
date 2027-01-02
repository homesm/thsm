#!/bin/sh
# thsm against a stock OpenThread node over the air (tools/sim/air.py): thsm runs at THSM_API with
# its radio; OpenThread's posix CLI drives a second RCP reached over TCP at RCP_TCP (for example
# the hub's other radio served by ser2net). Needs the image from tools/otsim/Dockerfile.
set -u
here=$(cd "$(dirname "$0")" && pwd)
export MSYS_NO_PATHCONV=1
docker rm -f thsm-air >/dev/null 2>&1
docker run --rm --name thsm-air --label thsm.ephemeral=1 --cap-add NET_ADMIN --device /dev/net/tun \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  -e THSM_API="${THSM_API:?set it to the address of thsm, such as http://192.168.1.20:8091}" -e THSM_NETWORK="${THSM_NETWORK:-home}" \
  -e RCP_TCP="${RCP_TCP:?set it to the other radio, such as 192.168.1.20:6639}" -e RCP_BAUD="${RCP_BAUD:-460800}" \
  -e KEEP_NODE="${KEEP_NODE:-}" -e ATTACH="${ATTACH:-}" \
  -v "$here/sim":/sim:ro thsm-otsim:1 python3 -I /sim/air.py
