# OpenThread's simulation nodes for thsm's interop tests: ot-rcp (the radio thsm drives with
# `spawn://`) and ot-cli-ftd / ot-cli-mtd (stock OpenThread devices). All simulated nodes of a
# test run in one container: their radios meet over UDP on localhost. `ot-cli` is OpenThread's
# posix CLI for a real RCP (reached through socat, e.g. a hub's radio served by ser2net).
FROM debian:bookworm
ARG OT_COMMIT=c34311ff50ecf9f53c386fcbc5fd961777f50a63
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      ca-certificates git cmake ninja-build g++ python3 expect iproute2 procps \
    && rm -rf /var/lib/apt/lists/*
RUN git clone -q https://github.com/openthread/openthread /src/ot && cd /src/ot && git checkout -q $OT_COMMIT && git submodule update -q --init --recursive --depth 1
RUN cd /src/ot && if ! OT_CMAKE_NINJA_TARGET="ot-rcp ot-cli-ftd ot-cli-mtd" ./script/cmake-build simulation       -DOT_COVERAGE=OFF -DOT_COMPILE_WARNING_AS_ERROR=OFF >/tmp/build.log 2>&1; then tail -60 /tmp/build.log; exit 1; fi;     mkdir -p /ot && cp build/simulation/examples/apps/ncp/ot-rcp build/simulation/examples/apps/cli/ot-cli-ftd       build/simulation/examples/apps/cli/ot-cli-mtd /ot/ && rm -rf /src/ot/build
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends socat     && rm -rf /var/lib/apt/lists/*
RUN cd /src/ot && if ! OT_CMAKE_NINJA_TARGET="ot-cli" ./script/cmake-build posix       -DOT_COVERAGE=OFF -DOT_COMPILE_WARNING_AS_ERROR=OFF >/tmp/build.log 2>&1; then tail -60 /tmp/build.log; exit 1; fi;     cp build/posix/src/posix/ot-cli /ot/ && rm -rf /src/ot/build
ENV PATH=/ot:$PATH
