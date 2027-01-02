#!/bin/sh
# Runs inside the builder container (see tools/dtls-interop.sh): builds mbedTLS from /mbedtls
# and the peer, builds thsm's dtls_interop example, and runs the cases. Exits non-zero if
# any case fails.
set -eu
jobs="${CARGO_BUILD_JOBS:-8}"
work=/tmp/dtls-interop
rm -rf "$work"
mkdir -p "$work/obj"

echo "== building thsm's dtls_interop example"
cargo build --quiet -p thsm-crypto --example dtls_interop
thsm="${CARGO_TARGET_DIR:-target}/debug/examples/dtls_interop"

echo "== building mbedTLS $(sed -n 's/^#define MBEDTLS_VERSION_STRING *"\(.*\)"/\1/p' /mbedtls/include/mbedtls/build_info.h) with EC-JPAKE key exchange"
cp -r /mbedtls/include /mbedtls/library "$work/"
cflags="-O2 -DMBEDTLS_KEY_EXCHANGE_ECJPAKE_ENABLED -I$work/include -I$work/library"
ls "$work"/library/*.c | xargs -P "$jobs" -I{} sh -c "gcc $cflags -c {} -o $work/obj/\$(basename {} .c).o"
ar rcs "$work/libmbedtls-all.a" "$work"/obj/*.o
gcc $cflags tools/dtls-interop/mbedtls_peer.c "$work/libmbedtls-all.a" -o "$work/mbedtls_peer"
mbedtls="$work/mbedtls_peer"

port=20000
passed=0
failed=0

# run_case <name> <ok|fail> <server: thsm|mbedtls> <client: thsm|mbedtls> <server password>
#          <client password> <max datagram, 0 = default> <server ems> <client ems>
run_case() {
    name=$1 expect=$2 srv=$3 cli=$4 spw=$5 cpw=$6 mtu=$7 sems=$8 cems=$9
    port=$((port + 1))
    thsm_mtu=$mtu
    [ "$thsm_mtu" = 0 ] && thsm_mtu=1232
    if [ "$srv" = thsm ]; then
        timeout 60 "$thsm" server "127.0.0.1:$port" "$spw" "$thsm_mtu" "$sems" >"$work/server.log" 2>&1 &
    else
        timeout 60 "$mbedtls" server "$port" "$spw" "$mtu" "$sems" >"$work/server.log" 2>&1 &
    fi
    server_pid=$!
    sleep 0.5
    client_rc=0
    if [ "$cli" = thsm ]; then
        timeout 60 "$thsm" client "127.0.0.1:$port" "$cpw" "$thsm_mtu" "$cems" >"$work/client.log" 2>&1 || client_rc=$?
    else
        timeout 60 "$mbedtls" client 127.0.0.1 "$port" "$cpw" "$mtu" "$cems" >"$work/client.log" 2>&1 || client_rc=$?
    fi
    server_rc=0
    wait "$server_pid" || server_rc=$?
    server_kek=$(sed -n 's/^KEK //p' "$work/server.log")
    client_kek=$(sed -n 's/^KEK //p' "$work/client.log")
    ok=no
    if [ "$expect" = ok ]; then
        if [ "$server_rc" = 0 ] && [ "$client_rc" = 0 ] && [ -n "$server_kek" ] && [ "$server_kek" = "$client_kek" ] &&
            grep -q "RECEIVED .*ping from" "$work/server.log" && grep -q "RECEIVED pong from" "$work/client.log"; then
            ok=yes
        fi
    elif [ "$server_rc" != 0 ] && [ "$client_rc" != 0 ] && [ -z "$server_kek" ] && [ -z "$client_kek" ]; then
        ok=yes
    fi
    if [ "$ok" = yes ]; then
        passed=$((passed + 1))
        echo "PASS  $name"
    else
        failed=$((failed + 1))
        echo "FAIL  $name (server exit $server_rc, client exit $client_rc)"
    fi
    sed 's/^/        server| /' "$work/server.log"
    sed 's/^/        client| /' "$work/client.log"
}

echo "== cases"
run_case "mbedTLS server, thsm client" ok mbedtls thsm J01NME J01NME 0 1 1
run_case "thsm server, mbedTLS client" ok thsm mbedtls J01NME J01NME 0 1 1
run_case "mbedTLS server without extended master secret (as OpenThread builds it), thsm client" \
    ok mbedtls thsm J01NME J01NME 0 0 1
run_case "thsm server, mbedTLS client without extended master secret" ok thsm mbedtls J01NME J01NME 0 1 0
run_case "300-byte datagrams (fragmented flights both ways): mbedTLS server, thsm client" \
    ok mbedtls thsm J01NME J01NME 300 1 1
run_case "300-byte datagrams (fragmented flights both ways): thsm server, mbedTLS client" \
    ok thsm mbedtls J01NME J01NME 300 1 1
run_case "16-byte PSKc as the password: thsm server, mbedTLS client" \
    ok thsm mbedtls 0123456789abcdef 0123456789abcdef 0 1 1
run_case "wrong password: mbedTLS server, thsm client" fail mbedtls thsm J01NME J01NMF 0 1 1
run_case "wrong password: thsm server, mbedTLS client" fail thsm mbedtls J01NME J01NMF 0 1 1

echo "== $passed passed, $failed failed"
[ "$failed" = 0 ]
