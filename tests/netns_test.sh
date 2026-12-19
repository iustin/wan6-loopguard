#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Iustin Pop
#
# Real-kernel RTNETLINK integration test for wan6-loopguard.
# Run inside an isolated user+network namespace via:
#   unshare -rn tests/netns_test.sh ./target/release/wan6-loopguard

set -eu

BIN="${1:-./target/release/wan6-loopguard}"
PROTO=201
DAEMON_PID=""
LOG_FILE="$(mktemp)"

cleanup() {
    if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
        kill -TERM "$DAEMON_PID" 2>/dev/null || true
        wait "$DAEMON_PID" 2>/dev/null || true
    fi
    rm -f "$LOG_FILE"
}
trap cleanup EXIT INT TERM

fail() {
    echo "FAIL: $*" >&2
    echo "--- ip -6 route show ---" >&2
    ip -6 route show >&2 || true
    echo "--- daemon log ---" >&2
    cat "$LOG_FILE" >&2 || true
    exit 1
}

wait_for_route() {
    pattern="$1"
    i=0
    while [ "$i" -lt 40 ]; do
        if ip -6 route show proto "$PROTO" | grep -q -- "$pattern"; then
            return 0
        fi
        sleep 0.05
        i=$((i + 1))
    done
    return 1
}

wait_for_no_route() {
    pattern="$1"
    i=0
    while [ "$i" -lt 40 ]; do
        if ! ip -6 route show proto "$PROTO" | grep -q -- "$pattern"; then
            return 0
        fi
        sleep 0.05
        i=$((i + 1))
    done
    return 1
}

start_daemon() {
    : >"$LOG_FILE"
    "$BIN" "$@" >"$LOG_FILE" 2>&1 &
    DAEMON_PID=$!
}

stop_daemon() {
    if [ -n "$DAEMON_PID" ]; then
        kill -TERM "$DAEMON_PID"
        wait "$DAEMON_PID"
        DAEMON_PID=""
    fi
}

# Set up isolated namespace interfaces:
# - wan0: dummy interface (has IFF_NOARP, simulating PPPoE/point-to-point)
# - eth0/eth1: veth pair (normal broadcast Ethernet, no IFF_NOARP/POINTOPOINT)
ip link set lo up
ip link add wan0 type dummy
ip link set wan0 up
ip link add eth0 type veth peer name eth1
ip link set eth0 up
ip link set eth1 up

echo "1. Live guard install + --diagnose"
ip -6 route add 2001:db8:4:9c00::/64 dev wan0 proto kernel metric 256
ip -6 route add default via fe80::1 dev wan0 proto ra metric 1024
start_daemon -i wan0 -t blackhole -m 95 -p "$PROTO"
wait_for_route "blackhole 2001:db8:4:9c00::/64 .*metric 95" || fail "guard route not installed"
"$BIN" --diagnose -i wan0 --color=never | grep -q "PROTECTED" || fail "--diagnose did not report PROTECTED"

echo "2. Self-healing after external guard deletion"
ip -6 route del blackhole 2001:db8:4:9c00::/64 proto "$PROTO" metric 95
wait_for_route "blackhole 2001:db8:4:9c00::/64 .*metric 95" || fail "guard route did not self-heal"

echo "3. Dynamic prefix add and removal (renumbering)"
ip -6 route add 2001:db8:4:9d00::/64 dev wan0 proto ra metric 256
wait_for_route "blackhole 2001:db8:4:9d00::/64 .*metric 95" || fail "second prefix not guarded"
ip -6 route del 2001:db8:4:9c00::/64 dev wan0 proto kernel metric 256
wait_for_no_route "2001:db8:4:9c00::/64" || fail "removed prefix guard not pruned"
wait_for_route "blackhole 2001:db8:4:9d00::/64 .*metric 95" || fail "surviving prefix guard disappeared"

echo "4. SIGTERM preserves guard routes by default"
stop_daemon
ip -6 route show proto "$PROTO" | grep -q "blackhole 2001:db8:4:9d00::/64 .*metric 95" || fail "guard route was removed on default SIGTERM"

echo "5. Hitless restart type switch (blackhole -> unreachable) + --flush-on-exit"
start_daemon -i wan0 -t unreachable -m 95 -p "$PROTO" --flush-on-exit
wait_for_route "unreachable 2001:db8:4:9d00::/64 .*metric 95" || fail "same-metric type switch failed or deleted guard"
stop_daemon
if [ -n "$(ip -6 route show proto "$PROTO")" ]; then
    fail "routes left behind after SIGTERM with --flush-on-exit"
fi

echo "6. Equal RA metric does not clobber kernel/RA route"
ip -6 route add 2001:db8:4:9e00::/64 dev wan0 proto kernel metric 95
start_daemon -i wan0 -t blackhole -m 95 -p "$PROTO"
wait_for_route "blackhole 2001:db8:4:9d00::/64 .*metric 95" || fail "9d00 guard not installed"
sleep 0.2
ip -6 route show dev wan0 | grep -q "2001:db8:4:9e00::/64 proto kernel metric 95" || fail "kernel route at equal metric was clobbered!"
if ip -6 route show proto "$PROTO" | grep -q "2001:db8:4:9e00::/64"; then
    fail "guard installed at equal metric"
fi
stop_daemon
ip -6 route del 2001:db8:4:9e00::/64 dev wan0 proto kernel metric 95

echo "7. Global gateway inside /64 blocks guarding that prefix"
ip -6 route add 2001:db8:4:9f00::/64 dev wan0 proto kernel metric 256
ip -6 route add 2001:db8:beef::/48 via 2001:db8:4:9f00::1 dev wan0 proto ra metric 1024
start_daemon -i wan0 -t blackhole -m 95 -p "$PROTO"
wait_for_route "blackhole 2001:db8:4:9d00::/64 .*metric 95" || fail "9d00 guard missing during gateway test"
sleep 0.2
if ip -6 route show proto "$PROTO" | grep -q "2001:db8:4:9f00::/64"; then
    fail "guarded prefix despite gateway inside /64"
fi
stop_daemon
ip -6 route del 2001:db8:beef::/48 via 2001:db8:4:9f00::1 dev wan0 proto ra metric 1024
ip -6 route del 2001:db8:4:9f00::/64 dev wan0 proto kernel metric 256

echo "8. L=0 off-link dynamic SLAAC address (no on-link /64 route)"
ip -6 addr add 2001:db8:cafe:1::1234/64 dev wan0 valid_lft 3600 preferred_lft 1800 noprefixroute nodad
start_daemon -i wan0 -t blackhole -m 95 -p "$PROTO"
wait_for_route "blackhole 2001:db8:cafe:1::/64 .*metric 95" || fail "L=0 dynamic SLAAC address not guarded"
stop_daemon
ip -6 addr del 2001:db8:cafe:1::1234/64 dev wan0

echo "9. --flush removes only /64 blackhole/unreachable guards"
ip -6 route add blackhole 2001:db8:7:1::/64 proto "$PROTO" metric 95
ip -6 route add 2001:db8:7:2::/64 dev wan0 proto "$PROTO" metric 300
"$BIN" --flush -p "$PROTO"
if ip -6 route show proto "$PROTO" | grep -q "blackhole 2001:db8:7:1::/64"; then
    fail "--flush did not remove blackhole guard"
fi
ip -6 route show proto "$PROTO" | grep -q "2001:db8:7:2::/64 dev wan0" || fail "--flush wrongly deleted unicast route"
ip -6 route del 2001:db8:7:2::/64 dev wan0 proto "$PROTO" metric 300

echo "10. Broadcast Ethernet interface refused without --force"
ip -6 route add 2001:db8:8:1::/64 dev eth0 proto kernel metric 256
start_daemon -i eth0 -t blackhole -m 95 -p "$PROTO"
sleep 0.25
if ip -6 route show proto "$PROTO" | grep -q "2001:db8:8:1::/64"; then
    fail "guarded broadcast Ethernet interface without --force"
fi
stop_daemon

echo "11. SIGUSR1 dumps daemon state without exiting"
start_daemon -i wan0 -t blackhole -m 95 -p "$PROTO"
wait_for_route "blackhole 2001:db8:4:9d00::/64 .*metric 95" || fail "9d00 guard not installed for SIGUSR1 test"
kill -USR1 "$DAEMON_PID"
i=0
while [ "$i" -lt 40 ]; do
    if grep -q "state: active_warnings=none" "$LOG_FILE"; then
        break
    fi
    sleep 0.05
    i=$((i + 1))
done
grep -q "received SIGUSR1; dumping daemon state" "$LOG_FILE" || fail "missing SIGUSR1 header in log"
grep -q "state: link=present .*susceptible=yes" "$LOG_FILE" || fail "missing present susceptible link in SIGUSR1 state"
grep -q "state: guarded_prefixes=2001:db8:4:9d00::/64" "$LOG_FILE" || fail "missing guarded prefix in SIGUSR1 state"
kill -0 "$DAEMON_PID" 2>/dev/null || fail "daemon exited after SIGUSR1"
stop_daemon

echo "ALL 11 NETNS INTEGRATION TESTS PASSED"
