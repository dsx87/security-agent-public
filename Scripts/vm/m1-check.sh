#!/bin/bash
# Usage: sudo Scripts/vm/m1-check.sh --yes --phase pre|post
# M1 + M2A end-to-end check, run inside the VM. Prints PASS/FAIL per check; exits 1 on any FAIL.
# pre: checks 1-3, 7, 8, then 4-5. Check 4 boots the daemon out, and only a reboot brings it back.
# post: run after that reboot; checks that the daemon, the filter, the CIDR block and the pre phase's
# history rows are back.
# Scripts/vm/m1-run.sh runs both phases and the reboot from the host.
set -u

PREFIX="com.igorpivnyk.SecurityAgent"
DAEMON="system/$PREFIX.daemon"
FILTER_ID="$PREFIX.filter"
HISTORY_DB="/Library/Application Support/$PREFIX/history.sqlite"
# Survives the reboot (the guest's /tmp does not), so the post phase reads the pre phase's start time.
START_FILE="$(cd "$(dirname "$0")" && pwd)/start"

if [[ $EUID -ne 0 ]]; then
    echo "error: run as root: sudo $0 --yes --phase pre|post" >&2
    exit 1
fi

if [[ $# -ne 3 || "$1" != "--yes" || "$2" != "--phase" || ! "$3" =~ ^(pre|post)$ ]]; then
    cat >&2 <<EOF
Before running, import these policies in the SecurityAgent "Policies…" window ("Import…"):
  Examples/policies/block-curl-1.1.1.1.json
  Examples/policies/block-example-com.json
  Examples/policies/ask-default-block.json
  Examples/policies/sni-block-openssl.json
Then run: sudo $0 --yes --phase pre, reboot, and run: sudo $0 --yes --phase post
Or run Scripts/vm/m1-run.sh on the host: it seeds these policies and runs both phases and the reboot.
EOF
    exit 64
fi
PHASE=$3

failures=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

# Only the top-level line, one tab deep; nested sections print their own "state = ..." lines.
daemon_running() { launchctl print "$DAEMON" 2>/dev/null | grep -qx $'\tstate = running'; }
daemon_stopped() { ! daemon_running; }
filter_pid() { pgrep -f "MacOS/$FILTER_ID\$" | head -n 1; }
filter_enabled() { systemextensionsctl list 2>/dev/null | grep -F "$FILTER_ID" | grep -Fq '[activated enabled]'; }
filter_restarted() {
    local pid
    # The system may relaunch the filter only when a new flow arrives.
    curl -m 2 -s -o /dev/null https://8.8.8.8 || true
    pid="$(filter_pid)"
    [[ -n "$pid" && "$pid" != "$1" ]] && filter_enabled
}

# wait_until <seconds> <command...>: polls once a second.
wait_until() {
    local limit=$1 i=0
    shift
    until "$@"; do
        i=$((i + 1))
        if [[ $i -ge $limit ]]; then return 1; fi
        sleep 1
    done
}

trap 'exit 130' INT TERM

check_cidr_block() {
    local context=$1
    if curl -m 5 -sk -o /dev/null https://8.8.8.8; then
        pass "$context: control curl to 8.8.8.8 succeeds"
    else
        fail "$context: control curl to 8.8.8.8 failed (network down?)"
    fi
    if curl -m 5 -s -o /dev/null https://1.1.1.1; then
        fail "$context: curl to 1.1.1.1 succeeded"
    else
        pass "$context: curl to 1.1.1.1 blocked"
    fi
}

# check_ask_wait <label> <expected exit code, or "nonzero"> <command...>
check_ask_wait() {
    local label=$1 expected=$2 start rc elapsed
    shift 2
    start=$SECONDS
    "$@" > /dev/null 2>&1
    rc=$?
    elapsed=$((SECONDS - start))
    if [[ $rc -eq 0 ]]; then
        fail "$label succeeded after $elapsed s"
    elif [[ $expected != nonzero && $rc -ne $expected ]]; then
        fail "$label failed with exit $rc after $elapsed s, expected exit $expected"
    elif [[ $elapsed -lt 4 || $elapsed -ge 15 ]]; then
        fail "$label failed after $elapsed s (exit $rc), expected 4-14 s"
    else
        pass "$label blocked after $elapsed s (exit $rc)"
    fi
}

# sni_handshake <servername>: prints openssl's output for a TLS handshake with 8.8.8.8:443.
# The exit code is not used: CONNECTED and "Verify return code" appear whether the flow is dropped or not.
sni_handshake() {
    local out output pid
    out="$(mktemp)"
    /usr/bin/openssl s_client -connect 8.8.8.8:443 -servername "$1" < /dev/null > "$out" 2>&1 &
    pid=$!
    wait_until 15 process_gone "$pid"
    kill "$pid" 2> /dev/null
    wait "$pid" 2> /dev/null
    output="$(<"$out")"
    rm -f "$out"
    # A reader like grep -q may close the pipe early, so print only after the temp file is gone.
    printf '%s\n' "$output"
}
process_gone() { ! kill -0 "$1" 2> /dev/null; }

history_has_rows() {
    local n
    n="$(/usr/bin/sqlite3 "$HISTORY_DB" "$1" 2> /dev/null)"
    [[ $n =~ ^[0-9]+$ && $n -gt 0 ]]
}

# check_history_rows <context> <start> <label> <count query>
check_history_rows() {
    # Bucket deltas reach the daemon with the filter's 1 s drain.
    if wait_until 5 history_has_rows "$4"; then
        pass "$1: history has $3"
    else
        fail "$1: history has no $3 since $2"
    fi
}

# check_history <context> <start>: rows recorded since <start> (Unix seconds) by checks 1 and 3.
check_history() {
    local context=$1 start=$2
    check_history_rows "$context" "$start" "blocked decision for block-1.1.1.1" \
        "SELECT count(*) FROM decisions WHERE kind='blocked' AND rule_id='block-1.1.1.1' AND at >= $start"
    check_history_rows "$context" "$start" "askTimedOutBlocked decision for ask-1.0.0.1" \
        "SELECT count(*) FROM decisions WHERE kind='askTimedOutBlocked' AND rule_id='ask-1.0.0.1' AND at >= $start"
    check_history_rows "$context" "$start" "flow_buckets rows" \
        "SELECT count(*) FROM flow_buckets WHERE minute >= $((start / 60))"
}

check_daemon_still_down() {
    if daemon_stopped; then
        pass "$1: daemon still down"
    else
        fail "$1: launchd restarted the daemon after bootout"
    fi
}

finish() {
    echo
    if [[ $failures -eq 0 ]]; then
        echo "All $PHASE checks passed."
        exit 0
    fi
    echo "$failures check(s) failed."
    exit 1
}

if [[ $PHASE == post ]]; then
    echo "== 6. After the reboot: daemon and filter are back, history survived, blocking works"
    if wait_until 30 daemon_running; then
        pass "6: daemon running"
    else
        fail "6: daemon not running within 30 s"
    fi
    if filter_enabled; then
        pass "6: filter extension activated and enabled"
    else
        fail "6: systemextensionsctl does not list the filter extension as [activated enabled]"
    fi
    # Before check_cidr_block, whose curl to 1.1.1.1 would add fresh rows.
    if [[ -r $START_FILE ]] && start="$(<"$START_FILE")" && [[ $start =~ ^[0-9]+$ ]]; then
        check_history "6" "$start"
    else
        fail "6: no pre phase start time in $START_FILE"
    fi
    check_cidr_block "6"
    echo "MANUAL: open SecurityAgent > Protection Status and confirm all green within 30 s."
    finish
fi

start=$(date +%s)
echo "$start" > "$START_FILE"

echo "== 1. CIDR rule blocks curl"
check_cidr_block "1"

# The filter gets a flow's hostname from the system resolver, curl's flows too, so a host rule blocks
# curl as well. A connection without its own lookup is still labelled once any app resolved the name.
echo "== 2. Host rule blocks resolved names"
if nscurl -m 5 -o /dev/null https://example.com 2>&1 | grep -q "Load failed"; then
    pass "2: nscurl to example.com blocked"
else
    fail "2: nscurl to example.com succeeded"
fi
if curl -m 5 -s -o /dev/null https://example.com; then
    fail "2: curl to example.com succeeded"
else
    pass "2: curl to example.com blocked"
fi

# Root gets no prompt, so each flow waits for the 5 s timeout and takes the default, block.
# curl peeks for the SNI (the example.com host rule applies to it) and is paused in the data phase; a drop there
# ends the TLS handshake with curl exit 35. nc has no host rule and is paused as a new flow.
echo "== 3. Ask rule waits for its timeout, then applies its default (block)"
check_ask_wait "3a: curl to 1.0.0.1 (data-phase pause)" 35 curl -m 20 -s -o /dev/null https://1.0.0.1
check_ask_wait "3b: nc to 1.0.0.1:443 (new-flow pause)" nonzero nc -z -w 20 1.0.0.1 443

# The name is never resolved on the guest, so the flow carries no sni-check.example hostname and only its
# SNI can match. Precondition: the guest runs no browser or DoH client that resolves dns.google; otherwise every
# flow to 8.8.8.8 is labelled dns.google and never peeked, so the sni-check.example flow passes and check 7 fails.
echo "== 7. Host rule blocks by TLS SNI"
if sni_handshake dns.google | grep -q "Server certificate"; then
    pass "7: control openssl handshake with SNI dns.google succeeds"
else
    fail "7: control openssl handshake with SNI dns.google failed (network down?)"
fi
if sni_handshake sni-check.example | grep -q "Server certificate"; then
    fail "7: openssl handshake with SNI sni-check.example succeeded"
else
    pass "7: openssl handshake with SNI sni-check.example blocked"
fi

echo "== 8. History records the decisions and flows since the pre phase started"
check_history "8" "$start"

echo "== 4. Daemon down: blocking continues"
# launchd respawns an SMAppService daemon despite `launchctl disable`; bootout keeps it down until a reboot.
launchctl bootout "$DAEMON"
if wait_until 10 daemon_stopped; then
    pass "4: daemon stopped"
else
    fail "4: daemon still running 10 s after bootout"
fi
check_cidr_block "4"
check_daemon_still_down "4"

echo "== 5. Extension restart with the daemon down: blocking continues from the disk snapshot"
old_pid="$(filter_pid)"
if [[ -z "$old_pid" ]]; then
    fail "5: filter extension process not found"
else
    kill -9 "$old_pid"
    if wait_until 30 filter_restarted "$old_pid"; then
        pass "5: filter extension restarted (pid $old_pid -> $(filter_pid))"
    else
        fail "5: filter extension not running again within 30 polls (~90 s) of killing pid $old_pid"
    fi
fi
check_cidr_block "5"
check_daemon_still_down "5"

echo "Reboot the VM, then run: sudo $0 --yes --phase post"
finish
