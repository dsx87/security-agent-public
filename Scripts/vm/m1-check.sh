#!/bin/bash
# Usage: sudo Scripts/vm/m1-check.sh --yes --phase pre|post
# M1 end-to-end check, run inside the VM. Prints PASS/FAIL per check; exits 1 on any FAIL.
# pre: checks 1-5. It boots the daemon out, and only a reboot brings it back.
# post: run after that reboot; checks that the daemon, the filter and the CIDR block are back.
# Scripts/vm/m1-run.sh runs both phases and the reboot from the host.
set -u

PREFIX="com.igorpivnyk.SecurityAgent"
DAEMON="system/$PREFIX.daemon"
FILTER_ID="$PREFIX.filter"

if [[ $EUID -ne 0 ]]; then
    echo "error: run as root: sudo $0 --yes --phase pre|post" >&2
    exit 1
fi

if [[ $# -ne 3 || "$1" != "--yes" || "$2" != "--phase" || ! "$3" =~ ^(pre|post)$ ]]; then
    cat >&2 <<EOF
Before running, import these policies with the SecurityAgent menu "Import Policy…":
  Examples/policies/block-curl-1.1.1.1.json
  Examples/policies/block-example-com.json
  Examples/policies/ask-default-block.json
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
    echo "== 6. After the reboot: daemon and filter are back, blocking works"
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
    check_cidr_block "6"
    echo "MANUAL: open SecurityAgent > Protection Status and confirm all green within 30 s."
    finish
fi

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
