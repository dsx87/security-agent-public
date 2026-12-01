#!/bin/bash
# Usage: sudo Scripts/vm/m1-check.sh --yes
# M1 end-to-end check, run inside the VM. Prints PASS/FAIL per check; exits 1 on any FAIL.
set -u

PREFIX="com.igorpivnyk.SecurityAgent"
DAEMON="system/$PREFIX.daemon"
FILTER_ID="$PREFIX.filter"

if [[ $EUID -ne 0 ]]; then
    echo "error: run as root: sudo $0 --yes" >&2
    exit 1
fi

if [[ $# -ne 1 || "$1" != "--yes" ]]; then
    cat >&2 <<EOF
Before running, import these policies with the SecurityAgent menu "Import Policy…":
  Examples/policies/block-curl-1.1.1.1.json
  Examples/policies/block-example-com.json
  Examples/policies/ask-default-block.json
Then run: sudo $0 --yes
EOF
    exit 64
fi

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

daemon_disabled=0
restore_daemon() {
    if [[ $daemon_disabled -eq 1 ]]; then
        launchctl enable "$DAEMON"
        launchctl kickstart "$DAEMON"
        daemon_disabled=0
    fi
}
trap restore_daemon EXIT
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

check_daemon_still_down() {
    if daemon_stopped; then
        pass "$1: daemon still down"
    else
        fail "$1: launchd restarted the daemon despite disable"
    fi
}

echo "== 1. CIDR rule blocks curl"
check_cidr_block "1"

echo "== 2. Host rule matches nscurl, not IP-only curl"
if nscurl -m 5 -o /dev/null https://example.com 2>&1 | grep -q "Load failed"; then
    pass "2: nscurl to example.com blocked"
else
    fail "2: nscurl to example.com succeeded"
fi
if curl -m 5 -s -o /dev/null https://example.com; then
    pass "2: curl to example.com succeeds"
else
    fail "2: curl to example.com failed"
fi

echo "== 3. Ask rule applies its default (block) immediately"
curl -m 5 -s -o /dev/null https://1.0.0.1
rc=$?
case $rc in
    0) fail "3: curl to 1.0.0.1 succeeded" ;;
    28) fail "3: curl to 1.0.0.1 timed out instead of failing immediately" ;;
    *) pass "3: curl to 1.0.0.1 blocked (curl exit $rc)" ;;
esac

echo "== 4. Daemon down: blocking continues"
daemon_disabled=1
launchctl disable "$DAEMON"
launchctl kill SIGKILL "$DAEMON"
if wait_until 10 daemon_stopped; then
    pass "4: daemon stopped"
else
    fail "4: daemon still running 10 s after SIGKILL"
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

echo "== 6. Restore the daemon"
restore_daemon
if wait_until 30 daemon_running; then
    pass "6: daemon running"
else
    fail "6: daemon not running within 30 s of kickstart"
fi
if filter_enabled; then
    pass "6: filter extension activated and enabled"
else
    fail "6: systemextensionsctl does not list the filter extension as [activated enabled]"
fi
echo "MANUAL: open SecurityAgent > Protection Status and confirm all green within 30 s."

echo
if [[ $failures -eq 0 ]]; then
    echo "All checks passed."
    exit 0
fi
echo "$failures check(s) failed."
exit 1
