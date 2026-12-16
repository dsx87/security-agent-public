#!/bin/bash
# Usage: Scripts/vm/m1-run.sh [--vm NAME]
# Run on the host. Seeds the M1 + M2A example policies into a running Tart VM with the app installed, runs
# m1-check.sh --phase pre, reboots the VM, runs --phase post and prints both results. Exits 1 if a phase failed.
set -euo pipefail

VM=sa-dev

usage() { echo "usage: $0 [--vm NAME]" >&2; exit 64; }

while [[ $# -gt 0 ]]; do
    case $1 in
        --vm) [[ $# -ge 2 ]] || usage; VM=$2; shift 2 ;;
        *) usage ;;
    esac
done

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DAEMON="system/com.igorpivnyk.SecurityAgent.daemon"
# Tart VMs are reset and re-leased, so host keys change under the same IP. The check kills the filter,
# which drops filtered connections, so a dead session must fail fast instead of hanging.
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=2
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

# `tart ip` returns the last DHCP lease even for a stopped VM.
state="$(tart list | awk -v vm="$VM" '$1 == "local" && $2 == vm { print $NF }')"
if [[ "$state" != "running" ]]; then
    echo "error: VM '$VM' is not running (state: ${state:-not found}); start it with: tart run $VM" >&2
    exit 1
fi
ip="$(tart ip "$VM")"
guest="admin@$ip"

g() { ssh -n "${SSH_OPTS[@]}" "$guest" "$@"; }
daemon_running() { g "sudo launchctl print $DAEMON 2>/dev/null | grep -q '^[[:space:]]state = running\$'"; }
# Right after boot the guest network lags the filter by a few seconds.
network_up() { g "curl -m 5 -s -o /dev/null https://8.8.8.8"; }
# The filter process starts seconds before the system attaches the filter; flows in between pass.
filter_started() { g "/usr/bin/log show --last boot --style compact --predicate 'subsystem == \"com.igorpivnyk.SecurityAgent\" AND eventMessage == \"content filter started\"' | grep -q 'content filter started'"; }
ssh_up() { g true; }
ssh_down() { ! ssh_up; }
phase_done() { g "test -f m1/$1.rc"; }

# wait_for <seconds> <description> <command...>: polls every 2 s; failed ssh connections count as "not yet".
wait_for() {
    local limit=$1 what=$2 start=$SECONDS
    shift 2
    until "$@" 2> /dev/null; do
        if ((SECONDS - start >= limit)); then
            echo "error: timed out after $limit s waiting for: $what" >&2
            return 1
        fi
        sleep 2
    done
}

# The guest's /tmp is emptied on reboot; m1-check.sh must survive it for the post phase.
# Start from an empty folder: every *.json in it is seeded as a policy.
echo "== Copy policies and m1-check.sh to $VM ($ip)"
g "rm -rf m1 && mkdir m1"
scp "${SSH_OPTS[@]}" -q "$ROOT"/Examples/policies/*.json "$ROOT/Scripts/vm/m1-check.sh" "$guest:m1/"

echo "== Seed the policy store"
ssh "${SSH_OPTS[@]}" "$guest" /bin/bash -s <<'EOF'
set -euo pipefail
store="/Library/Application Support/com.igorpivnyk.SecurityAgent/policies"
sudo install -d -m 700 -o root -g wheel "$store"
for file in ~/m1/*.json; do
    id="$(plutil -extract id raw "$file" | tr '[:lower:]' '[:upper:]')"
    sudo install -m 600 -o root -g wheel "$file" "$store/$id.json"
    echo "$store/$id.json"
done
EOF

# After an extension upgrade the old version lingers until reboot, and the daemon can't reach the new one; fail
# fast instead of timing out below.
if g "systemextensionsctl list | grep -q 'waiting to uninstall on reboot'"; then
    echo "error: an old filter extension is waiting to uninstall; reboot $VM, then run this again" >&2
    exit 1
fi

echo "== Restart the daemon (it reads the store at start)"
kicked=$(g "date '+%Y-%m-%d %H:%M:%S'")
g "sudo launchctl kickstart -k $DAEMON"
wait_for 30 "daemon running" daemon_running
# Right after an install the extension may still be replacing its old version; decisions made before the daemon
# connects stay in the extension's buffer, and check 5's extension restart drops them, so check 8 would fail.
daemon_linked() { g "/usr/bin/log show --info --start \"$kicked\" --style compact --predicate 'subsystem == \"com.igorpivnyk.SecurityAgent\" AND eventMessage BEGINSWITH \"extension connected\"' | grep -q 'extension connected'"; }
wait_for 120 "daemon connected to the extension" daemon_linked

results=()
failed=0
# run_phase <pre|post>: detached, because killing the filter in check 5 drops this ssh session.
run_phase() {
    local phase=$1 rc
    echo "== m1-check.sh --phase $phase"
    g "rm -f m1/$phase.log m1/$phase.rc; sudo nohup /bin/bash -c '/bin/bash m1/m1-check.sh --yes --phase $phase > m1/$phase.log 2>&1; echo \$? > m1/$phase.rc' > /dev/null 2>&1 < /dev/null &"
    if wait_for 600 "phase $phase to finish" phase_done "$phase"; then
        g "cat m1/$phase.log"
        rc="$(g "cat m1/$phase.rc")"
    else
        rc=timeout
    fi
    results+=("$phase: exit $rc")
    [[ $rc == 0 ]] || failed=1
}

run_phase pre

# The post phase runs even if pre failed: only a reboot brings the booted-out daemon back.
echo "== Reboot $VM"
g 'sudo nohup sh -c "sleep 1; shutdown -r now" > /dev/null 2>&1 < /dev/null &'
wait_for 60 "ssh to go down" ssh_down
wait_for 300 "ssh to come back" ssh_up
wait_for 120 "daemon running" daemon_running
wait_for 120 "content filter started" filter_started
wait_for 120 "guest network up" network_up

run_phase post

echo
echo "== Result"
printf '%s\n' "${results[@]}"
exit $failed
