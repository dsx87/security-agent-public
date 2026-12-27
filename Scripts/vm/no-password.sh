#!/bin/bash
# Usage: Scripts/vm/no-password.sh [--vm NAME]
# Run on the host. Lets every admin prompt that SecurityAgent tests meet pass without a password, by
# setting its authorization rule to "allow" inside a running Tart VM. Refuses a guest that is not a VM.
# The daemon rewrites its own two rules at each start: run this again after an install, a daemon restart
# or a reboot. The macOS rules stay changed, so use a disposable clone, and an untouched VM to test the
# prompts themselves (Cancel, standard user).
set -euo pipefail

VM=sa-dev

usage() { echo "usage: $0 [--vm NAME]" >&2; exit 64; }

while [[ $# -gt 0 ]]; do
    case $1 in
        --vm) [[ $# -ge 2 ]] || usage; VM=$2; shift 2 ;;
        *) usage ;;
    esac
done

# Tart VMs are reset and re-leased, so host keys change under the same IP.
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

# `tart ip` returns the last DHCP lease even for a stopped VM.
state="$(tart list | awk -v vm="$VM" '$1 == "local" && $2 == vm { print $NF }')"
if [[ "$state" != "running" ]]; then
    echo "error: VM '$VM' is not running (state: ${state:-not found}); start it with: tart run $VM" >&2
    exit 1
fi

ssh "${SSH_OPTS[@]}" "admin@$(tart ip "$VM")" /bin/bash -s <<'GUEST'
set -euo pipefail
if [[ "$(sysctl -n kern.hv_vmm_present)" != 1 ]]; then
    echo "error: not a virtual machine; nothing changed" >&2
    exit 1
fi
rights=(
    # Our own: protection changes, All users
    com.igorpivnyk.SecurityAgent.modify-protection
    com.igorpivnyk.SecurityAgent.read-all-activity
    # Network extension: approval and removal
    com.apple.system-extensions.admin
    # Daemon switch in Login Items & Extensions
    com.apple.backgroundtaskmanagement.manage-daemons
    # Full Disk Access switch: the pane asks for all four at once
    system.preferences
    system.preferences.security
    com.apple.DiskManagement.reserveKEK
    system.services.directory.configure
)
for right in "${rights[@]}"; do
    sudo security authorizationdb write "$right" allow 2> /dev/null || true
    rule="$(security authorizationdb read "$right" 2> /dev/null | plutil -extract rule.0 raw - 2> /dev/null || true)"
    if [[ "$rule" != allow ]]; then
        echo "error: could not change $right (rule: ${rule:-none})" >&2
        exit 1
    fi
    echo "allow  $right"
done
# An open System Settings keeps the old answer.
killall "System Settings" 2> /dev/null || true
GUEST
