#!/bin/bash
# Usage: Scripts/vm/install.sh [--vm NAME] [--no-build] [--no-notarize]
# Run on the host. Builds, verifies and notarizes the Debug app, installs it into a running
# Tart VM's /Applications over ssh (admin@<tart ip>, key auth) and opens it there.
set -euo pipefail

VM=sa-dev
BUILD=1
NOTARIZE=1

usage() {
    echo "usage: $0 [--vm NAME] [--no-build] [--no-notarize]" >&2
    exit 64
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --vm) [[ $# -ge 2 ]] || usage; VM=$2; shift 2 ;;
        --no-build) BUILD=0; shift ;;
        --no-notarize) NOTARIZE=0; shift ;;
        *) usage ;;
    esac
done

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
APP="$ROOT/build/Build/Products/Debug/SecurityAgent.app"
# Tart VMs are reset and re-leased, so host keys change under the same IP.
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

# `tart ip` returns the last DHCP lease even for a stopped VM.
state="$(tart list | awk -v vm="$VM" '$1 == "local" && $2 == vm { print $NF }')"
if [[ "$state" != "running" ]]; then
    echo "error: VM '$VM' is not running (state: ${state:-not found}); start it with: tart run $VM" >&2
    exit 1
fi
ip="$(tart ip "$VM")"
guest="admin@$ip"

if [[ $BUILD -eq 1 ]]; then
    echo "== Build"
    (cd "$ROOT" && xcodebuild -project SecurityAgent/SecurityAgent.xcodeproj -scheme SecurityAgent \
        -configuration Debug -derivedDataPath build build)
fi

echo "== Verify signature"
codesign --verify --deep --strict "$APP"

if [[ $NOTARIZE -eq 1 ]]; then
    echo "== Notarize"
    "$ROOT/Scripts/notarize.sh" "$APP"
fi

echo "== Copy to $VM ($ip)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
ditto -c -k --keepParent "$APP" "$work/SecurityAgent.zip"
scp "${SSH_OPTS[@]}" -q "$work/SecurityAgent.zip" "$guest:/tmp/SecurityAgent.zip"

echo "== Install in /Applications"
ssh "${SSH_OPTS[@]}" "$guest" /bin/bash -s <<'EOF'
set -euo pipefail
# -x matches the 16-char process name, so the daemon (SecurityAgentDaemon) is left alone.
if pkill -x SecurityAgent; then
    for _ in {1..10}; do
        pgrep -x SecurityAgent > /dev/null || break
        sleep 1
    done
    pkill -9 -x SecurityAgent || true
fi
sudo rm -rf /Applications/SecurityAgent.app
sudo ditto -x -k /tmp/SecurityAgent.zip /Applications
rm -f /tmp/SecurityAgent.zip
# launchd keeps the old daemon running from the replaced bundle; restart it so daemon and app match.
sudo launchctl kickstart -k system/com.igorpivnyk.SecurityAgent.daemon 2> /dev/null || true
# Launching replaces an active extension, which restarts the filter, and sysextd then drops
# filtered connections, this ssh session included. Open after the session has ended.
nohup sh -c 'sleep 2; open /Applications/SecurityAgent.app' > /dev/null 2>&1 &
EOF

cat <<EOF
== Installed /Applications/SecurityAgent.app in $VM; it opens in 2 s.
On a fresh VM, launch installs nothing: click Register, Activate and Enable in Setup.
Approve in the VM GUI, if prompted:
  1. System Settings > General > Login Items & Extensions: allow the SecurityAgent daemon.
  2. Same pane: allow the SecurityAgent network extension.
  3. The "would like to filter network content" prompt: Allow.
  4. Setup step 5: System Settings > Privacy & Security > Full Disk Access: turn on SecurityAgent (admin password).
Check in the VM: systemextensionsctl list; sudo launchctl print system/com.igorpivnyk.SecurityAgent.daemon
EOF
