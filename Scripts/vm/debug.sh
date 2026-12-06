#!/bin/bash
# Usage: Scripts/vm/debug.sh <app|daemon|filter> [--wait] [--vm NAME] [--port N] [-- LLDB_ARGS...]
# Run on the host. Starts a root debugserver in a Tart VM (127.0.0.1:PORT in the guest, reached
# through ssh -L) and connects the host's lldb to it. lldb runs on the host because Debug builds
# have no dSYMs: the DWARF stays in the host's .o files.
# Default: attach to the running process. --wait: attach to the next launch by name.
# Arguments after -- go to lldb after the connect, e.g. -- -o "image list" -o "process detach" --batch
# Needs a SIP-off VM; with SIP on, the hardened processes refuse the attach.
set -euo pipefail

VM=sa-dbg
PORT=12345
WAIT=0
TARGET=""
LLDB_EXTRA=()
DEBUGSERVER=/Library/Developer/CommandLineTools/Library/PrivateFrameworks/LLDB.framework/Versions/A/Resources/debugserver

usage() {
    echo "usage: $0 <app|daemon|filter> [--wait] [--vm NAME] [--port N] [-- LLDB_ARGS...]" >&2
    exit 64
}

while [[ $# -gt 0 ]]; do
    case $1 in
        app | daemon | filter) [[ -z "$TARGET" ]] || usage; TARGET=$1; shift ;;
        --wait) WAIT=1; shift ;;
        --vm) [[ $# -ge 2 ]] || usage; VM=$2; shift 2 ;;
        --port) [[ $# -ge 2 && $2 =~ ^[0-9]+$ ]] || usage; PORT=$2; shift 2 ;;
        --) shift; LLDB_EXTRA=("$@"); break ;;
        *) usage ;;
    esac
done
[[ -n "$TARGET" ]] || usage

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
APP="$ROOT/build/Build/Products/Debug/SecurityAgent.app"
EXTRA_MODULE=""
case $TARGET in
    app)
        NAME=SecurityAgent
        EXECUTABLE="$APP/Contents/MacOS/$NAME"
        # The Debug app's code is in this dylib; the executable is a stub that loads it.
        EXTRA_MODULE="$APP/Contents/MacOS/SecurityAgent.debug.dylib"
        ;;
    daemon)
        NAME=SecurityAgentDaemon
        EXECUTABLE="$APP/Contents/MacOS/$NAME"
        ;;
    filter)
        NAME=com.igorpivnyk.SecurityAgent.filter
        EXECUTABLE="$APP/Contents/Library/SystemExtensions/$NAME.systemextension/Contents/MacOS/$NAME"
        ;;
esac
if [[ ! -f "$EXECUTABLE" ]]; then
    echo "error: $EXECUTABLE not found; build first (Scripts/vm/install.sh)" >&2
    exit 1
fi

# Tart VMs are reset and re-leased, so host keys change under the same IP.
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

# `tart ip` returns the last DHCP lease even for a stopped VM.
state="$(tart list | awk -v vm="$VM" '$1 == "local" && $2 == vm { print $NF }')"
if [[ "$state" != "running" ]]; then
    echo "error: VM '$VM' is not running (state: ${state:-not found}); start it with: tart run $VM" >&2
    exit 1
fi
guest="admin@$(tart ip "$VM")"
PIDFILE="/tmp/sa-debugserver-$PORT.pid"
# launchd starts the daemon with the relative argv0 Contents/MacOS/SecurityAgentDaemon. The
# bracket keeps the pattern from matching the guest shell's own command line.
PATTERN="(^|/)[C]ontents/MacOS/$NAME\$"
LISTENING="netstat -an -p tcp | grep -q '^tcp4 .* 127\.0\.0\.1\.$PORT .*LISTEN'"

# Also rejects a port already in use in the guest, which would fake readiness below.
pids="$(ssh "${SSH_OPTS[@]}" "$guest" "
    if $LISTENING; then echo 'port $PORT is already listening in the guest' >&2; exit 1; fi
    sudo rm -f $PIDFILE
    if [ $WAIT -eq 0 ]; then pgrep -f '$PATTERN' || true; fi
")"
if [[ $WAIT -eq 1 ]]; then
    # debugserver --waitfor also takes an already-running match, so first wait for the running
    # instances to exit. A relaunch that beats debugserver's start is attached late, not missed.
    # Names longer than 16 characters match on the executable's basename.
    LAUNCH="for p in \$(pgrep -f \"$PATTERN\"); do while kill -0 \$p 2> /dev/null; do sleep 0.1; done; done; exec $DEBUGSERVER 127.0.0.1:$PORT --waitfor=$NAME"
else
    if [[ -z "$pids" ]]; then
        echo "error: $NAME is not running in $VM; use --wait to catch its next launch" >&2
        exit 1
    fi
    if [[ "$pids" == *$'\n'* ]]; then
        echo "error: several $NAME processes in $VM: $(echo "$pids" | tr '\n' ' ')" >&2
        exit 1
    fi
    LAUNCH="exec $DEBUGSERVER 127.0.0.1:$PORT --attach=$pids"
fi

work="$(mktemp -d)"
tunnel_pid=""
cleanup() {
    ssh "${SSH_OPTS[@]}" "$guest" \
        "sudo sh -c 'if [ -s $PIDFILE ]; then kill \$(cat $PIDFILE) 2>/dev/null; rm -f $PIDFILE; fi'" || true
    if [[ -n "$tunnel_pid" ]]; then
        kill "$tunnel_pid" 2>/dev/null || true
        wait "$tunnel_pid" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "== debugserver in $VM, tunnel 127.0.0.1:$PORT"
ssh "${SSH_OPTS[@]}" -n -o ExitOnForwardFailure=yes -L "$PORT:127.0.0.1:$PORT" "$guest" \
    "sudo sh -c 'echo \$\$ > $PIDFILE; $LAUNCH'" \
    > "$work/debugserver.log" 2>&1 &
tunnel_pid=$!

# debugserver attaches (or waits for the launch) before it listens, and serves one connection,
# so readiness is checked on the guest's socket table instead of by connecting.
if [[ $WAIT -eq 1 ]]; then
    echo "Waiting for the next launch of $NAME (Ctrl-C to stop). A running instance must exit first."
fi
if ! ssh "${SSH_OPTS[@]}" "$guest" "
    for _ in \$(seq 20); do [ -s $PIDFILE ] && break; sleep 0.5; done
    while [ -s $PIDFILE ] && ps -p \$(cat $PIDFILE) > /dev/null; do
        if $LISTENING; then exit 0; fi
        sleep 0.5
    done
    exit 1
"; then
    # debugserver exits 0 without output when task_for_pid fails.
    echo "error: debugserver exited before listening: the attach failed (SIP on and a hardened" \
        "process, or the process exited) or the tunnel failed. ssh/debugserver output:" >&2
    kill "$tunnel_pid" 2>/dev/null || true
    wait "$tunnel_pid" 2>/dev/null || true
    tunnel_pid=""
    cat "$work/debugserver.log" >&2
    exit 1
fi

lldb_args=(-o "target create \"$EXECUTABLE\"")
[[ -n "$EXTRA_MODULE" ]] && lldb_args+=(-o "target modules add \"$EXTRA_MODULE\"")
lldb_args+=(-o "process connect connect://127.0.0.1:$PORT")
lldb "${lldb_args[@]}" ${LLDB_EXTRA[@]+"${LLDB_EXTRA[@]}"}
