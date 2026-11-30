#!/bin/zsh
# Usage: Scripts/notarize.sh <path/to/SecurityAgent.app>
# Notarizes with the "sa-notary" notarytool keychain profile and staples the ticket.
set -euo pipefail

if [[ $# -ne 1 || ! -d "$1" ]]; then
    echo "usage: $0 <path/to/SecurityAgent.app>" >&2
    exit 64
fi

app="$1"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
zip="$work/$(basename "$app" .app).zip"

ditto -c -k --keepParent "$app" "$zip"

result="$(xcrun notarytool submit "$zip" --keychain-profile sa-notary --wait --output-format json)"
echo "$result"
notary_status="$(plutil -extract status raw -o - - <<< "$result")"
if [[ "$notary_status" != "Accepted" ]]; then
    echo "notarization status: $notary_status (see: xcrun notarytool log <id> --keychain-profile sa-notary)" >&2
    exit 1
fi

xcrun stapler staple "$app"
