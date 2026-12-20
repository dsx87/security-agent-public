#!/bin/zsh
# Usage: Scripts/make-dmg.sh
# Builds the Release app, notarizes it, and packs it into a signed, notarized disk image with an
# Applications link: build/dist/SecurityAgent-<version>.dmg. Uses the "sa-notary" keychain profile.
set -euo pipefail

ROOT="${0:A:h:h}"
APP="$ROOT/build/Build/Products/Release/SecurityAgent.app"
DIST="$ROOT/build/dist"
IDENTITY="Developer ID Application"

echo "== Build"
(cd "$ROOT" && xcodebuild -project SecurityAgent/SecurityAgent.xcodeproj -scheme SecurityAgent \
    -configuration Release -derivedDataPath build clean build)

echo "== Verify signature"
codesign --verify --deep --strict "$APP"

echo "== Notarize app"
"$ROOT/Scripts/notarize.sh" "$APP"

info="$APP/Contents/Info.plist"
version="$(plutil -extract CFBundleShortVersionString raw -o - "$info")-$(plutil -extract CFBundleVersion raw -o - "$info")"
dmg="$DIST/SecurityAgent-$version.dmg"

echo "== Disk image"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
ditto "$APP" "$work/SecurityAgent.app"
ln -s /Applications "$work/Applications"
mkdir -p "$DIST"
rm -f "$dmg"
hdiutil create -volname SecurityAgent -srcfolder "$work" -fs HFS+ -format UDZO "$dmg"
codesign --sign "$IDENTITY" --timestamp "$dmg"

echo "== Notarize disk image"
result="$(xcrun notarytool submit "$dmg" --keychain-profile sa-notary --wait --output-format json)"
echo "$result"
notary_status="$(plutil -extract status raw -o - - <<< "$result")"
if [[ "$notary_status" != "Accepted" ]]; then
    echo "notarization status: $notary_status (see: xcrun notarytool log <id> --keychain-profile sa-notary)" >&2
    exit 1
fi
xcrun stapler staple "$dmg"
spctl --assess --type open --context context:primary-signature -v "$dmg"

echo "== Done: $dmg"
