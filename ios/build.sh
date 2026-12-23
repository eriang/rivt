#!/bin/bash
# Build the iOS client: build-ios/iphonesimulator/rivt.app
#
#   ios/build.sh          build for the simulator
#   ios/build.sh run [launch arguments]
#                         build, then install and start it in the booted
#                         simulator (boots an iPad if none is running)
#   ios/build.sh device [launch arguments]
#                         build for a real iPad or iPhone, then sign, install
#                         and start it on the connected one
#
# For `device`, an "Apple Development" certificate must exist (Xcode, Settings,
# Apple Accounts). Optional: RIVT_TEAM (team id), RIVT_DEVICE (UDID),
# RIVT_BUNDLE_ID (if Apple says org.rivt.terminal is taken).
set -euo pipefail

MODE=${1:-build}
SDK=iphonesimulator
[ "$MODE" != device ] || SDK=iphoneos
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEPS=$ROOT/build-ios/deps-$SDK
BUILD=$ROOT/build-ios/$SDK

if [ -z "${DEVELOPER_DIR:-}" ] && ! xcrun --sdk $SDK --show-sdk-path >/dev/null 2>&1; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi

[ -f "$DEPS/cacert.pem" ] || "$ROOT/ios/build-deps.sh" $SDK
[ -f "$BUILD/build.ninja" ] || cmake -S "$ROOT" -B "$BUILD" -G Ninja \
    -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT="$(xcrun --sdk $SDK --show-sdk-path)" \
    -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=17.0 \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo -DRIVT_IOS_DEPS="$DEPS"
cmake --build "$BUILD" --target rivt
APP=$BUILD/rivt.app

if [ "$MODE" = device ]; then
    shift
    ID=${RIVT_BUNDLE_ID:-org.rivt.terminal}
    TEAM=${RIVT_TEAM:-$(security find-certificate -c "Apple Development" -p 2>/dev/null |
        openssl x509 -noout -subject -nameopt multiline 2>/dev/null |
        sed -n 's/^ *organizationalUnitName *= *//p')}
    [ -n "$TEAM" ] || {
        echo "No Apple Development certificate. Make one in Xcode: Settings, Apple Accounts, Manage Certificates." >&2
        exit 1
    }
    SIGN=$ROOT/build-ios/signing
    mkdir -p "$SIGN"
    UDID=${RIVT_DEVICE:-}
    if [ -z "$UDID" ]; then
        xcrun devicectl list devices --json-output "$SIGN/devices.json" >/dev/null
        UDID=$(python3 - "$SIGN/devices.json" <<'EOF'
import json, sys
for d in json.load(open(sys.argv[1]))["result"]["devices"]:
    hw = d["hardwareProperties"]
    if (hw.get("reality") != "simulated" and hw.get("platform") in ("iOS", "iPadOS")
            and d["connectionProperties"].get("tunnelState") != "unavailable"):
        print(hw["udid"])
        break
EOF
        )
    fi
    [ -n "$UDID" ] || { echo "No iPad or iPhone connected." >&2; exit 1; }

    # Registers the device with the team and gets a profile, if needed.
    cmake -S "$ROOT/ios/signing" -B "$SIGN/b" -G Xcode -DCMAKE_SYSTEM_NAME=iOS \
        -DCMAKE_OSX_DEPLOYMENT_TARGET=17.0 -DRIVT_BUNDLE_ID="$ID" -DRIVT_TEAM="$TEAM" >/dev/null
    xcodebuild -project "$SIGN/b/rivt_signing.xcodeproj" -scheme stub -configuration Release \
        -derivedDataPath "$SIGN/dd" -destination "id=$UDID" -allowProvisioningUpdates \
        -allowProvisioningDeviceRegistration build > "$SIGN/log.txt" 2>&1 || {
        grep -E 'error:' "$SIGN/log.txt" | sort -u >&2 || tail -20 "$SIGN/log.txt" >&2
        exit 1
    }
    STUB=$SIGN/b/Release-iphoneos/stub.app
    rm -rf "$SIGN/rivt.app"
    cp -R "$APP" "$SIGN/rivt.app"
    APP=$SIGN/rivt.app
    plutil -replace CFBundleIdentifier -string "$ID" "$APP/Info.plist"
    cp "$STUB/embedded.mobileprovision" "$APP/"
    codesign -d --entitlements "$SIGN/entitlements.plist" --xml "$STUB" 2>/dev/null
    CERT=$(security find-identity -v -p codesigning | grep "Apple Development" | grep -m1 -oE '[0-9A-F]{40}')
    codesign --force --sign "$CERT" --entitlements "$SIGN/entitlements.plist" "$APP"
    xcrun devicectl device install app --device "$UDID" "$APP"
    xcrun devicectl device process launch --terminate-existing --device "$UDID" "$ID" "$@" || {
        echo "Installed, but it did not start. Unlock the device. The first time, also approve the" >&2
        echo "developer on it: Settings, General, VPN & Device Management." >&2
        exit 1
    }
    exit 0
fi

[ "$MODE" = run ] || { echo "Built $APP"; exit 0; }
shift

if ! xcrun simctl list devices booted | grep -q Booted; then
    udid=$(xcrun simctl list devices available | grep -m1 'iPad' | grep -oE '[0-9A-F-]{36}') || {
        echo "No iPad simulator. Get one with: xcodebuild -downloadPlatform iOS" >&2
        exit 1
    }
    xcrun simctl boot "$udid"
fi
# The window that shows the simulators: DeviceHub from Xcode 27 on.
DEV=${DEVELOPER_DIR:-$(xcode-select -p)}
for app in "$DEV/../Applications/DeviceHub.app" "$DEV/Applications/Simulator.app"; do
    [ -d "$app" ] && { open "$app"; break; }
done
xcrun simctl bootstatus booted >/dev/null
xcrun simctl install booted "$APP"
xcrun simctl launch --terminate-running-process booted org.rivt.terminal "$@"
