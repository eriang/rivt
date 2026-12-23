#!/bin/bash
# Build the iOS client for the simulator: build-ios/iphonesimulator/rivt.app
#
#   ios/build.sh          build
#   ios/build.sh run [launch arguments]
#                         build, then install and start it in the booted
#                         simulator (boots an iPad if none is running)
set -euo pipefail

SDK=iphonesimulator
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

[ "${1:-}" = run ] || { echo "Built $APP"; exit 0; }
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
