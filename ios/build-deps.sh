#!/bin/bash
# Build the static libraries the iOS client needs (OpenSSL, FreeType,
# HarfBuzz) for one iOS SDK. Output: build-ios/deps-<sdk>/{include,lib}.
#
#   ios/build-deps.sh iphonesimulator    (default)
#   ios/build-deps.sh iphoneos
set -euo pipefail

SDK=${1:-iphonesimulator}
MIN_IOS=17.0
JOBS=$(sysctl -n hw.ncpu)
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=$ROOT/build-ios/deps-$SDK
WORK=$ROOT/build-ios/work-$SDK
DL=$ROOT/build-ios/downloads

# Use Xcode even when xcode-select points at the command line tools.
if [ -z "${DEVELOPER_DIR:-}" ] && ! xcrun --sdk "$SDK" --show-sdk-path >/dev/null 2>&1; then
    export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
SYSROOT=$(xcrun --sdk "$SDK" --show-sdk-path)

case $SDK in
    iphonesimulator) OSSL_TARGET=iossimulator-arm64-xcrun; TRIPLE=arm64-apple-ios$MIN_IOS-simulator
                     MINFLAG=-mios-simulator-version-min=$MIN_IOS ;;
    iphoneos)        OSSL_TARGET=ios64-xcrun;              TRIPLE=arm64-apple-ios$MIN_IOS
                     MINFLAG=-mios-version-min=$MIN_IOS ;;
    *) echo "unknown SDK: $SDK" >&2; exit 2 ;;
esac

mkdir -p "$OUT/lib" "$OUT/include" "$WORK" "$DL"

fetch() {  # url sha256 -> unpacked in $WORK
    local file=$DL/${1##*/}
    [ -f "$file" ] || { curl -fsSL -o "$file.part" "$1" && mv "$file.part" "$file"; }
    echo "$2  $file" | shasum -a 256 -c - >/dev/null || { echo "bad checksum: $file" >&2; exit 1; }
    tar -xf "$file" -C "$WORK"
}

build_openssl() {
    [ -f "$OUT/lib/libssl.a" ] && return
    fetch https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz \
          809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
    cd "$WORK/openssl-3.5.10"
    ./Configure "$OSSL_TARGET" no-shared no-tests no-apps no-docs no-module \
        --prefix="$OUT" --libdir=lib "$MINFLAG" 2>&1 | tail -3
    make -j"$JOBS" build_libs >build.log 2>&1 || { tail -30 build.log; exit 1; }
    make install_dev >install.log 2>&1 || { tail -30 install.log; exit 1; }
}

build_text() {
    [ -f "$OUT/lib/libharfbuzz.a" ] && return
    fetch https://downloads.sourceforge.net/project/freetype/freetype2/2.15.0/freetype-2.15.0.tar.xz \
          93cd47eb719c325107f2d3cf087d06299e944c3b48a40b55537302304dea1dd5
    fetch https://github.com/harfbuzz/harfbuzz/releases/download/15.2.0/harfbuzz-15.2.0.tar.xz \
          e2ec49090744383cdbe7df808c1cedaafba06a97be8dc4211fe546ba585f12cb
    cmake -S "$WORK/freetype-2.15.0" -B "$WORK/freetype-build" -G Ninja \
        -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT="$SYSROOT" -DCMAKE_OSX_ARCHITECTURES=arm64 \
        -DCMAKE_OSX_DEPLOYMENT_TARGET=$MIN_IOS -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$OUT" -DBUILD_SHARED_LIBS=OFF \
        -DFT_DISABLE_ZLIB=ON -DFT_DISABLE_BZIP2=ON -DFT_DISABLE_PNG=ON \
        -DFT_DISABLE_HARFBUZZ=ON -DFT_DISABLE_BROTLI=ON -DFT_DISABLE_HVF=ON >"$WORK/freetype.log"
    cmake --build "$WORK/freetype-build" --target install >>"$WORK/freetype.log" \
        || { tail -30 "$WORK/freetype.log"; exit 1; }

    # HarfBuzz ships an amalgamated source file; only the FreeType glue is needed.
    local hb=$WORK/harfbuzz-15.2.0/src
    xcrun --sdk "$SDK" clang++ -target "$TRIPLE" -isysroot "$SYSROOT" -std=c++17 -O2 \
        -fno-exceptions -fno-rtti -DHAVE_FREETYPE=1 -I"$OUT/include/freetype2" \
        -c "$hb/harfbuzz.cc" -o "$WORK/harfbuzz.o"
    mkdir -p "$OUT/include/harfbuzz"
    cp "$hb"/hb*.h "$OUT/include/harfbuzz/"
    xcrun --sdk "$SDK" ar rcs "$OUT/lib/libharfbuzz.a" "$WORK/harfbuzz.o"
}

# Independent of each other: run side by side.
( build_openssl ) & ossl=$!
( build_text ) & text=$!
rc=0
wait $ossl || rc=1
wait $text || rc=1
[ $rc = 0 ] || { echo "dependency build failed" >&2; exit 1; }

# iOS gives apps no CA file that OpenSSL can read; ship the Mac's.
cp /etc/ssl/cert.pem "$OUT/cacert.pem"
echo "iOS dependencies ready: $OUT"
ls -l "$OUT"/lib/*.a
