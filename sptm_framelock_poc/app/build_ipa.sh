#!/bin/sh
set -eu
cd "$(dirname "$0")"

APP_DIR="$(pwd)"
POC_DIR="$(cd .. && pwd)"
REPO_ROOT="$(cd ../.. && pwd)"
TERM="$REPO_ROOT/Application/Dopamine/Exploits/Terminus"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
OUT="$POC_DIR/SPTMPoc.ipa"
BUILD="$APP_DIR/build"
APP="$BUILD/Payload/SPTMPoc.app"

rm -rf "$BUILD" "$OUT"
mkdir -p "$APP"

SRCS="
$APP_DIR/main.m
$POC_DIR/sptm_framelock_poc.m
$TERM/krw/krw.m
$TERM/krw/krw_api.m
$TERM/krw/hwx_layout.m
$TERM/krw/target.m
$TERM/krw/transport.m
$TERM/krw/krw_ane_read.m
$TERM/krw/krw_ane_write.m
$TERM/krw/krw_bulk.m
$TERM/krw/krw_private.m
$TERM/krw/krw_socket.m
$TERM/krw/krw_util.m
$TERM/kaslr/kaslr_slide.c
$TERM/kaslr/kernel_layout.c
$TERM/kaslr/leak.c
$TERM/third_party/libgrabkernel2/src/appledb.m
$TERM/third_party/libgrabkernel2/src/grabkernel.m
$TERM/third_party/libgrabkernel2/src/utils.m
$TERM/third_party/partial/src/partial.m
"

CFLAGS="-target arm64e-apple-ios16.0
-march=armv8.3-a
-isysroot $SDK
-fobjc-arc
-fmodules
-O2
-Wall
-Wextra
-DSPTM_POC_TERMINUS=1
-DSPTM_FRAMELOCK_HAVE_XPF=0
-DSPTM_FRAMELOCK_SKIP_PROBES=0
-DSPTM_FRAMELOCK_PROBE_ONLY=0
-DSPTM_FRAMELOCK_DEBUG_RACE=1
-DSPTM_FRAMELOCK_SKIP_GPU_TESTS=0
-I$POC_DIR
-I$TERM/krw
-I$TERM/kaslr
-I$TERM/third_party/libgrabkernel2/include
-I$TERM/third_party/libgrabkernel2/src
-I$TERM/third_party/partial/include
-I$TERM/third_party/partial/src"

# shellcheck disable=SC2086
xcrun --sdk iphoneos clang $CFLAGS $SRCS \
    -o "$APP/SPTMPoc" \
    -framework UIKit \
    -framework Foundation \
    -framework IOSurface \
    -framework Metal \
    -framework Security \
    -framework CoreFoundation \
    -lz \
    -lcompression

if [ -f "$APP_DIR/execprobe.c" ]; then
    xcrun --sdk iphoneos clang -target arm64e-apple-ios16.0 -march=armv8.3-a \
        -isysroot "$SDK" -dynamiclib -O2 "$APP_DIR/execprobe.c" \
        -o "$APP/libexecprobe.dylib"
    codesign --force --sign - --identifier com.roooot.execprobe \
        "$APP/libexecprobe.dylib"
fi
dd if=/dev/zero of="$APP/exec_page.bin" bs=16384 count=1 2>/dev/null

cp "$APP_DIR/Info.plist" "$APP/Info.plist"
printf 'APPL????' > "$APP/PkgInfo"
cp "$TERM"/resources/*.hwx "$APP"/

(cd "$BUILD" && zip -qry "$OUT" Payload)
rm -rf "$BUILD"

echo "built: $OUT"
ls -lh "$OUT"
