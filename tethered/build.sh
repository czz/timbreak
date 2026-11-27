#!/bin/bash
# Build TIM Box tethered root kit.
#
# Toolchain:
#   - credr / ghn3: aarch64 static (run standalone on the box, arm64 kernel)
#   - dbhook.so / rcmd-multi: armv7 Android NDK, dynamic bionic
#     (ampservice is a 32-bit process; NEVER build these with glibc —
#      dlopen of bionic libs returns NULL -> instant SIGSEGV)
set -e
cd "$(dirname "$0")"

GCC64=${GCC64:-aarch64-linux-gnu-gcc-14}
# fallback: toolchain repo-locale (timbox-kern checkout a fianco di timbreak/)
if ! command -v "$GCC64" >/dev/null; then
    TC64="$(dirname "$0")/../../timbox-kern/tc64/usr/bin/aarch64-linux-gnu-gcc-14"
    [ -x "$TC64" ] && GCC64="$TC64" && \
        export LD_LIBRARY_PATH="$(dirname "$0")/../../timbox-kern/tc64/usr/lib/x86_64-linux-gnu:$LD_LIBRARY_PATH"
fi
NDK=${NDK:-/opt/android/ndk/27.0.12077973/toolchains/llvm/prebuilt/linux-x86_64/bin}
CLANG7A21=$NDK/armv7a-linux-androideabi21-clang
CLANG7A22=$NDK/armv7a-linux-androideabi22-clang

# --- exploit + phys-write tool: arm64 static ---
$GCC64 -O2 -static -o credr credr.c
$GCC64 -O2 -static -o ghn3  ghn3.c

# --- ampservice fire chain: armv7 bionic ---
$CLANG7A21 -O2 -fPIC -shared -o dbhook.so dbhook.c -ldl
$CLANG7A22 -O2 -o rcmd-multi rcmd-multi.c -ldl

# sanity: never push host binaries by mistake
file credr       | grep -q "ARM aarch64"  || { echo "credr non arm64"; exit 1; }
file ghn3        | grep -q "ARM aarch64"  || { echo "ghn3 non arm64"; exit 1; }
file dbhook.so   | grep -q "ARM, EABI5"   || { echo "dbhook.so non armv7"; exit 1; }
file rcmd-multi  | grep -q "interpreter /system/bin/linker" || { echo "rcmd-multi non bionic"; exit 1; }
echo "BUILD OK"
