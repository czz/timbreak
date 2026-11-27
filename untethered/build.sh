#!/bin/bash
# build.sh — build timroot.apk (untrusted boot-root APK)
set -e
cd "$(dirname "$0")"

BT=/opt/android/build-tools/29.0.0
ZA=/opt/android/build-tools/26.0.0/zipalign
AJAR=/opt/android/platforms/android-26/android.jar
CLANG=/opt/android/ndk/27.0.12077973/toolchains/llvm/prebuilt/linux-x86_64/bin/armv7a-linux-androideabi26-clang

W=build
rm -rf $W; mkdir -p $W/classes $W/apk/lib/armeabi-v7a

echo "== libfire.so"
$CLANG -O2 -fPIC -shared -o $W/apk/lib/armeabi-v7a/libfire.so jni/fire.c -llog

echo "== vendor libs"
for l in libampclient libOSAL libcutils libutils libc++ libbacktrace libvndksupport liblog libbase libunwind liblzma; do
    cp libs/$l.so $W/apk/lib/armeabi-v7a/$l.so
done

echo "== javac"
javac -source 8 -target 8 -bootclasspath $AJAR -d $W/classes src/x/y/*.java 2>/dev/null

echo "== dx"
/opt/android/build-tools/28.0.0/dx --dex --output=$W/apk/classes.dex $W/classes 2>&1 | head -5
ls -la $W/apk/classes.dex

echo "== aapt2"
aapt2 compile -o $W/res.zip AndroidManifest.xml 2>/dev/null || true
aapt2 link -o $W/base.apk -I $AJAR --manifest AndroidManifest.xml --java $W 2>&1 | grep -i error || true
ls -la $W/base.apk

echo "== assemble"
cp $W/base.apk $W/full.apk
cd $W/apk
zip -r ../full.apk classes.dex lib >/dev/null
cd ../..
$ZA -f 4 $W/full.apk $W/aligned.apk

echo "== sign"
if [ ! -f key.jks ]; then
    keytool -genkeypair -v -keystore key.jks -alias a -keyalg RSA -keysize 2048 -validity 10000 \
        -storepass timroot -keypass timroot -dname "CN=a" 2>/dev/null
fi
apksigner sign --ks key.jks --ks-pass pass:timroot --key-pass pass:timroot \
    --out timroot.apk $W/aligned.apk
ls -la timroot.apk
echo OK
