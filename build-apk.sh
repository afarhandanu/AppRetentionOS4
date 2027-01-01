#!/usr/bin/env bash
# Build AppRetentionOS4 LSPosed module APK directly (no Gradle).
# Requires: JDK 17, Android SDK platform android-34, build-tools 34.0.0.
set -euo pipefail

cd "$(dirname "$0")"
ROOT="$PWD"
APP="$ROOT/app"
LIBS="$ROOT/libs"
OUT="$ROOT/dist"
BUILD="$ROOT/build"
VERSION="1.2"
APK_NAME="AppRetentionOS4-v${VERSION}.apk"

rm -rf "$BUILD"
mkdir -p "$OUT" "$LIBS" "$BUILD/classes" "$BUILD/compiled" "$BUILD/gen"

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ] && [ -d "/opt/homebrew/share/android-commandlinetools" ]; then
  SDK="/opt/homebrew/share/android-commandlinetools"
fi
if [ -z "$SDK" ]; then
  echo "ANDROID_HOME / ANDROID_SDK_ROOT is not set" >&2
  exit 1
fi

BUILD_TOOLS=$(ls -d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -n 1)
ANDROID_JAR=$(ls "$SDK"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -n 1)
AAPT2="$BUILD_TOOLS/aapt2"
D8="$BUILD_TOOLS/d8"
ZIPALIGN="$BUILD_TOOLS/zipalign"
APKSIGNER="$BUILD_TOOLS/apksigner"

for f in "$AAPT2" "$D8" "$ZIPALIGN" "$APKSIGNER" "$ANDROID_JAR"; do
  if [ ! -e "$f" ]; then
    echo "Missing required tool/file: $f" >&2
    exit 1
  fi
done

XPOSED_JAR="$LIBS/xposed-api-82.jar"
if [ ! -f "$XPOSED_JAR" ]; then
  echo "== downloading xposed-api-82.jar (compile-only) =="
  curl -fsSL "https://api.xposed.info/de/robv/android/xposed/api/82/api-82.jar" -o "$XPOSED_JAR" \
    || curl -fsSL "https://maven.aliyun.com/repository/public/de/robv/android/xposed/api/82/api-82.jar" -o "$XPOSED_JAR"
fi

echo "== aapt2 compile =="
"$AAPT2" compile --dir "$APP/res" -o "$BUILD/compiled/res.zip"

echo "== aapt2 link =="
"$AAPT2" link \
  -o "$BUILD/unsigned.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$APP/AndroidManifest.xml" \
  -A "$APP/assets" \
  --java "$BUILD/gen" \
  --min-sdk-version 26 \
  --target-sdk-version 34 \
  --version-code 3 \
  --version-name "$VERSION" \
  "$BUILD/compiled/res.zip"

echo "== javac =="
find "$APP/src" -name '*.java' > "$BUILD/sources.txt"
javac -source 8 -target 8 \
  -bootclasspath "$ANDROID_JAR" \
  -classpath "$XPOSED_JAR" \
  -d "$BUILD/classes" \
  @"$BUILD/sources.txt"

echo "== d8 (xposed-api is compile-only, NOT bundled) =="
"$D8" --lib "$ANDROID_JAR" --classpath "$XPOSED_JAR" --min-api 26 \
  --output "$BUILD" \
  $(find "$BUILD/classes" -name '*.class')

echo "== package dex =="
cp "$BUILD/unsigned.apk" "$BUILD/with-dex.apk"
(cd "$BUILD" && zip -q with-dex.apk classes.dex)

echo "== zipalign =="
"$ZIPALIGN" -f -p 4 "$BUILD/with-dex.apk" "$BUILD/aligned.apk"

echo "== debug keystore =="
KEYSTORE="$ROOT/debug.keystore"
if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -v \
    -keystore "$KEYSTORE" \
    -storepass android -keypass android \
    -alias androiddebugkey \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=AppRetentionOS4,O=Android,C=US"
fi

echo "== apksigner sign =="
"$APKSIGNER" sign \
  --ks "$KEYSTORE" \
  --ks-pass pass:android \
  --key-pass pass:android \
  --out "$OUT/$APK_NAME" \
  "$BUILD/aligned.apk"

echo "== apksigner verify =="
"$APKSIGNER" verify --verbose "$OUT/$APK_NAME"

echo "== verify xposed_init in APK =="
unzip -l "$OUT/$APK_NAME" | grep -E 'xposed_init|classes\.dex|AndroidManifest'

echo "== aapt2 dump badging =="
"$AAPT2" dump badging "$OUT/$APK_NAME" | head -5

ls -lh "$OUT/$APK_NAME"
echo "APK OK: $OUT/$APK_NAME"
