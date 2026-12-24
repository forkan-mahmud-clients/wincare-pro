#!/bin/bash
# WinCare Pro Android manual build: aapt2 -> kotlinc -> d8 -> zipalign -> apksigner.
# No Gradle/AndroidX needed. Requires: Android SDK (platforms/android-34,
# build-tools/34.0.0), a JDK 17, and kotlinc (PATH, $KOTLINC, or /tmp/kotlinc).
# Release signing: reads ~/workspace/wincare-signing/keystore.properties
# (storeFile/storePassword/keyAlias/keyPassword) if present; the keystore and
# passwords live OUTSIDE this repo and must never be committed (public repo).
# Same package + same signing key every release => install-over-old keeps data.
set -euo pipefail
# Surface the failing command as a CI annotation (visible without log access).
trap 'echo "::error::build.sh line $LINENO failed: $BASH_COMMAND"' ERR
HERE="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_SDK:-${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}}"
if [ -z "$SDK" ] || [ ! -d "$SDK/build-tools" ]; then
  for cand in "$HOME/workspace/android-sdk" /usr/local/lib/android/sdk \
              "$HOME/Android/Sdk" /opt/android-sdk; do
    if [ -d "$cand/build-tools" ]; then SDK="$cand"; break; fi
  done
fi
[ -d "$SDK/build-tools" ] || { echo "::error::Android SDK not found (SDK='$SDK')"; exit 1; }
echo "Android SDK: $SDK"
# Prefer a bundled JDK next to a local SDK; on CI keep setup-java's JAVA_HOME.
if [ -x "$SDK/jdk/bin/java" ]; then export JAVA_HOME="$SDK/jdk"; fi
if [ -n "${JAVA_HOME:-}" ]; then export PATH="$JAVA_HOME/bin:$PATH"; fi
BT="$SDK/build-tools/34.0.0"
[ -x "$BT/aapt2" ] || BT="$(ls -d "$SDK"/build-tools/*/ 2>/dev/null | sort -V | tail -1 || true)"
BT="${BT%/}"
[ -x "$BT/aapt2" ] || { echo "::error::aapt2 not found under $SDK/build-tools"; exit 1; }
AJAR="$SDK/platforms/android-34/android.jar"
[ -f "$AJAR" ] || AJAR="$(ls "$SDK"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -1 || true)"
[ -f "$AJAR" ] || { echo "::error::android.jar not found under $SDK/platforms"; exit 1; }
echo "Build tools: $BT"
echo "Platform jar: $AJAR"
APP="$HERE/app/src/main"
OUT="$HERE/build"
VERSION_NAME="0.3.5"
VERSION_CODE=27

KOTLINC="${KOTLINC:-}"
# Prefer the standalone compiler (known layout) over a distro kotlinc whose
# kotlin-stdlib.jar lives elsewhere.
if [ -z "$KOTLINC" ] && [ -x /tmp/kotlinc/bin/kotlinc ]; then KOTLINC=/tmp/kotlinc/bin/kotlinc; fi
if [ -z "$KOTLINC" ]; then KOTLINC="$(command -v kotlinc || true)"; fi
if [ -z "$KOTLINC" ]; then
  # CI runners have no kotlinc: fetch the standalone compiler once.
  echo "kotlinc not found; downloading Kotlin compiler to /tmp ..."
  curl -fsSL -o /tmp/kotlin-compiler.zip \
    https://github.com/JetBrains/kotlin/releases/download/v2.0.21/kotlin-compiler-2.0.21.zip
  (cd /tmp && unzip -q -o kotlin-compiler.zip && mv -f kotlinc kotlinc-dl 2>/dev/null || true)
  if [ -x /tmp/kotlinc-dl/bin/kotlinc ]; then KOTLINC=/tmp/kotlinc-dl/bin/kotlinc; fi
  if [ -z "$KOTLINC" ] && [ -x /tmp/kotlinc/bin/kotlinc ]; then KOTLINC=/tmp/kotlinc/bin/kotlinc; fi
fi
[ -n "$KOTLINC" ] || { echo "::error::kotlinc not found (set KOTLINC)"; exit 1; }
KOTLIN_HOME="$(dirname "$(dirname "$KOTLINC")")"
STDLIB="$KOTLIN_HOME/lib/kotlin-stdlib.jar"
if [ ! -f "$STDLIB" ]; then
  for cand in "$KOTLIN_HOME/share/kotlin/kotlin-stdlib.jar" \
              /usr/share/kotlin/kotlin-stdlib.jar \
              /tmp/kotlinc/lib/kotlin-stdlib.jar; do
    if [ -f "$cand" ]; then STDLIB="$cand"; break; fi
  done
fi
[ -f "$STDLIB" ] || { echo "::error::kotlin-stdlib.jar not found (kotlinc=$KOTLINC)"; exit 1; }
echo "kotlinc: $KOTLINC"

rm -rf "$OUT"; mkdir -p "$OUT/flat" "$OUT/gen" "$OUT/classes" "$OUT/dex"
# About photo is stored in the public repo as base64 text
# (assets/forkan.jpg.b64); decode it into res/ when the JPG is absent
# (fresh CI clone). Local checkouts with the JPG already present keep it.
PHOTO="$APP/res/drawable-nodpi/forkan.jpg"
if [ ! -f "$PHOTO" ] && [ -f "$HERE/../assets/forkan.jpg.b64" ]; then
  mkdir -p "$(dirname "$PHOTO")"
  base64 -d "$HERE/../assets/forkan.jpg.b64" > "$PHOTO"
  echo "Decoded About photo from assets/forkan.jpg.b64"
fi
"$BT/aapt2" compile --dir "$APP/res" -o "$OUT/flat/res.zip"
"$BT/aapt2" link -o "$OUT/unsigned.apk" -I "$AJAR" --manifest "$APP/AndroidManifest.xml" \
  --java "$OUT/gen" --min-sdk-version 26 --target-sdk-version 34 \
  --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
  --auto-add-overlay "$OUT/flat/res.zip"

"$KOTLINC" -classpath "$AJAR" -jvm-target 17 -d "$OUT/classes" \
  $(find "$APP/java" "$OUT/gen" -name "*.kt" -o -name "*.java")

"$BT/d8" --lib "$AJAR" --min-api 26 --output "$OUT/dex" \
  $(find "$OUT/classes" -name "*.class") "$STDLIB"

cp "$OUT/unsigned.apk" "$OUT/with-dex.apk"
(cd "$OUT/dex" && zip -q "$OUT/with-dex.apk" classes.dex)
"$BT/zipalign" -f 4 "$OUT/with-dex.apk" "$OUT/aligned.apk"

APK="$OUT/WinCare-Pro-$VERSION_NAME.apk"
PROPS="$HOME/workspace/wincare-signing/keystore.properties"
if [ -f "$PROPS" ]; then
  get_prop() { grep -E "^$1=" "$PROPS" | head -1 | cut -d= -f2-; }
  KS_FILE="$(get_prop storeFile)"; KS_ALIAS="$(get_prop keyAlias)"
  export WINCARE_KS_PASS="$(get_prop storePassword)"
  export WINCARE_KEY_PASS="$(get_prop keyPassword)"
  "$BT/apksigner" sign --ks "$KS_FILE" --ks-key-alias "$KS_ALIAS" \
    --ks-pass env:WINCARE_KS_PASS --key-pass env:WINCARE_KEY_PASS \
    --out "$APK" "$OUT/aligned.apk"
  unset WINCARE_KS_PASS WINCARE_KEY_PASS
  echo "Signed: RELEASE keystore ($KS_FILE)"
else
  echo "WARNING: no release keystore properties; signing with a throwaway debug key"
  keytool -genkeypair -keystore "$OUT/debug.keystore" -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 3650 \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
  "$BT/apksigner" sign --ks "$OUT/debug.keystore" --ks-pass pass:android \
    --key-pass pass:android --out "$APK" "$OUT/aligned.apk"
  echo "Signed: DEBUG"
fi

"$BT/apksigner" verify --verbose "$APK" | sed -n "1,4p"
"$BT/aapt2" dump badging "$APK" | sed -n "1,4p"
ls -l "$APK"; sha256sum "$APK"
echo "APK: $APK"
