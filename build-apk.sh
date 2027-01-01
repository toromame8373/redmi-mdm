#!/bin/bash
# 手動ビルド（Gradleなし）。tools/ に Android build-tools 34 / platform 34 / kotlinc が必要。
set -euo pipefail
cd "$(dirname "$0")"
BT=tools/android-14
AJAR=tools/android-34/android.jar
KOTLINC=tools/kotlinc/bin/kotlinc
OUT=build
rm -rf "$OUT"; mkdir -p "$OUT/classes" "$OUT/res"

# リソース
"$BT/aapt2" compile --dir app/src/main/res -o "$OUT/res.zip"
"$BT/aapt2" link -o "$OUT/unsigned.apk" -I "$AJAR" \
  --manifest app/src/main/AndroidManifest.xml \
  --min-sdk-version 26 --target-sdk-version 34 \
  --version-code 2 --version-name 0.2.0 "$OUT/res.zip"
# 次回更新時は --version-code を上げ、version.json の versionCode/sha256 も合わせること

# Kotlinコンパイル
"$KOTLINC" -classpath "$AJAR" -d "$OUT/classes" \
  app/src/main/java/com/zynpu/mdm/Main.kt

# DEX化（Kotlinランタイム同梱）
"$BT/d8" --lib "$AJAR" --min-api 26 --output "$OUT" \
  $(find "$OUT/classes" -name '*.class') \
  tools/kotlinc/lib/kotlin-stdlib.jar

cd "$OUT"
zip -q unsigned.apk classes.dex
"$BT/zipalign" -f 4 unsigned.apk aligned.apk 2>/dev/null || ../"$BT/zipalign" -f 4 unsigned.apk aligned.apk
cd ..

# 署名（デバッグ鍵を自動生成）
if [ ! -f debug.keystore ]; then
  keytool -genkeypair -keystore debug.keystore -storepass android -keypass android \
    -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=RedmiMDM" >/dev/null 2>&1
fi
"$BT/apksigner" sign --ks debug.keystore --ks-pass pass:android \
  --key-pass pass:android --out redmi-mdm.apk "$OUT/aligned.apk"
echo "built: redmi-mdm.apk"
