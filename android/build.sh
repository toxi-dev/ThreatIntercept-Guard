#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
: "${ANDROID_HOME:?Set ANDROID_HOME}"
: "${JAVA_HOME:?Set JAVA_HOME}"
BT="${BUILD_TOOLS:-$ANDROID_HOME/build-tools/36.0.0}"
SDK_JAR="${ANDROID_JAR:-$ANDROID_HOME/platforms/android-36/android.jar}"
test -f "$SDK_JAR"
mkdir -p build/classes build/dex
"$BT/aapt2" compile --dir res -o build/res.zip
"$BT/aapt2" link -I "$SDK_JAR" --manifest AndroidManifest.xml build/res.zip --java build -o build/resources.apk
"$JAVA_HOME/bin/javac" -J-Xmx256m -source 8 -target 8 -classpath "$SDK_JAR" -d build/classes $(find src build/org -name '*.java' -print)
"$BT/d8" -JXmx384m --min-api 26 --lib "$SDK_JAR" --output build/dex $(find build/classes -name '*.class' -print)
cp build/resources.apk build/unsigned-unaligned.apk
(cd build/dex && zip -q -0 ../unsigned-unaligned.apk classes.dex)
"$BT/zipalign" -f -p 4 build/unsigned-unaligned.apk build/unsigned.apk
: "${KEYSTORE:?Set KEYSTORE}"
: "${KEYPASS_FILE:?Set KEYPASS_FILE}"
"$BT/apksigner" sign --ks "$KEYSTORE" --ks-key-alias guard --ks-pass file:"$KEYPASS_FILE" --out build/ThreatIntercept-Guard-Android-0.1.13.apk build/unsigned.apk
"$BT/apksigner" verify --verbose --print-certs build/ThreatIntercept-Guard-Android-0.1.13.apk
"$BT/aapt2" dump badging build/ThreatIntercept-Guard-Android-0.1.13.apk | sed -n '1,17p'
