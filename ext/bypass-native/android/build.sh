#!/bin/sh
# Compiles the VPN service into tunnel.jar, which Cargo.toml's
# [package.metadata.nsh.android] adds to the Android package.
set -eu
cd "$(dirname "$0")"
sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
platform=$(ls -d "$sdk"/platforms/android-* | sort -V | tail -1)
rm -rf build
mkdir -p build/classes
javac --release 11 -Xlint:-options -classpath "$platform/android.jar" -d build/classes src/app/splithello/*.java
jar cf build/tunnel.jar -C build/classes .
echo "ext/bypass-native/android/build/tunnel.jar"
