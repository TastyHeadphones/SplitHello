#!/bin/sh
# Builds the VPN extension for devices and the simulator into ios/build/,
# where nsh.json's "ios.extensions" picks it up.
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH" IPHONEOS_DEPLOYMENT_TARGET=15.0
app_id=$(plutil -extract id raw -o - nsh.json)
cargo build --quiet --release --manifest-path core/Cargo.toml --lib \
  --target aarch64-apple-ios --target aarch64-apple-ios-sim

# build SDK RUST_TARGET SWIFT_TARGET PLATFORM_NAME
build() {
  out="ios/build/$1/Tunnel.appex"
  rm -rf "$out"
  mkdir -p "$out"
  xcrun --sdk "$1" swiftc -O -module-name Tunnel -parse-as-library -application-extension \
    -target "$3" -import-objc-header ios/Tunnel/bypass_core.h \
    ios/Tunnel/PacketTunnelProvider.swift "core/target/$2/release/libbypass_core.a" \
    -framework NetworkExtension -Xlinker -e -Xlinker _NSExtensionMain -Xlinker -dead_strip \
    -o "$out/Tunnel"
  sed -e "s/@APP_ID@/$app_id/" -e "s/@PLATFORM@/$4/" ios/Tunnel/Info.plist > "$out/Info.plist"
  plutil -convert binary1 "$out/Info.plist"
  echo "$out"
}
build iphoneos aarch64-apple-ios arm64-apple-ios15.0 iPhoneOS
build iphonesimulator aarch64-apple-ios-sim arm64-apple-ios15.0-simulator iPhoneSimulator
