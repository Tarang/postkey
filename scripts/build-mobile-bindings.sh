#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

FFI_CRATE="postkey-ffi"
FFI_DIR="$ROOT_DIR/crates/postkey-ffi"
GEN_SWIFT="$FFI_DIR/generated/swift"
GEN_KOTLIN="$FFI_DIR/generated/kotlin"
BUILD_DIR="$FFI_DIR/build"

mkdir -p "$GEN_SWIFT" "$GEN_KOTLIN" "$BUILD_DIR"

echo "==> [1/4] Building host cdylib for UniFFI metadata extraction"
cargo build -p "$FFI_CRATE" --lib

if [[ "$(uname -s)" == "Darwin" ]]; then
  HOST_LIB="$ROOT_DIR/target/debug/libpostkey_ffi.dylib"
else
  HOST_LIB="$ROOT_DIR/target/debug/libpostkey_ffi.so"
fi

echo "==> [2/4] Generating Swift and Kotlin UniFFI bindings"
cargo run -p "$FFI_CRATE" --features bindgen-cli --bin uniffi-bindgen -- generate \
  --library "$HOST_LIB" \
  --language swift \
  --config "$FFI_DIR/uniffi.toml" \
  --out-dir "$GEN_SWIFT"

cargo run -p "$FFI_CRATE" --features bindgen-cli --bin uniffi-bindgen -- generate \
  --library "$HOST_LIB" \
  --language kotlin \
  --config "$FFI_DIR/uniffi.toml" \
  --out-dir "$GEN_KOTLIN"

echo "Generated Swift bindings in:  $GEN_SWIFT"
echo "Generated Kotlin bindings in: $GEN_KOTLIN"

if [[ "${SKIP_CROSS_COMPILE:-0}" == "1" ]]; then
  echo "==> SKIP_CROSS_COMPILE=1 set; skipping iOS/Android target builds."
  exit 0
fi

echo "==> [3/4] Checking iOS cross-compilation (aarch64-apple-ios, aarch64-apple-ios-sim)"
if [[ "$(uname -s)" == "Darwin" ]]; then
  if [[ -d "/Applications/Xcode.app/Contents/Developer" ]]; then
    export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
  fi
  INSTALLED_TARGETS="$(rustup target list --installed || true)"
  if echo "$INSTALLED_TARGETS" | grep -q "aarch64-apple-ios" && echo "$INSTALLED_TARGETS" | grep -q "aarch64-apple-ios-sim"; then
    cargo build -p "$FFI_CRATE" --lib --release --target aarch64-apple-ios
    cargo build -p "$FFI_CRATE" --lib --release --target aarch64-apple-ios-sim

    if command -v xcodebuild >/dev/null 2>&1 && xcodebuild -version >/dev/null 2>&1; then
      HEADERS_DIR="$BUILD_DIR/ios-headers"
      rm -rf "$HEADERS_DIR" "$BUILD_DIR/PostkeyCore.xcframework"
      mkdir -p "$HEADERS_DIR"
      cp "$GEN_SWIFT"/*.h "$HEADERS_DIR/" 2>/dev/null || true
      if [[ -f "$GEN_SWIFT/PostkeyCoreFFI.modulemap" ]]; then
        cp "$GEN_SWIFT/PostkeyCoreFFI.modulemap" "$HEADERS_DIR/module.modulemap"
      elif [[ -f "$GEN_SWIFT/postkey_ffiFFI.modulemap" ]]; then
        cp "$GEN_SWIFT/postkey_ffiFFI.modulemap" "$HEADERS_DIR/module.modulemap"
      fi
      xcodebuild -create-xcframework \
        -library "$ROOT_DIR/target/aarch64-apple-ios/release/libpostkey_ffi.a" \
        -headers "$HEADERS_DIR" \
        -library "$ROOT_DIR/target/aarch64-apple-ios-sim/release/libpostkey_ffi.a" \
        -headers "$HEADERS_DIR" \
        -output "$BUILD_DIR/PostkeyCore.xcframework"
      echo "Built XCFramework: $BUILD_DIR/PostkeyCore.xcframework"
    else
      echo "Note: xcodebuild unavailable; staticlibs built under target/aarch64-apple-ios*/release/."
    fi
  else
    echo "Skipping iOS cross-compile (install targets aarch64-apple-ios and aarch64-apple-ios-sim)."
  fi
fi

echo "==> [4/4] Checking Android cross-compilation (aarch64-linux-android, 16 KB page-size aligned)"
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  LATEST_NDK="$(ls -d "$HOME/Library/Android/sdk/ndk/"* 2>/dev/null | sort -V | tail -n 1 || true)"
  if [[ -n "$LATEST_NDK" ]]; then
    export ANDROID_NDK_HOME="$LATEST_NDK"
  fi
fi

if command -v cargo-ndk >/dev/null 2>&1 && [[ -n "${ANDROID_NDK_HOME:-}" ]] && [[ -d "$ANDROID_NDK_HOME" ]]; then
  echo "Using ANDROID_NDK_HOME=$ANDROID_NDK_HOME"
  # 16 KB ELF page-size compliance for Android 15+ devices
  RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384" \
    cargo ndk -t arm64-v8a -o "$BUILD_DIR/jniLibs" build -p "$FFI_CRATE" --lib --release
  echo "Built 16 KB page-aligned Android lib: $BUILD_DIR/jniLibs/arm64-v8a/libpostkey_ffi.so"
else
  echo "Skipping Android cross-compile (cargo-ndk or ANDROID_NDK_HOME not found)."
fi
