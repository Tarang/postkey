#!/usr/bin/env bash
set -euo pipefail

# Builds crates/postkey-ffi for Android with strict 16 KB ELF page-size alignment
# and installs libpostkey_ffi.so into app/src/main/jniLibs/.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${ANDROID_DIR}/../.." && pwd)"

export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-${HOME}/Library/Android/sdk/ndk/30.0.16248370}"
export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"

JNI_OUT="${ANDROID_DIR}/app/src/main/jniLibs"
mkdir -p "${JNI_OUT}"

echo "Building postkey-ffi for Android (arm64-v8a) with 16 KB page-size alignment..."
cargo ndk \
  --manifest-path "${REPO_ROOT}/crates/postkey-ffi/Cargo.toml" \
  -t arm64-v8a \
  -p 30 \
  -o "${JNI_OUT}" \
  build --release

# Verify 16 KB alignment of every generated .so using NDK llvm-readelf
READELF="$(find "${ANDROID_NDK_HOME}" -name llvm-readelf -type f | head -n 1)"
if [[ -z "${READELF}" ]]; then
  echo "ERROR: llvm-readelf not found in ${ANDROID_NDK_HOME}" >&2
  exit 1
fi

for so in $(find "${JNI_OUT}" -name "*.so"); do
  echo "Checking 16 KB LOAD alignment: ${so}"
  "${READELF}" -lW "${so}" | awk '/^  LOAD/ {
    align = $NF;
    gsub(/^0x/, "", align);
    val = strtonum("0x" align);
    if (val < 16384 || val % 16384 != 0) {
      printf("FAIL: %s has LOAD alignment 0x%s (< 0x4000)\n", so, align) > "/dev/stderr";
      exit 1;
    }
  }' so="${so}"
done
echo "All Android native libraries verified 16 KB page-size compliant."
