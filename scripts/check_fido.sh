#!/usr/bin/env bash
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
task_root="$(cd "$(dirname "$0")/.." && pwd)"
task_toolchain="${HIDHOP_RUST_TOOLCHAIN:-stable}"
export RUSTC="$(rustup which --toolchain "$task_toolchain" rustc)"
export RUSTDOC="$(rustup which --toolchain "$task_toolchain" rustdoc)"
# A system Rust (e.g. Homebrew) earlier on PATH would otherwise supply cargo,
# clippy and rustdoc from a different compiler version than RUSTC.
export PATH="$(dirname "$RUSTC"):$PATH"
export CARGO_TARGET_DIR="$task_root/fido/target"
task_cargo=(rustup run "$task_toolchain" cargo)
"${task_cargo[@]}" fmt --manifest-path "$task_root/fido/Cargo.toml" --all -- --check
"${task_cargo[@]}" test --manifest-path "$task_root/fido/Cargo.toml" --locked
"${task_cargo[@]}" clippy --manifest-path "$task_root/fido/Cargo.toml" --locked --workspace --all-targets -- -D warnings
"${task_cargo[@]}" clippy --manifest-path "$task_root/fido/Cargo.toml" --locked -p hidhop-fido-ffi \
  --features host-sim,test-phone-uv --all-targets -- -D warnings
# The library as the firmware builds it (default features): no entry point
# through which a phone's own word could count as user verification.
"${task_cargo[@]}" build --manifest-path "$task_root/fido/Cargo.toml" --locked --release -p hidhop-fido-ffi
task_symbols="$(nm -g "$CARGO_TARGET_DIR/release/libhidhop_fido_ffi.a" 2>/dev/null || true)"
grep -Eq ' T _?hidhop_fido_receive$' <<<"$task_symbols" || { echo "nm found no FFI symbols"; exit 1; }
if grep -E ' T _?hidhop_fido_(set_uv_available|uv_result|uv_prompt)$' <<<"$task_symbols"; then
  echo "phone verification entry points are in the firmware's build of the library"; exit 1
fi
echo "firmware build of the library: no phone verification entry points"
# The C ABI tests also drive the authenticator's built-in UV logic, so they
# link the host-test build.
"${task_cargo[@]}" build --manifest-path "$task_root/fido/Cargo.toml" --locked --release -p hidhop-fido-ffi \
  --features test-phone-uv
task_link_flags=()
if [[ "$(uname -s)" == Linux ]]; then task_link_flags=(-ldl -lpthread -lm); fi
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror "$task_root/fido/ffi/tests/abi.c" \
  "$CARGO_TARGET_DIR/release/libhidhop_fido_ffi.a" "${task_link_flags[@]}" \
  -o "$CARGO_TARGET_DIR/abi-test"
"$CARGO_TARGET_DIR/abi-test"
if [[ -n "${FIDO_PYTHON:-}" ]]; then
  "${task_cargo[@]}" run --manifest-path "$task_root/fido/Cargo.toml" --locked --quiet \
    -p hidhop-fido-protocol --example get_info | "$FIDO_PYTHON" "$task_root/scripts/check_fido_info.py"
  # The FFI crate as a host shared library with simulated storage, driven by
  # python-fido2 over CTAPHID reports (PIN, passkeys, hmac-secret, reset...).
  task_sim_dir="$CARGO_TARGET_DIR/host-sim"
  CARGO_TARGET_DIR="$task_sim_dir" "${task_cargo[@]}" rustc --manifest-path "$task_root/fido/Cargo.toml" \
    --locked --release --quiet -p hidhop-fido-ffi --features host-sim,test-phone-uv --crate-type cdylib
  task_sim_lib="$task_sim_dir/release/libhidhop_fido_ffi.dylib"
  if [[ "$(uname -s)" != Darwin ]]; then task_sim_lib="$task_sim_dir/release/libhidhop_fido_ffi.so"; fi
  "$FIDO_PYTHON" -I "$task_root/scripts/fido2_host_interop.py" "$task_sim_lib"
  # The reference RFC 9421 verifiers (signing console service and demo).
  "$FIDO_PYTHON" -I "$task_root/tests/signing/verifier_test.py"
fi
