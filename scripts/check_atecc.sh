#!/usr/bin/env bash
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0
#
# Host checks for the secure element code. No hardware, no Zephyr.
#
# NORMAL FIRMWARE
# 1. Builds src/atecc608_proto.c with the system compiler, warnings as errors,
#    and runs tests/atecc608/proto_test.c against it (checksums, frames,
#    response parsing, configuration decoding, the console line, and the
#    command allow-list: exactly Info, Read of the configuration zone, Random,
#    Nonce 0x43 with 32 bytes, Sign 0xA0 on slot 0, GenKey 0x00 on slot 0).
# 2. Checks the structure the allow-list relies on: the protocol file has no
#    Zephyr dependency, the transport writes to the bus in one place only,
#    no public function accepts raw command bytes, and nothing in the normal
#    build's sources reaches the provisioning code.
# 3. Builds src/se_ble_proto.c the same way and runs
#    tests/atecc608/se_ble_test.c against it (the Bluetooth request and
#    response layouts of docs/SECURE-ELEMENT-BLE.md and the challenge digest,
#    with known-answer vectors), then checks that the Bluetooth layer reaches
#    the element only through the driver's fixed operations and signs only
#    the challenge digest.
#
# PROVISIONING BUILD (stage A, docs/secure-element/PROVISIONING-STAGE-A.md)
# 4. Generates the configuration image header for the invented example chip
#    (docs/secure-element/chip.example.txt) from the reviewed template, checks
#    that the generator refuses the example without --test and refuses a chip
#    file whose recorded values do not match, builds src/se_provision_proto.c
#    and runs tests/atecc608/se_prov_test.c against it (the image, its CRC,
#    the fifteen frames of the review and no others, the state classifier,
#    every refusal, against a simulated element).
# 5. Cross-checks every frame of both builds against an independent Python
#    computation (tests/atecc608/frames_check.py), and runs the signature
#    verifier's self-test (scripts/se_verify.py) if its library is installed.
set -euo pipefail
task_root="$(cd "$(dirname "$0")/.." && pwd)"
task_out="$(mktemp -d)"
trap 'rm -rf "$task_out"' EXIT

task_cc=("${CC:-cc}" -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -O1
  -fsanitize=address,undefined -fno-sanitize-recover=undefined
  -I "$task_root/inc" -I "$task_root/tests/atecc608" -I "$task_out")
task_python="${PYTHON:-python3}"
task_template="$task_root/docs/secure-element/dev-config-01.template.hex"
task_chip="$task_root/docs/secure-element/chip.example.txt"
# The filled image and header for the example chip, generated for this run.
task_hex="$task_out/example-image.hex"

"${task_cc[@]}" \
  "$task_root/src/atecc608_proto.c" "$task_root/tests/atecc608/proto_test.c" \
  -o "$task_out/proto-test"
"$task_out/proto-test"

task_fail() { echo "FAIL structure: $1" >&2; exit 1; }
# Source text with comment lines removed, for the checks that count code.
task_code() { grep -vE '^ *(/\*|\*)' "$1"; }
# Succeeds if a pattern occurs in code (comment lines are skipped) outside
# the provisioning-only sections of a file, i.e. outside
# "#ifdef CONFIG_HIDHOP_SE_PROVISION" ... "#endif".
task_outside_provision() {
  awk -v pat="$2" '
    /^#ifdef CONFIG_HIDHOP_SE_PROVISION/ { inside = 1; depth = 0; next }
    inside && /^#if/ { depth++ }
    inside && /^#endif/ { if (depth == 0) { inside = 0; next } depth-- }
    /^ *(\/\*|\*)/ { next }
    !inside && $0 ~ pat { print FILENAME ":" FNR ": " $0; found = 1 }
    END { exit found ? 0 : 1 }' "$1"
}

task_proto="$task_root/src/atecc608_proto.c"
task_bus="$task_root/src/atecc608.c"
task_headers=("$task_root/inc/atecc608.h" "$task_root/inc/atecc608_proto.h")

# The protocol logic must stay buildable (and so testable) off the device.
if grep -nE '#include *<(zephyr|tinycrypt)/|\bCONFIG_[A-Z]|\bk_[a-z_]+\(|\bi2c_(read|write|transfer)' "$task_proto"; then
  task_fail "atecc608_proto.c must not depend on Zephyr"
fi

# One bus write, in bus_write(); no other way to put bytes on the bus.
task_writes="$(task_code "$task_bus" | grep -cE '\bi2c_write\(' || true)"
[[ "$task_writes" == 1 ]] || task_fail "expected exactly one i2c_write( in atecc608.c, found $task_writes"
if grep -nE '\bi2c_(transfer|write_read|burst_write|reg_write|reg_update)[a-z_]*\(' "$task_bus"; then
  task_fail "atecc608.c may write to the bus only through bus_write()"
fi
# bus_write() is called for the wake pulse, a control byte, and a built
# command frame: three call sites plus its definition.
task_calls="$(task_code "$task_bus" | grep -cE '\bbus_write\(' || true)"
[[ "$task_calls" == 4 ]] || task_fail "expected 3 calls of bus_write() plus its definition, found $task_calls lines"
# transact() is the one caller that sends a command frame. In the normal
# build it is reached from command_once() only, whose frame comes from the
# allow-listed builder.
task_transacts="$(task_outside_provision "$task_bus" '[^a-z_]transact\\(' | wc -l | tr -d ' ' || true)"
[[ "$task_transacts" == 2 ]] || task_fail "expected transact() to be defined and called once outside the provisioning section, found $task_transacts lines"
task_builds="$(task_code "$task_bus" | grep -cE '\batecc608_build_command\(' || true)"
[[ "$task_builds" == 1 ]] || task_fail "expected one atecc608_build_command( call in atecc608.c, found $task_builds"

# Opcodes appear in one table, by name. A numeric opcode of a command that
# changes the element or that was not reviewed (Write, Lock, PrivWrite,
# DeriveKey, UpdateExtra, Counter, SelfTest, KDF, AES, CheckMac) must not
# appear in the normal driver at all. (ECDH's 0x43 cannot be on this list:
# the same value is the reviewed Nonce mode and a byte of the wake response.)
# This is a tripwire for a careless edit; the test above is the actual proof.
if grep -nEi '0x(12|17|46|1c|20|24|77|56|51|28)\b' "$task_proto" "$task_bus" "${task_headers[@]}"; then
  task_fail "an opcode outside the reviewed set appears in the driver sources"
fi
task_ops="$(grep -cE '\{ ATECC608_OP_[A-Z]+,' "$task_proto" || true)"
[[ "$task_ops" == 6 ]] || task_fail "expected six opcode table rows in atecc608_proto.c, found $task_ops"
# The three key-using commands have one mode each, written once.
grep -qE '^#define NONCE_MODE_DIGEST_TO_MSGDIGBUF 0x43$' "$task_proto" || task_fail "Nonce mode must be 0x43"
grep -qE '^#define SIGN_MODE_EXTERNAL_MSGDIGBUF 0xA0$' "$task_proto" || task_fail "Sign mode must be 0xA0"
grep -qE '^#define GENKEY_MODE_PUBLIC 0x00$' "$task_proto" || task_fail "GenKey mode must be 0x00"
grep -qE '^static const uint8_t key_slots\[\] = \{ ATECC608_SIGN_SLOT \};$' "$task_proto" \
  || task_fail "the key slot allow-list must hold exactly ATECC608_SIGN_SLOT"
grep -qE '^#define ATECC608_SIGN_SLOT 0$' "$task_root/inc/atecc608_proto.h" \
  || task_fail "ATECC608_SIGN_SLOT must be 0"

# No public entry point takes an opcode or a caller-built frame.
task_protos="$(grep -hE '^[a-z_][a-z0-9_ ]*[ *]atecc608_[a-z0-9_]+\(' "${task_headers[@]}")"
[[ -n "$task_protos" ]] || task_fail "found no function prototypes in the public headers"
if grep -Ei 'raw|opcode|mode|frame\b' <<<"$task_protos" | grep -v 'atecc608_build_'; then
  task_fail "the public headers must not expose a raw command interface"
fi

# The normal build contains no provisioning code. The provisioning sources
# are compiled only under the option, and the files every build compiles
# refer to them only inside sections that the option guards.
task_cmake="$task_root/CMakeLists.txt"
if task_outside_provision <(sed -e 's/^if(CONFIG_HIDHOP_SE_PROVISION)$/#ifdef CONFIG_HIDHOP_SE_PROVISION/' \
                                -e 's/^endif()$/#endif/' -e 's/^if(/#if(/' "$task_cmake") 'se_provision'; then
  task_fail "CMakeLists.txt compiles provisioning sources outside if(CONFIG_HIDHOP_SE_PROVISION)"
fi
for task_file in "$task_bus" "$task_root/src/jsonl_serial.c"; do
  if task_outside_provision "$task_file" 'se_prov|SE_PROV|se_provision'; then
    task_fail "$(basename "$task_file") refers to provisioning code outside its guarded section"
  fi
done
task_normal=("$task_proto" "${task_headers[@]}" "$task_root/src/se_ble_proto.c"
  "$task_root/src/se_service.c" "$task_root/inc/se_ble_proto.h" "$task_root/inc/se_service.h"
  "$task_root/inc/jsonl_serial.h" "$task_root/src/main.c")
for task_file in "${task_normal[@]}"; do
  # CONFIG_HIDHOP_SE_PROVISION itself may be tested (main.c does, to leave
  # Bluetooth off in the provisioning image); the code may not be named.
  if task_code "$task_file" | grep -nE 'se_prov_|SE_PROV_|se_provision|atecc608_prov'; then
    task_fail "$(basename "$task_file"), a source of the normal build, refers to provisioning code"
  fi
done

echo "atecc608 structure checks passed"

# The Bluetooth commands for the element: payload layouts and the digest.
"${task_cc[@]}" \
  "$task_root/src/se_ble_proto.c" "$task_root/src/atecc608_proto.c" \
  "$task_root/tests/atecc608/se_ble_test.c" \
  -o "$task_out/se-ble-test"
"$task_out/se-ble-test"

task_ble_proto="$task_root/src/se_ble_proto.c"
task_service="$task_root/src/se_service.c"
task_ble_files=("$task_ble_proto" "$task_service" "$task_root/inc/se_ble_proto.h" "$task_root/inc/se_service.h")

if grep -nE '#include *<(zephyr|tinycrypt)/|\bCONFIG_[A-Z]|\bk_[a-z_]+\(' "$task_ble_proto" "$task_root/inc/se_ble_proto.h"; then
  task_fail "se_ble_proto must not depend on Zephyr"
fi
# The Bluetooth layer adds no way to reach the element. It has no bus access
# of its own and builds no element command; it may call only the driver's
# fixed operations.
if grep -nE '\bi2c_[a-z_]+\(|drivers/i2c\.h|\bbus_write\(' "${task_ble_files[@]}"; then
  task_fail "the Bluetooth layer must not touch the bus"
fi
task_driver_calls="$(task_code "$task_service" | grep -ohE '\batecc608_[a-z0-9_]+\(' | sort -u | tr '\n' ' ')"
[[ "$task_driver_calls" == "atecc608_err_str( atecc608_identify( atecc608_public_key( atecc608_reviewed_sign_slot( atecc608_sign_digest( " ]] \
  || task_fail "se_service.c calls driver functions outside the expected set: $task_driver_calls"
if grep -nE '\batecc608_build_(command|control)\(' "${task_ble_files[@]}"; then
  task_fail "the Bluetooth layer must not build element commands"
fi
# The element signs one thing: the challenge digest. There is one call that
# signs, in the challenge backend, and the digest it passes is computed
# there by se_ble_challenge_digest(). Outside the driver itself, the only
# other caller is the provisioning build's sign test.
task_signs="$(task_code "$task_service" | grep -cE '\batecc608_sign_digest\(' || true)"
task_digests="$(task_code "$task_service" | grep -cE '\bse_ble_challenge_digest\(' || true)"
[[ "$task_signs" == 1 && "$task_digests" == 1 ]] \
  || task_fail "se_service.c must sign once, and only the challenge digest (sign calls: $task_signs, digest calls: $task_digests)"
grep -qE 'atecc608_sign_digest\(slot, digest, signature, &detail\)' "$task_service" \
  || task_fail "the one signing call must pass the locally computed digest"
task_other_signers="$(grep -lE '\batecc608_sign_digest\(' "$task_root"/src/*.c | xargs -n1 basename | sort | tr '\n' ' ')"
[[ "$task_other_signers" == "atecc608.c se_provision.c se_service.c " ]] \
  || task_fail "unexpected callers of atecc608_sign_digest(): $task_other_signers"
grep -qE 'slot != se_challenge_key_slot\(report\)' "$task_service" \
  || task_fail "the backends must refuse any slot but the reviewed one"

echo "secure element BLE structure checks passed"

# ---- Provisioning build ----------------------------------------------------
task_prov="$task_root/src/se_provision_proto.c"
task_gen="$task_root/scripts/gen_se_prov_image.py"

# The header holds a chip's serial number, so it is generated, never kept.
[[ ! -e "$task_root/inc/se_provision_image.h" ]] \
  || task_fail "inc/se_provision_image.h must not exist: the build generates it per chip"
"$task_python" -I "$task_gen" --test --hex-out "$task_hex" \
  "$task_template" "$task_chip" "$task_out/se_provision_image.h"
grep -qE '^#define SE_PROV_LOCK_CRC 0x5257u$' "$task_out/se_provision_image.h" \
  || task_fail "the example chip's lock CRC must be 0x5257"
if "$task_python" -I "$task_gen" "$task_template" "$task_chip" "$task_out/refused.h" 2>/dev/null; then
  task_fail "the generator must refuse the invented example chip without --test"
fi
sed 's/^lock_crc .*/lock_crc       5753/' "$task_chip" > "$task_out/wrong-crc.chip.txt"
if "$task_python" -I "$task_gen" --test "$task_template" "$task_out/wrong-crc.chip.txt" \
    "$task_out/refused.h" 2>/dev/null; then
  task_fail "the generator must refuse a chip file whose lock CRC does not match the image"
fi
sed 's/^image_sha256 .*/image_sha256   '"$(printf '0%.0s' {1..64})"'/' "$task_chip" > "$task_out/wrong-sha.chip.txt"
if "$task_python" -I "$task_gen" --test "$task_template" "$task_out/wrong-sha.chip.txt" \
    "$task_out/refused.h" 2>/dev/null; then
  task_fail "the generator must refuse a chip file whose image SHA-256 does not match"
fi
[[ ! -e "$task_out/refused.h" ]] || task_fail "a refused generation must not write a header"

"${task_cc[@]}" \
  "$task_prov" "$task_root/src/atecc608_proto.c" "$task_root/tests/atecc608/se_prov_test.c" \
  -o "$task_out/se-prov-test"
"$task_out/se-prov-test" "$task_hex"

for task_file in "$task_prov" "$task_root/inc/se_provision_proto.h"; do
  if task_code "$task_file" | grep -nE '#include *<(zephyr|tinycrypt)/|\bCONFIG_[A-Z]|\bk_[a-z_]+\(|\bi2c_'; then
    task_fail "se_provision_proto must not depend on Zephyr"
  fi
done
# Three opcodes, each defined once; the frame builder is the only function
# that writes an opcode into a frame.
task_prov_ops="$(grep -cE '^#define OP_[A-Z]+ 0x' "$task_prov" || true)"
[[ "$task_prov_ops" == 3 ]] || task_fail "expected three opcodes in se_provision_proto.c, found $task_prov_ops"
grep -qE '^#define OP_WRITE 0x12$' "$task_prov" && grep -qE '^#define OP_LOCK 0x17$' "$task_prov" \
  && grep -qE '^#define OP_GENKEY 0x40$' "$task_prov" || task_fail "provisioning opcodes must be Write, Lock, GenKey"
grep -qE '^#define LOCK_MODE_CONFIG_CRC_CHECKED 0x00$' "$task_prov" || task_fail "the lock mode must be 0x00"
grep -qE '^#define GENKEY_MODE_CREATE 0x04$' "$task_prov" || task_fail "the provisioning GenKey mode must be 0x04"
# No entry point of the provisioning module or its transport takes bytes to
# send: the firmware side passes a frame kind and an index.
task_prov_protos="$(grep -hE '^[a-z_][a-z0-9_ ]*[ *](se_prov|atecc608_prov|se_provision)_[a-z0-9_]+\(' \
  "$task_root/inc/se_provision.h" "$task_root/inc/se_provision_proto.h")"
[[ -n "$task_prov_protos" ]] || task_fail "found no provisioning prototypes"
if grep -Ei 'raw|opcode' <<<"$task_prov_protos"; then
  task_fail "the provisioning headers must not expose a raw command interface"
fi
grep -qE '!se_prov_frame_permitted\(frame, frame_len\)' "$task_bus" \
  || task_fail "the provisioning transport must check each frame before sending it"
# Stage B is not here: no code names a data-zone write, the data-zone lock,
# a slot lock or the commands it needs. A tripwire only; the frame sweep in
# the test above is the proof that no such frame can be built.
for task_file in "$task_prov" "$task_root/src/se_provision.c" "$task_root/inc/se_provision.h" \
    "$task_root/inc/se_provision_proto.h"; do
  if task_code "$task_file" | grep -nEi 'privwrite|updateextra|checkmac|gendig|zone_data|zone_otp|lock_data|lock_slot|lock_value *=|encrypt'; then
    task_fail "$(basename "$task_file") mentions a stage B operation"
  fi
done

echo "secure element provisioning structure checks passed"

"$task_out/proto-test" --dump > "$task_out/proto-frames.txt"
"$task_out/se-prov-test" --dump > "$task_out/prov-frames.txt"
"$task_out/se-prov-test" --replies "$task_hex" > "$task_out/prov-replies.txt"
"$task_python" -I "$task_root/tests/atecc608/frames_check.py" "$task_hex" \
  "$task_out/proto-frames.txt" "$task_out/prov-frames.txt" "$task_out/prov-replies.txt"

if "$task_python" -I -c 'import cryptography' 2>/dev/null; then
  "$task_python" -I "$task_root/scripts/se_verify.py" --self-test
else
  echo "se_verify self-test SKIPPED: the Python package 'cryptography' is not installed"
fi
