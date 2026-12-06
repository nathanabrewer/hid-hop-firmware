#!/usr/bin/env bash
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0
#
# Host checks for the sign-in log store. No hardware, no Zephyr.
#
# 1. Builds src/fido_log_store.c with the system compiler, warnings as
#    errors, under the address and undefined-behaviour sanitizers, and runs
#    tests/fido_log/store_test.c against it: the ring and its recovery from
#    the records, the boot counter written first, sessions, bursts and the
#    silent-site list, folding, the ninth site, the power-up gate, both
#    back-offs across power cycles, a PIN loop, a flood of 100,000 requests,
#    a power cut (before and after the write lands) and a failed write at
#    every write of a mixed run, the update counter after a failed update,
#    older firmware writing into the ring, and the development clear.
#    The design is docs/AUDIT-LOG-TOUCHLESS.md.
# 2. Checks that the store stays buildable (and so testable) off the device.
set -euo pipefail
task_root="$(cd "$(dirname "$0")/.." && pwd)"
task_out="$(mktemp -d)"
trap 'rm -rf "$task_out"' EXIT

task_cc=("${CC:-cc}" -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -O1
  -fsanitize=address,undefined -fno-sanitize-recover=undefined
  -I "$task_root/inc")

"${task_cc[@]}" \
  "$task_root/src/fido_log_store.c" "$task_root/tests/fido_log/store_test.c" \
  -o "$task_out/store-test"
"$task_out/store-test"

task_fail() { echo "FAIL structure: $1" >&2; exit 1; }

task_store="$task_root/src/fido_log_store.c"
task_store_h="$task_root/inc/fido_log_store.h"
if grep -nE '#include *<zephyr/|\bCONFIG_[A-Z]|\bk_[a-z_]+\(|\bsettings_[a-z_]+\(' "$task_store" "$task_store_h"; then
  task_fail "fido_log_store must not depend on Zephyr"
fi

echo "sign-in log store checks passed"
