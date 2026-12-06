#!/usr/bin/env bash
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0
#
# Host checks for key slots from the phone. No hardware, no Zephyr.
#
# 1. Builds src/fido_slots.c (the protocol's state machine) with the system
#    compiler, warnings as errors, under the address and undefined-behaviour
#    sanitizers, and runs tests/fido_slots/slots_test.c against it: the
#    timers and limits, a press made before BEGIN, the 1.5 s dwell, the
#    erase hold, the owner losing a gate mid-op, a refusal for every gate,
#    ownership per connection, the sticky UNAVAILABLE, the contribution
#    (exactly 32 bytes or none, zeroised), the limit on unpressed BEGINs,
#    the quiet time after a FIDO press wait, conflicts with FIDO requests,
#    LOAD and development builds refused, a wrapped clock, info version 3
#    (each connection's own op and begin_id), the dwell after a FIDO request
#    cancels an op's wait, the pairing quiet time after any wait ends, every
#    cause of an unpressed BEGIN, the phone's PIN request refused while a
#    change is live, the power-up log check refusing BEGIN, a computer's
#    request in flight ending the wait, a declined erase counted, BEGINs
#    refused by the limit counted, the counts a restart would clear, the
#    pairing hold held off from the queued BEGIN, the debounced button,
#    and a long random run checked against the protocol's invariants.
# 2. Checks the structure the review relies on (K14 and the gates): the
#    state machine stays off Zephyr, each slot call into the authenticator
#    has one call site, on the FIDO worker, the commands reach the state
#    machine only through the Bluetooth service, a development build refuses
#    every command, the service asks for an authenticated link, the worker
#    and main.c use the state machine's answers where they decide (the
#    phone's request, the pairing hold, the power-up check, the restart,
#    the signing session's press, the debounced button), the reads take
#    the factory-PIN gate, and the sources build only where FIDO2 does.
set -euo pipefail
task_root="$(cd "$(dirname "$0")/.." && pwd)"
task_out="$(mktemp -d)"
trap 'rm -rf "$task_out"' EXIT

task_cc=("${CC:-cc}" -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -O1
  -fsanitize=address,undefined -fno-sanitize-recover=undefined
  -I "$task_root/inc")

"${task_cc[@]}" \
  "$task_root/src/fido_slots.c" "$task_root/tests/fido_slots/slots_test.c" \
  -o "$task_out/slots-test"
"$task_out/slots-test"

task_fail() { echo "FAIL structure: $1" >&2; exit 1; }

task_sm="$task_root/src/fido_slots.c"
task_sm_h="$task_root/inc/fido_slots.h"
task_gatt="$task_root/src/fido_slots_gatt.c"
task_worker="$task_root/src/fido2_usb.c"

if grep -nE '#include *<zephyr/|\bCONFIG_[A-Z]|\bk_[a-z_]+\(|\bbt_[a-z_]+\(' "$task_sm" "$task_sm_h"; then
  task_fail "fido_slots must not depend on Zephyr"
fi

# The authenticator's slot calls: one call site each, in the FIDO worker
# (review K14). Declarations are the lines starting with `extern`.
for task_fn in hidhop_fido_slot_apply hidhop_fido_slot_allowed hidhop_fido_slot_state; do
  task_sites="$(grep -rnE "\\b${task_fn}\\(" "$task_root/src" "$task_root/inc" | grep -vE ':[0-9]+: *extern ' || true)"
  task_count="$(printf '%s' "$task_sites" | grep -c . || true)"
  if [ "$task_count" != "1" ]; then
    printf '%s\n' "$task_sites" >&2
    task_fail "$task_fn must have exactly one call site (found $task_count)"
  fi
  case "$task_sites" in
    "$task_worker":*) ;;
    *) task_fail "$task_fn must be called only from src/fido2_usb.c" ;;
  esac
done

# A command reaches the state machine only through the Bluetooth service;
# the worker's calls are the worker's own. Nothing else touches it.
task_users="$(grep -rlE '\bfs_[a-z_]+\(|\bfido_slots_(lock|unlock|owner_gates|begin_decided)\(' "$task_root/src" | sort)"
task_expected="$(printf '%s\n' "$task_worker" "$task_sm" "$task_gatt" | sort)"
if [ "$task_users" != "$task_expected" ]; then
  printf '%s\n' "$task_users" >&2
  task_fail "only fido2_usb.c, fido_slots.c and fido_slots_gatt.c may use the key slot state"
fi
task_cmd_sites="$(grep -rlE '\bfs_command\(' "$task_root/src" | sort)"
if [ "$task_cmd_sites" != "$(printf '%s\n' "$task_sm" "$task_gatt" | sort)" ]; then
  task_fail "fs_command may be called only by the Bluetooth service"
fi
if grep -nE '\bfs_command\(|\bfs_begin_answer\(|\bfs_info\(|\bfs_disconnected\(' "$task_worker"; then
  task_fail "the FIDO worker must not take the Bluetooth side's calls"
fi
if grep -nE '\bfs_worker\(|\bfs_applied\(' "$task_gatt"; then
  task_fail "the Bluetooth service must not run the worker's side"
fi

# A build where a serial line counts as a press refuses every command.
grep -qF 'fs_init(&slots, IS_ENABLED(CONFIG_HIDHOP_FIDO2_DEV_TOUCH), 0U);' "$task_gatt" ||
  task_fail "fs_init must be given IS_ENABLED(CONFIG_HIDHOP_FIDO2_DEV_TOUCH)"
# begin_id starts from the random source, seeded by the worker before its
# loop (where the first BEGIN can be accepted), not at SYS_INIT.
grep -q 'sys_csrand_get(&seed, sizeof(seed))' "$task_gatt" ||
  task_fail "begin_id must start from the random source"
grep -qF '(void)fs_seed_begin_id(&slots, seed);' "$task_gatt" ||
  task_fail "the seed must go through fs_seed_begin_id"
task_seed_line=$(grep -nF 'fido_slots_seed();' "$task_worker" | head -1 | cut -d: -f1)
task_loop_line=$(awk '/^static void worker\(/ { w = 1 } w && /while \(true\) \{/ { print NR; exit }' "$task_worker")
if [ -z "$task_seed_line" ] || [ -z "$task_loop_line" ] || [ "$task_seed_line" -ge "$task_loop_line" ]; then
  task_fail "the worker must seed begin_id before its loop"
fi
[ "$(grep -cE '\bfs_init\(' "$task_gatt")" = "1" ] || task_fail "fs_init must be called once"

# The service: write with response only, no read, authenticated permissions
# only, and every handler checks the link itself.
if grep -nE 'BT_GATT_CHRC_WRITE_WITHOUT_RESP|BT_GATT_PERM_(READ|WRITE)(_ENCRYPT)?\b|BT_GATT_CHRC_NOTIFY' "$task_gatt"; then
  task_fail "the key slot service allows only authenticated reads and writes with response"
fi
[ "$(grep -c 'BT_GATT_CHRC_WRITE,' "$task_gatt")" = "1" ] || task_fail "one write characteristic"
[ "$(grep -c 'BT_GATT_PERM_WRITE_AUTHEN' "$task_gatt")" = "1" ] || task_fail "the command needs an authenticated link"
[ "$(grep -c 'BT_GATT_PERM_READ_AUTHEN' "$task_gatt")" = "2" ] || task_fail "info and count need an authenticated link"
[ "$(grep -c 'if (!link_ok(conn)) {' "$task_gatt")" = "3" ] || task_fail "every handler checks the link"
grep -q 'info.security.level < BT_SECURITY_L4' "$task_gatt" || task_fail "the link must be level 4"
grep -q 'bt_foreach_bond(' "$task_gatt" || task_fail "the peer must be bonded"

# Where the worker and main.c decide (R39): the phone's request for a press
# is refused while a change is live; the pairing hold leaves alone a press
# within 3 s of a slot wait; the power-up record check runs after the key
# store is up and feeds every BEGIN decision.
grep -q 'if (hidhop_fido_waiting() || slot_change_live) {' "$task_worker" ||
  task_fail "the phone's request for a press must be refused while a key slot change is live"
grep -q 'slot_change_live = fs_change_live(s);' "$task_worker" ||
  task_fail "the worker must follow the change's phase"
grep -q 'fido_slots_note_pairing(in.now);' "$task_worker" ||
  task_fail "the worker must publish the pairing quiet time"
grep -q 'bool fido2_usb_slot_wait_recent(void) { return fido_slots_pairing_blocked(); }' "$task_worker" ||
  task_fail "main.c must see the published pairing quiet time"
grep -q 'if (fido2_usb_waiting_for_touch() || fido2_usb_slot_wait_recent()) {' "$task_root/src/main.c" ||
  task_fail "the pairing hold must leave a key slot press alone"
grep -q 'in.log_unchecked = slot_log_unchecked;' "$task_worker" ||
  task_fail "the power-up record check must reach the BEGIN decision"
task_boot_line="$(grep -n 'if (!hidhop_fido_boot(' "$task_worker" | cut -d: -f1)"
task_check_line="$(grep -n '^    check_slot_record();' "$task_worker" | cut -d: -f1)"
{ [ -n "$task_boot_line" ] && [ -n "$task_check_line" ] && [ "$task_check_line" -gt "$task_boot_line" ]; } ||
  task_fail "the key slot record check must run after hidhop_fido_boot"
grep -q '^static bool slot_log_unchecked = true;' "$task_worker" ||
  task_fail "no key slot change may begin before the record check has passed"
grep -q 'if (slot_check_skipped && slots_now\[2\] == 0U) {' "$task_worker" ||
  task_fail "a record check skipped for a failed key store must be made once it reads again"

# R40. K-C1: a computer's request in flight ends an op's wait.
grep -qF 'in.fido_busy = hidhop_fido_busy() || hidhop_fido_waiting() || hidhop_fido_waiting_for_uv();' "$task_worker" ||
  task_fail "the worker must report a computer's request in flight"
grep -qF 'in.conflict = in.other_wait || in.fido_busy || atomic_get(&phone_state) != 0;' "$task_worker" ||
  task_fail "conflict must cover every FIDO request"
# K-C2: a press no FIDO request waits for ends the signing session, a key
# slot wait or not.
grep -qF 'if (!hidhop_fido_waiting() && !hidhop_fido_waiting_for_uv() && !phone_parked) {' "$task_worker" ||
  task_fail "a press must end the signing session during a key slot wait too"
if grep -nB3 'hidhop_fido_session_button(' "$task_worker" | grep -q 'slot_wait'; then
  task_fail "a key slot wait must not keep a press from ending the signing session"
fi
# K-C6: every press decision sees the debounced level.
grep -qF 'bool down = fs_debounce(&button_debounce, gpio_pin_get_dt(&fido_button) > 0,' "$task_worker" ||
  task_fail "the worker's button must be debounced"
grep -qF 'in.button = button_was_down;' "$task_worker" ||
  task_fail "the key slot press must use the debounced level"
[ "$(grep -c 'gpio_pin_get_dt(&fido_button)' "$task_worker")" = "3" ] ||
  task_fail "the raw button may be read only by the debouncer, at start-up and at the BEGIN claim"
# K-C5: a queued BEGIN holds off the pairing hold before the worker's turn.
task_queued_line="$(grep -n 'k_sem_reset(&begin_decided);' "$task_gatt" | cut -d: -f1)"
task_note_line="$(grep -n '^    note_pairing(now);' "$task_gatt" | head -1 | cut -d: -f1)"
task_unlock_line="$(awk -v from="$task_queued_line" 'NR > from && /k_mutex_unlock\(&slots_lock\);/ { print NR; exit }' "$task_gatt")"
{ [ -n "$task_queued_line" ] && [ -n "$task_note_line" ] && [ -n "$task_unlock_line" ] &&
  [ "$task_note_line" -gt "$task_queued_line" ] && [ "$task_note_line" -lt "$task_unlock_line" ]; } ||
  task_fail "the Bluetooth side must publish the pairing hold as it queues a BEGIN, under the lock"
# K-C7: the reads take the factory-PIN gate as well as the session.
grep -qF 'return g.session && !g.factory_pin;' "$task_gatt" || task_fail "reads need gates 2 and 3"
[ "$(grep -c 'bool allowed = reads_allowed(conn);' "$task_gatt")" = "2" ] ||
  task_fail "info and count must both take gates 2 and 3"
# K-C4: the count read shows the BEGINs the limit refused too.
grep -qF 'sys_put_le32(fs_unanswered_total(&slots), count);' "$task_gatt" ||
  task_fail "4103 must count the BEGINs the limit refused"
# The per-connection records are never all taken.
grep -qF 'BUILD_ASSERT(CONFIG_BT_MAX_CONN <= FS_CONNS' "$task_gatt" ||
  task_fail "FS_CONNS must cover every connection"
# K-C3: the session's restart is refused while the limit or the count
# holds anything.
task_main="$task_root/src/main.c"
task_case_line="$(grep -n 'case CMD_REBOOT:' "$task_main" | cut -d: -f1)"
task_held_line="$(grep -n 'if (fido2_usb_slot_counts_held()) {' "$task_main" | cut -d: -f1)"
task_reboot_line="$(awk -v from="$task_case_line" 'NR > from && /sys_reboot\(/ { print NR; exit }' "$task_main")"
{ [ -n "$task_case_line" ] && [ -n "$task_held_line" ] && [ -n "$task_reboot_line" ] &&
  [ "$task_held_line" -gt "$task_case_line" ] && [ "$task_held_line" -lt "$task_reboot_line" ]; } ||
  task_fail "the session's restart must be refused while the key slot counts hold anything"

# Built only where FIDO2 is.
task_lists="$(grep -rlE 'fido_slots(_gatt)?\.c' "$task_root/CMakeLists.txt" "$task_root/cmake" || true)"
[ "$task_lists" = "$task_root/cmake/fido2.cmake" ] ||
  task_fail "the key slot sources must be listed only in cmake/fido2.cmake"

echo "key slot protocol checks passed"
