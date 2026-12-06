#!/usr/bin/env bash
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0
#
# Host checks for the status light. No hardware, no Zephyr.
#
# 1. Builds src/status_light_logic.c with the system compiler, warnings as
#    errors, and runs tests/status_light/logic_test.c against it: every state
#    in every mode with motion on and reduced (the tables of
#    docs/STATUS-LIGHT.md); the default settings against the light as it was
#    before it became adjustable, millisecond by millisecond; dark giving no
#    light for any input; reduced motion never changing over time; the stored
#    bytes; and the Bluetooth request and answer frames.
# 2. Checks the structure those results rely on: the logic has no Zephyr
#    dependency, the device side takes every level it shows from the logic,
#    and the commands exist only in builds that have the light.
set -euo pipefail
task_root="$(cd "$(dirname "$0")/.." && pwd)"
task_out="$(mktemp -d)"
trap 'rm -rf "$task_out"' EXIT

task_cc=("${CC:-cc}" -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -O1
  -fsanitize=address,undefined -fno-sanitize-recover=undefined
  -I "$task_root/inc")

"${task_cc[@]}" \
  "$task_root/src/status_light_logic.c" "$task_root/tests/status_light/logic_test.c" \
  -o "$task_out/logic-test"
"$task_out/logic-test"

task_fail() { echo "FAIL structure: $1" >&2; exit 1; }
# Source text with comment lines removed, for the checks that count code.
task_code() { grep -vE '^ *(/\*|\*)' "$1"; }

task_logic="$task_root/src/status_light_logic.c"
task_logic_h="$task_root/inc/status_light_logic.h"
task_device="$task_root/src/status_light.c"

# The logic must stay buildable (and so testable) off the device.
if grep -nE '#include *<zephyr/|\bCONFIG_[A-Z]|\bk_[a-z_]+\(|\bpwm_[a-z_]+\(' "$task_logic" "$task_logic_h"; then
  task_fail "status_light_logic must not depend on Zephyr"
fi

# The device side decides nothing about appearance: it shows what the logic
# returns (one call), plus "off" when the outputs are first prepared. A
# level written as a number here would be a look the tests never saw.
task_shows="$(task_code "$task_device" | grep -E '\bshow\(' | grep -vE '^static void show\(' || true)"
task_expected='    show(0U, 0U);
    show(levels.white, levels.red);'
[[ "$task_shows" == "$task_expected" ]] \
  || task_fail "status_light.c must show only what status_light_levels() returns: $task_shows"
task_level_calls="$(task_code "$task_device" | grep -cE '\bstatus_light_levels\(' || true)"
[[ "$task_level_calls" == 1 ]] || task_fail "expected one status_light_levels( call in status_light.c, found $task_level_calls"
task_pwm="$(task_code "$task_device" | grep -cE '\bpwm_set[a-z_]*\(' || true)"
[[ "$task_pwm" == 1 ]] || task_fail "expected one PWM write in status_light.c, found $task_pwm"

# Settings take effect only after they were stored.
grep -qE 'if \(!config_set_light_settings\(stored\)\) \{' "$task_device" \
  || task_fail "status_light_set_settings() must store before applying"

# The commands exist only where the light does: every use of the device-side
# interface in the files all boards compile sits inside the option's guard,
# so the other boards answer "unknown command" and behave as before.
for task_file in "$task_root/src/main.c" "$task_root/src/jsonl_serial.c" "$task_root/src/gpio_control.c"; do
  if awk '
      /^#ifdef CONFIG_HIDHOP_STATUS_LIGHT/ { inside = 1; depth = 0; next }
      inside && /^#if/ { depth++ }
      inside && /^#else/ && depth == 0 { inside = 0; next }
      inside && /^#endif/ { if (depth == 0) { inside = 0; next } depth-- }
      /^ *(\/\*|\*)/ { next }
      !inside && /status_light_|CMD_LIGHT_|light_(report|set_command|field)\(/ { print FILENAME ":" FNR ": " $0; found = 1 }
      END { exit found ? 0 : 1 }' "$task_file"; then
    task_fail "$(basename "$task_file") uses the status light outside #ifdef CONFIG_HIDHOP_STATUS_LIGHT"
  fi
done
grep -qE '^if\(CONFIG_HIDHOP_STATUS_LIGHT\)$' "$task_root/CMakeLists.txt" \
  && grep -qE '^    target_sources\(app PRIVATE src/status_light\.c src/status_light_logic\.c\)$' "$task_root/CMakeLists.txt" \
  || task_fail "the status light sources must be compiled only under CONFIG_HIDHOP_STATUS_LIGHT"

# The command numbers are not exempt from the session check.
if grep -nE 'CMD_LIGHT_' "$task_root/src/security.c"; then
  task_fail "the light commands must stay session-gated"
fi

echo "status light structure checks passed"
