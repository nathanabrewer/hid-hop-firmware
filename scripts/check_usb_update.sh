#!/usr/bin/env bash
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0
#
# Checks a signed Stick A build from its outputs. No hardware.
#
#   scripts/check_usb_update.sh [build-dir]        default: build-stick-a-usbdfu
#
# The signing key is taken from HIDHOP_SIGNING_KEY, or the development key's
# usual place. The checks themselves, and what each one proves, are listed at
# the top of scripts/check_usb_update.py.
set -euo pipefail
task_root="$(cd "$(dirname "$0")/.." && pwd)"
task_build="${1:-$task_root/build-stick-a-usbdfu}"
task_key="${HIDHOP_SIGNING_KEY:-$HOME/.hidhop-keys/stick-a-dev-ecdsa-p256.pem}"
task_ncs="${NCS_ROOT:-$HOME/ncs}"
# imgtool needs the SDK's Python packages; the toolchain's interpreter has them.
task_python="${PYTHON:-/opt/nordic/ncs/toolchains/v2.3.0/bin/python3}"

[[ -d "$task_build/mcuboot" ]] || { echo "not a bootloader build: $task_build" >&2; exit 2; }
[[ -f "$task_key" ]] || { echo "signing key not found: $task_key" >&2; exit 2; }

exec "$task_python" -I "$task_root/scripts/check_usb_update.py" "$task_build" \
  --key "$task_key" \
  --imgtool "$task_ncs/bootloader/mcuboot/scripts/imgtool.py" \
  --repo "$task_root"
