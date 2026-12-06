#!/usr/bin/env bash
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0
#
# Send a firmware image to a HID-HOP Pro that is in USB update mode.
#
#   scripts/usb-update.sh <image.bin>            send, then restart the stick
#   scripts/usb-update.sh --list                 show what the stick reports
#
# Put the stick in update mode first: hold its button while plugging it in.
# The white LED stays on at full brightness and the computer sees a USB
# device named "HID-HOP Pro update mode".
#
# The bootloader accepts any upload into the application slot, and starts
# what is there only if its signature checks out against the key built into
# the bootloader. This script therefore cannot install unsigned firmware; a
# rejected image simply leaves the stick in update mode.
#
# Uses scripts/usb_update_send.py, which needs pyserial and cbor2. The first
# run installs them into a private virtual environment (default
# /tmp/hidhop-smp), never system-wide:
#   python3 -m venv /tmp/hidhop-smp && /tmp/hidhop-smp/bin/pip install pyserial cbor2
# A general-purpose SMP client is not used: this SDK's bootloader rejects the
# extra fields such clients put in an upload request.
# macOS only (the port is found through ioreg).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="${HIDHOP_SMP_VENV:-/tmp/hidhop-smp}"
PRODUCT="HID-HOP Pro update mode"

die() { echo "usb-update: $*" >&2; exit 1; }

find_port() {
    # The callout device of the USB device whose product string is exactly
    # the bootloader's. Matching on the string, not on a port number, keeps
    # this from ever talking to some other serial device.
    # macOS reports the string twice, once with punctuation replaced by
    # underscores, so both spellings are accepted.
    local alt="${PRODUCT//-/_}"
    ioreg -r -c IOUSBHostDevice -l -w0 2>/dev/null | awk -v want="$PRODUCT" -v alt="$alt" '
        /"(USB Product Name|kUSBProductString)" = / {
            inside = (index($0, "\"" want "\"") > 0) || (index($0, "\"" alt "\"") > 0)
        }
        # No early exit: stopping the reader mid-stream would fail the
        # pipeline under "set -o pipefail" and end the script silently.
        inside && !found && /"IOCalloutDevice" = / {
            sub(/.*= "/, ""); sub(/".*/, ""); print; found = 1
        }'
}

ensure_client() {
    if ! "$VENV/bin/python" -c "import serial, cbor2" 2>/dev/null; then
        echo "usb-update: installing pyserial and cbor2 into $VENV"
        python3 -m venv "$VENV"
        "$VENV/bin/pip" install -q pyserial cbor2
    fi
}

[[ $# -ge 1 ]] || die "usage: usb-update.sh <image.bin> | --list"

PORT="$(find_port)"
[[ -n "$PORT" ]] || die "no stick in update mode found. Hold the button while plugging it in; the white LED should stay on."
echo "usb-update: stick in update mode on $PORT"
ensure_client
SEND=("$VENV/bin/python" "$SCRIPT_DIR/usb_update_send.py" "$PORT")

if [[ "$1" == "--list" ]]; then
    "${SEND[@]}" list
    exit 0
fi

IMAGE="$1"
[[ -f "$IMAGE" ]] || die "no such file: $IMAGE"

echo "usb-update: image file says:"
python3 "$SCRIPT_DIR/usb_update_image_info.py" "$IMAGE" || \
    echo "usb-update: (not a recognisable signed image; the stick will refuse to start it)"

echo "usb-update: stick reports before the upload:"
"${SEND[@]}" list || true

echo "usb-update: sending $(wc -c < "$IMAGE" | tr -d ' ') bytes"
"${SEND[@]}" upload "$IMAGE"

# The bootloader starts the new image only after this restart, and only if
# its signature is valid. If it is not, the stick comes back in update mode.
echo "usb-update: restarting the stick"
"${SEND[@]}" reset || true

sleep 6
if [[ -n "$(find_port)" ]]; then
    echo "usb-update: the stick is back in UPDATE MODE: the image was not accepted."
    exit 2
fi
echo "usb-update: the stick left update mode. Check that it runs the expected version."
