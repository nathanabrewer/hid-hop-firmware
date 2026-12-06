#!/usr/bin/env bash
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0
#
# Builds the test images for the signed Stick A build and writes them, with
# their inspection output and a README, to <build>/usb-update-test-images/.
#
#   scripts/make_usb_update_test_images.sh [build-dir]   default: build-stick-a-usbdfu
#
# The build directory must already hold the normal signed build; its version
# (read from the signed image itself) is the base, and every file name says
# the version inside it. Two more builds of the same source are made in a
# scratch directory (removed afterwards) that differ only in the version they
# are given: one patch newer than the base, one patch older. The wrong-key
# image is signed with a key generated in a temporary directory; only its
# public half is kept, so nothing else can ever be signed with it.
set -euo pipefail
task_root="$(cd "$(dirname "$0")/.." && pwd)"
task_build="${1:-$task_root/build-stick-a-usbdfu}"
task_key="${HIDHOP_SIGNING_KEY:-$HOME/.hidhop-keys/stick-a-dev-ecdsa-p256.pem}"
task_ncs="${NCS_ROOT:-$HOME/ncs}"
task_tc="${NCS_TOOLCHAIN:-/opt/nordic/ncs/toolchains/v2.3.0}"
task_python="$task_tc/bin/python3"
task_imgtool=("$task_python" -I "$task_ncs/bootloader/mcuboot/scripts/imgtool.py")
task_objcopy="$task_tc/opt/zephyr-sdk/arm-zephyr-eabi/bin/arm-zephyr-eabi-objcopy"
task_scratch="$task_root/build-scratch-usb-update-variant"
task_out="$task_build/usb-update-test-images"
task_tmp="$(mktemp -d)"
trap 'rm -rf "$task_tmp" "$task_scratch"' EXIT

export ZEPHYR_BASE="$task_ncs/zephyr" ZEPHYR_TOOLCHAIN_VARIANT=zephyr
export ZEPHYR_SDK_INSTALL_DIR="$task_tc/opt/zephyr-sdk"
export PATH="$task_tc/bin:$task_tc/opt/zephyr-sdk/arm-zephyr-eabi/bin:$PATH"

[[ -f "$task_build/zephyr/app_update.bin" ]] || { echo "no signed build in $task_build" >&2; exit 2; }
task_slot_addr=0x10000
task_slot_size=0xdc000
# The signing options the build itself used, so the hand-signed images differ
# from the built ones only in what each test is about.
task_sign_opts=(--header-size 0x200 --align 4 --pad-header --slot-size "$task_slot_size")

task_variant() {  # <version>: build the same source with another version
  (cd "$task_root" && west build -p always -b hidhop_stick_a -d "$task_scratch" . -- \
      -DBOARD_ROOT="$task_root" -DHIDHOP_FIDO2_LAB=ON -DHIDHOP_USB_UPDATE=ON \
      -DHIDHOP_SIGNING_KEY="$task_key" -DHIDHOP_IMAGE_VERSION="$1" \
      -DWEST_PYTHON="$task_python") > "$task_tmp/build-$1.log" 2>&1 \
    || { tail -30 "$task_tmp/build-$1.log" >&2; echo "variant build $1 failed" >&2; exit 1; }
}

# The base version, as the signed image states it ("1.1.3+0" -> 1.1.3).
task_base="$("$task_python" -I "$task_root/scripts/usb_update_image_info.py" \
  "$task_build/zephyr/app_update.bin" | awk '$1 == "version" { sub(/\+.*/, "", $2); print $2 }')"
[[ "$task_base" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] \
  || { echo "cannot read the base version from $task_build/zephyr/app_update.bin" >&2; exit 2; }
task_major="${BASH_REMATCH[1]}" task_minor="${BASH_REMATCH[2]}" task_patch="${BASH_REMATCH[3]}"
(( task_patch > 0 )) || { echo "base version $task_base: the older test image needs a patch number above 0" >&2; exit 2; }
task_newer="$task_major.$task_minor.$((task_patch + 1))"
task_older="$task_major.$task_minor.$((task_patch - 1))"

rm -rf "$task_out"
mkdir -p "$task_out"

cp "$task_build/zephyr/app_update.bin" "$task_out/01-valid-$task_base.bin"
task_variant "$task_newer"
cp "$task_scratch/zephyr/app_update.bin" "$task_out/02-valid-newer-$task_newer.bin"
task_variant "$task_older"
cp "$task_scratch/zephyr/app_update.bin" "$task_out/03-valid-older-$task_older.bin"

# Signed correctly, but by a key the bootloader does not hold.
"${task_imgtool[@]}" keygen -k "$task_tmp/throwaway.pem" -t ecdsa-p256
"${task_imgtool[@]}" sign --key "$task_tmp/throwaway.pem" "${task_sign_opts[@]}" --version "$task_newer+0" \
  "$task_build/zephyr/app_to_sign.bin" "$task_out/04-wrong-key-$task_newer.bin"
openssl ec -in "$task_tmp/throwaway.pem" -pubout -out "$task_out/throwaway-key.pub.pem" 2>/dev/null
openssl ec -in "$task_key" -pubout -out "$task_out/dev-key.pub.pem" 2>/dev/null

# The application exactly as linked: no image header, no hash, no signature.
cp "$task_build/zephyr/zephyr.bin" "$task_out/05-unsigned-raw.bin"

# A valid image cut off half way, as an interrupted transfer would leave it.
task_len="$(stat -f %z "$task_out/02-valid-newer-$task_newer.bin")"
head -c "$((task_len / 2))" "$task_out/02-valid-newer-$task_newer.bin" \
  > "$task_out/06-truncated-$task_newer.bin"

# A proper header and hash but no signature record at all.
"${task_imgtool[@]}" sign "${task_sign_opts[@]}" --version "$task_newer+0" \
  "$task_build/zephyr/app_to_sign.bin" "$task_out/07-no-signature-$task_newer.bin"

# A valid signed image with one bit of its code changed afterwards.
"$task_python" -I - "$task_out/02-valid-newer-$task_newer.bin" "$task_out/08-tampered-$task_newer.bin" <<'PY'
import sys
data = bytearray(open(sys.argv[1], "rb").read())
data[len(data) // 3] ^= 0x01
open(sys.argv[2], "wb").write(data)
PY

# The same images as hex files placed at the slot, for loading with the probe
# (only needed when update mode itself is what is broken).
for task_bin in "$task_out"/0*.bin; do
  "$task_objcopy" -I binary -O ihex --change-addresses "$task_slot_addr" \
    "$task_bin" "${task_bin%.bin}.slot.hex"
done

{
  for task_bin in "$task_out"/0*.bin; do
    echo "=== $(basename "$task_bin")"
    "$task_python" -I "$task_root/scripts/usb_update_image_info.py" "$task_bin" | sed 1d
    for task_pub in dev-key throwaway-key; do
      if "${task_imgtool[@]}" verify -k "$task_out/$task_pub.pub.pem" "$task_bin" > "$task_tmp/verify.txt" 2>&1
      then echo "  imgtool verify, $task_pub: OK ($(grep -E 'Image version' "$task_tmp/verify.txt"))"
      else echo "  imgtool verify, $task_pub: REFUSED ($(tail -1 "$task_tmp/verify.txt"))"
      fi
    done
    echo
  done
} > "$task_out/INSPECTION.txt"
(cd "$task_out" && shasum -a 256 0*.bin > SHA256SUMS)
sed -e "s/{BASE}/$task_base/g" -e "s/{NEWER}/$task_newer/g" -e "s/{OLDER}/$task_older/g" \
  "$task_root/usb-update/TEST-IMAGES-README.md" > "$task_out/README.md"
echo "test images written to $task_out"
