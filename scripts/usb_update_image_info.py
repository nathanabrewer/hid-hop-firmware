#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Prints what an MCUboot image file says about itself: header, version and
the trailing records (hash, key hash, signature).

    usb_update_image_info.py <image.bin> [...]

Standard library only. This reads the file; it does not check the signature
(use imgtool verify -k <key> for that). The imgtool shipped with this SDK has
no dumpinfo command, which is why this exists.
"""
import struct
import sys

IMAGE_MAGIC = 0x96F3B83D
TLV_INFO_MAGIC = 0x6907
TLV_PROT_INFO_MAGIC = 0x6908
TLV_NAMES = {
    0x01: "KEYHASH (SHA-256 of the signer's public key)",
    0x10: "SHA256 (hash of header and body)",
    0x20: "RSA2048 signature",
    0x21: "ECDSA224 signature",
    0x22: "ECDSA256 signature",
    0x23: "RSA3072 signature",
    0x24: "ED25519 signature",
    0x50: "SEC_CNT (security counter)",
}
SIGNATURE_TYPES = {0x20, 0x21, 0x22, 0x23, 0x24}


def describe(path):
    data = open(path, "rb").read()
    print(f"{path}: {len(data)} bytes")
    if len(data) < 32:
        print("  too short to hold an image header")
        return
    magic, load, hdr_size, prot_size, img_size, flags, major, minor, rev, build = \
        struct.unpack_from("<IIHHIIBBHI", data, 0)
    if magic != IMAGE_MAGIC:
        print(f"  NOT an MCUboot image: first word is {magic:#010x}, expected {IMAGE_MAGIC:#010x}")
        return
    print(f"  version      {major}.{minor}.{rev}+{build}")
    print(f"  header       {hdr_size} bytes, body {img_size} bytes, flags {flags:#x}")
    offset = hdr_size + img_size
    signed = False
    for wanted in (TLV_PROT_INFO_MAGIC, TLV_INFO_MAGIC):
        if offset + 4 > len(data):
            print(f"  file ends at {len(data)}, before the records at {offset}: TRUNCATED")
            return
        tlv_magic, total = struct.unpack_from("<HH", data, offset)
        if tlv_magic != wanted:
            if wanted == TLV_PROT_INFO_MAGIC:
                continue  # protected records are optional
            print(f"  no record area at {offset} (found {tlv_magic:#06x})")
            return
        end = offset + total
        if end > len(data):
            print(f"  record area runs to {end}, file ends at {len(data)}: TRUNCATED")
            return
        cursor = offset + 4
        while cursor + 4 <= end:
            kind, _, length = struct.unpack_from("<BBH", data, cursor)
            value = data[cursor + 4:cursor + 4 + length]
            name = TLV_NAMES.get(kind, "unknown")
            print(f"  record {kind:#04x}  {length:3d} bytes  {name}")
            if kind in (0x01, 0x10):
                print(f"               {value.hex()}")
            signed = signed or kind in SIGNATURE_TYPES
            cursor += 4 + length
        offset = end
    print("  signature    " + ("present (not checked here)" if signed else "ABSENT"))


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    for path in sys.argv[1:]:
        describe(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
