#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Independent cross-check of every frame the secure element code can build.

Run by scripts/check_atecc.sh:

    frames_check.py <filled image hex> <proto --dump> <prov --dump> <prov --replies>

It shares no code with the firmware. The checksum is written a different way
from src/atecc608_proto.c (bytes bit-reversed, then a most-significant-bit-
first CRC-16 with polynomial 0x8005), the frames are assembled from the
datasheet's layout, and the image is read from the hex file that
scripts/gen_se_prov_image.py filled for the invented example chip
(docs/secure-element/chip.example.txt) from the reviewed template. The
three text files are what the two host test programs printed; every line
must equal the frame computed here. The last file holds every reply line the
provisioning logic produced during its test; each must be one valid JSON
object.
"""
import hashlib
import json
import sys


def crc16(data):
    crc = 0
    for byte in data:
        crc ^= int("{:08b}".format(byte)[::-1], 2) << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x8005) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def frame(opcode, param1, param2, data=b""):
    body = bytes([7 + len(data), opcode, param1, param2 & 0xFF, param2 >> 8]) + data
    crc = crc16(body)
    return (b"\x03" + body + bytes([crc & 0xFF, crc >> 8])).hex(" ").upper()


def read_image(path):
    with open(path, encoding="ascii") as handle:
        text = "".join(line for line in handle if not line.startswith("#"))
    image = bytes.fromhex(text)
    assert len(image) == 128, len(image)
    return image


def read_dump(path):
    rows = {}
    with open(path, encoding="ascii") as handle:
        for line in handle:
            name, _, rest = line.strip().partition(" ")
            assert name not in rows, name
            rows[name] = rest
    return rows


def compare(what, got, want):
    assert set(got) == set(want), (what, sorted(set(got) ^ set(want)))
    for name in want:
        assert got[name] == want[name], "%s %s:\n  C      %s\n  Python %s" % (
            what, name, got[name], want[name])
    return len(want)


def main(argv):
    image_path, proto_dump, prov_dump, replies = argv[1:5]

    # The checksum routine itself, against values produced by the part.
    assert crc16(bytes([0x04, 0x11])) == 0x4333   # wake response 04 11 33 43
    assert crc16(bytes([0x04, 0x00])) == 0x4003   # success 04 00 03 40

    image = read_image(image_path)
    assert image[30] == 0x9F
    # The example chip's values (its serial is part of the image, so they
    # differ from those the review printed for board 01's chip).
    assert image[0:4] + image[8:13] == bytes.fromhex("0123a1b2c3d4e5f6ee")
    assert crc16(image) == 0x5257, hex(crc16(image))
    assert hashlib.sha256(image).hexdigest() == \
        "7586f1ac23f96cc878770fda657f8eb841ac1b2911a5d63a01427523f693c3c6"

    # Normal firmware: the six commands. The digest is the first challenge
    # vector of docs/SECURE-ELEMENT-BLE.md, recomputed here from its message.
    serial = bytes.fromhex("0123a1b2c3d4e5f6ee")
    digest = hashlib.sha256(b"HID-HOP SE challenge v1" + serial + b"\x00" + bytes(range(32))).digest()
    assert digest.hex() == "97e923497d54faabc60c7ee7bf164618a1594d2c4036c74e12941fb0fa58fca9"
    want = {
        "info": frame(0x30, 0x00, 0x0000),
        "read0": frame(0x02, 0x80, 0x0000),
        "read1": frame(0x02, 0x80, 0x0008),
        "read2": frame(0x02, 0x80, 0x0010),
        "read3": frame(0x02, 0x80, 0x0018),
        "random": frame(0x1B, 0x00, 0x0000),
        "nonce": frame(0x16, 0x43, 0x0000, digest),
        "sign": frame(0x41, 0xA0, 0x0000),
        "genkey_public": frame(0x40, 0x00, 0x0000),
    }
    # The frames the design and the review print for these.
    assert want["sign"] == "03 07 41 A0 00 00 7B 85"
    assert want["genkey_public"] == "03 07 40 00 00 00 00 05"
    n = compare("normal driver", read_dump(proto_dump), want)

    # Provisioning: thirteen writes, the lock, the key.
    spans = [(16, 4), (20, 4), (24, 4), (28, 4), (32, 32), (64, 4), (68, 4), (72, 4), (76, 4),
             (80, 4), (88, 4), (92, 4), (96, 32)]
    want = {}
    covered = set()
    for number, (offset, length) in enumerate(spans, start=1):
        address = ((offset // 32) << 3) | ((offset % 32) // 4)
        want["write%d" % number] = frame(0x12, 0x80 if length == 32 else 0x00, address,
                                         image[offset:offset + length])
        covered |= set(range(offset, offset + length))
    assert covered == set(range(16, 84)) | set(range(88, 128))
    want["lock_config"] = frame(0x17, 0x00, crc16(image))
    want["genkey_create"] = frame(0x40, 0x04, 0x0000)
    # The frames printed in the review (the writes never carry bytes 0-15,
    # so they are the same for every chip), and the example chip's Lock.
    assert want["write1"] == "03 0B 12 00 04 00 C0 00 91 00 8F C5"
    assert want["write4"] == "03 0B 12 00 07 00 BF 44 9F 8F E3 FD"
    assert want["lock_config"] == "03 07 17 00 57 52 9D F0"
    assert want["genkey_create"] == "03 07 40 04 00 00 83 87"
    n += compare("provisioning", read_dump(prov_dump), want)

    lines = 0
    with open(replies, encoding="ascii", newline="") as handle:
        for line in handle:
            assert line.endswith("}\r\n"), repr(line[-8:])
            reply = json.loads(line)
            assert isinstance(reply, dict) and reply["event"].startswith("se_prov")
            assert isinstance(reply["ok"], bool)
            assert len(line) < 960
            lines += 1
    assert lines > 100

    print("frames cross-check: %d frames equal an independent computation; "
          "%d reply lines are valid JSON" % (n, lines))


if __name__ == "__main__":
    main(sys.argv)
