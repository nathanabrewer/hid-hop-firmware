#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Minimal client for the HID-HOP Pro bootloader's USB update mode.

    usb_update_send.py <port> list
    usb_update_send.py <port> upload <image.bin>
    usb_update_send.py <port> reset

The bootloader is MCUboot serial recovery from nRF Connect SDK 2.5. Its
upload handler accepts a request with exactly the keys "image", "data",
"len" and "off"; general-purpose SMP clients add "sha" and "upgrade", which
this bootloader version rejects as invalid. So this speaks only what the
bootloader expects, and nothing else: image list, image upload, reset.

Needs pyserial and cbor2 (the wrapper script installs them in a private
virtual environment).
"""
import base64
import struct
import sys
import time

import cbor2
import serial

# SMP over a serial console: each packet is base64 text split into lines.
# The first line of a packet starts with 06 09, continuation lines with
# 04 14, and every line ends with a newline. The decoded bytes are a 2-byte
# length, the SMP message, and a CRC-16 (XMODEM) of the message.
FRAME_START = b"\x06\x09"
FRAME_CONT = b"\x04\x14"
# The bootloader reads lines of at most 128 characters
# (CONFIG_BOOT_MAX_LINE_INPUT_LEN); stay under it, markers and newline included.
LINE_BODY = 120

OP_READ, OP_READ_RSP, OP_WRITE, OP_WRITE_RSP = 0, 1, 2, 3
GROUP_OS, GROUP_IMAGE = 0, 1
ID_RESET, ID_IMAGE_STATE, ID_IMAGE_UPLOAD = 5, 0, 1

# Image bytes per request. The bootloader's receive buffer holds 1024 bytes
# of decoded packet (CONFIG_BOOT_SERIAL_MAX_RECEIVE_SIZE) across at most 8
# lines; 384 data bytes plus overhead encodes to about 5 lines.
CHUNK = 384


def crc16_xmodem(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


class Bootloader:
    def __init__(self, port: str):
        self.ser = serial.Serial(port, 115200, timeout=0.05)
        self.seq = 0
        time.sleep(0.2)
        self.ser.reset_input_buffer()

    def _send(self, op: int, group: int, cmd: int, payload: dict) -> None:
        body = cbor2.dumps(payload)
        header = struct.pack(">BBHHBB", op, 0, len(body), group, self.seq, cmd)
        message = header + body
        packet = struct.pack(">H", len(message) + 2) + message + struct.pack(">H", crc16_xmodem(message))
        text = base64.b64encode(packet)
        first = True
        while text:
            # A line must hold whole base64 groups, so cut on a multiple of four.
            part, text = text[:LINE_BODY], text[LINE_BODY:]
            self.ser.write((FRAME_START if first else FRAME_CONT) + part + b"\n")
            first = False
        self.ser.flush()

    def _receive(self, timeout: float) -> dict:
        deadline = time.time() + timeout
        buffer = b""
        encoded = b""
        while time.time() < deadline:
            # Read whatever has arrived, or wait briefly for one byte. Asking
            # for a fixed count would sit out the full timeout on every reply.
            buffer += self.ser.read(self.ser.in_waiting or 1)
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                line = line.strip(b"\r")
                if line.startswith(FRAME_START):
                    encoded = line[2:]
                elif line.startswith(FRAME_CONT):
                    encoded += line[2:]
                else:
                    continue
                try:
                    packet = base64.b64decode(encoded)
                except Exception:
                    continue
                if len(packet) < 2:
                    continue
                (length,) = struct.unpack(">H", packet[:2])
                if len(packet) - 2 < length:
                    continue  # more lines to come
                message, crc = packet[2:length], packet[length:length + 2]
                if struct.unpack(">H", crc)[0] != crc16_xmodem(message):
                    raise RuntimeError("reply failed its checksum")
                return cbor2.loads(message[8:])
        raise TimeoutError("no reply from the bootloader")

    def request(self, op: int, group: int, cmd: int, payload: dict, timeout: float = 5.0) -> dict:
        self.seq = (self.seq + 1) & 0xFF
        self._send(op, group, cmd, payload)
        return self._receive(timeout)

    def list(self) -> dict:
        return self.request(OP_READ, GROUP_IMAGE, ID_IMAGE_STATE, {})

    def upload(self, image: bytes) -> None:
        offset = 0
        started = time.time()
        last_shown = -1
        while offset < len(image):
            chunk = image[offset:offset + CHUNK]
            payload = {"data": chunk, "off": offset}
            if offset == 0:
                payload["image"] = 0
                payload["len"] = len(image)
            # The first request can take longer: the bootloader prepares the slot.
            reply = self.request(OP_WRITE, GROUP_IMAGE, ID_IMAGE_UPLOAD, payload,
                                 timeout=30.0 if offset == 0 else 10.0)
            rc = reply.get("rc", 0)
            if rc != 0:
                raise RuntimeError(f"bootloader refused the upload at offset {offset}: rc={rc}")
            new_offset = reply.get("off")
            if new_offset is None:
                raise RuntimeError(f"bootloader gave no offset at {offset}: {reply}")
            if new_offset <= offset and new_offset != len(image):
                raise RuntimeError(f"bootloader did not advance (at {offset}, it says {new_offset})")
            offset = new_offset
            percent = offset * 100 // len(image)
            if percent != last_shown and percent % 5 == 0:
                print(f"  {percent:3d}%  {offset}/{len(image)} bytes", flush=True)
                last_shown = percent
        print(f"  sent in {time.time() - started:.0f} s")

    def reset(self) -> None:
        self.seq = (self.seq + 1) & 0xFF
        self._send(OP_WRITE, GROUP_OS, ID_RESET, {})
        try:
            self._receive(2.0)
        except Exception:
            pass  # the port disappears as the stick restarts


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 64
    port, action = sys.argv[1], sys.argv[2]
    boot = Bootloader(port)
    if action == "list":
        reply = boot.list()
        for image in reply.get("images", []):
            digest = image.get("hash", b"")
            print(f"  slot {image.get('slot')}: version {image.get('version')}"
                  f"  hash {digest.hex() if isinstance(digest, bytes) else digest}")
        if not reply.get("images"):
            print("  the slot holds no image the bootloader recognises")
        return 0
    if action == "upload":
        with open(sys.argv[3], "rb") as handle:
            boot.upload(handle.read())
        return 0
    if action == "reset":
        boot.reset()
        return 0
    print(__doc__)
    return 64


if __name__ == "__main__":
    sys.exit(main())
