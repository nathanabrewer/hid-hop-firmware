#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Checks which AAGUID a built firmware image presents (docs/FIDO2.md).

    check_aaguid_image.py <build dir> hidhop|none

The AAGUID values live in fido/authenticator/src/aaguid.rs and are linked
into every FIDO2 image; which one the image presents is the model number
src/fido2_usb.c returns from hidhop_fido_model(), fixed by the build's
options. This reads that function from zephyr/zephyr.elf and checks:

- hidhop: the model is MODEL_FLASH_KEYS and the HID-HOP value is in the image;
- none: the model is MODEL_NONE (a development build);
- always: the reserved HID-HOP Pro value is in no image file.

Needs pyelftools (the Zephyr toolchain's Python has it).
"""
import pathlib
import re
import sys

from elftools.elf.elffile import ELFFile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE = ROOT / "fido/authenticator/src/aaguid.rs"


def fail(message):
    print(f"FAIL AAGUID: {message}")
    sys.exit(1)


def values():
    text = SOURCE.read_text()
    found = {}
    for name, body in re.findall(r"pub (?:static|const) (\w+): \[u8; 16\] = \[([^\]]*)\];", text):
        data = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", body))
        if len(data) == 16:
            found[name] = data
    models = {name: int(n) for name, n in re.findall(r"pub const MODEL_(\w+): u8 = (\d+);", text)}
    for name in ("HIDHOP", "HIDHOP_PRO"):
        if name not in found:
            fail(f"{name} not found in {SOURCE}")
    for name in ("NONE", "FLASH_KEYS"):
        if name not in models:
            fail(f"MODEL_{name} not found in {SOURCE}")
    return found, models


def model_of(elf_path):
    """The constant hidhop_fido_model() returns: movs r0, #n; bx lr."""
    with open(elf_path, "rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        symbols = symtab.get_symbol_by_name("hidhop_fido_model") if symtab else None
        if not symbols:
            fail(f"hidhop_fido_model not in {elf_path}")
        symbol = symbols[0]
        address = symbol["st_value"] & ~1
        size = symbol["st_size"]
        for section in elf.iter_sections():
            start = section["sh_addr"]
            if section["sh_type"] == "SHT_PROGBITS" and start <= address < start + section["sh_size"]:
                code = section.data()[address - start:address - start + size]
                break
        else:
            fail("hidhop_fido_model's code not found")
    if size != 4 or code[1] != 0x20 or code[2:] != b"\x70\x47":
        fail(f"hidhop_fido_model is not 'movs r0, #n; bx lr' ({code.hex()}); check it by hand")
    return code[0]


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in ("hidhop", "none"):
        print(__doc__)
        sys.exit(2)
    build = pathlib.Path(sys.argv[1]) / "zephyr"
    expect = sys.argv[2]
    found, models = values()
    model = model_of(build / "zephyr.elf")
    image = (build / "zephyr.bin").read_bytes()
    want = models["FLASH_KEYS"] if expect == "hidhop" else models["NONE"]
    if model != want:
        fail(f"the build presents model {model}, expected {want} ({expect})")
    if expect == "hidhop" and found["HIDHOP"] not in image:
        fail("the HID-HOP value is not in zephyr.bin")
    for path in sorted(build.glob("*.bin")):
        if found["HIDHOP_PRO"] in path.read_bytes():
            fail(f"the reserved HID-HOP Pro value is in {path.name}")
    print(f"AAGUID: model {model} ({expect}); the reserved Pro value is in no image file")


if __name__ == "__main__":
    main()
