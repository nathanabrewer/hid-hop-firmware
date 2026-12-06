#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Check a firmware image before it is published for the web flasher.

    check_release_image.py [--config .config] [--elf zephyr.elf]
                           [--commit SHORT_SHA] FILE...
    check_release_image.py --served DIR [--allow-empty]

FILE is any file that is served: a raw image (.bin), an Intel HEX file
(.hex), a UF2 file (.uf2) or anything else (searched as it is). Each one is
searched for strings found only in a Bluetooth mesh build (only a bench
build may contain mesh), for debug-level log messages and for paths of the
machine that built it. A UF2 file must also be one well-formed image: blocks
in order and counted right, 256 data bytes each at consecutive addresses,
only the family flag set, and zeros in every block's unused bytes. With --config, the build
configuration is checked for mesh, the FIDO2 laboratory, the provisioning
and signed-update options, shells, debug keys and debug logging, for the
Bluetooth pairing rules every published image keeps, and for the reset-pin
pairing trigger being on the XIAO nRF52840 and nowhere else. With --elf, the
file must have a symbol table holding the pairing gate (pairing_accept), and
no mesh code. With --commit, each image must carry that commit's stamp and
no "-dirty" stamp.

With --served, DIR is the folder the web flasher serves (docs/firmware).
Every file in it must be listed in its build-info.json with the right size
and SHA-256, no listed file may be missing, nothing unlisted may be there,
every file gets the checks above with the commit build-info.json names, and
build-info.json itself may hold no path of the build machine's home folders.
A missing or empty folder fails, so that a mistyped path cannot pass; while
the flasher serves nothing at all, give --allow-empty. Run it before any
change to docs/ is merged.

Exits 0 when every check passes, 1 otherwise. Uses the standard library only.
"""

import argparse
import hashlib
import json
import os
import re
import struct
import sys

# Strings found only in a mesh build. Any one of them in a served file means
# the image was built with mesh: the name a mesh bench image gives itself
# (profiles/mesh-bench.conf), an event name from the mesh code
# (src/mesh_hid.c), and the mesh keys that were once fixed in the source,
# which older mesh images still carry.
FORBIDDEN_BYTES = [b"HID-HOP MESH BENCH", b"discovery_resp_sent",
                   b"HID-HOP-NETKEY01", b"HID-HOP-APPKEY01"]
# A debug-level message that logs every key code (src/protocol.c). Its
# format string in an image means debug logging was compiled in.
DEBUG_LOG_BYTES = [b"Keyboard key: code="]
# Paths of a build machine's home folders, e.g. from __FILE__.
HOST_PATH_BYTES = [b"/Users/", b"/home/"]

# Options that must be off in a published image. A value of "y" for any of
# these fails the check.
FORBIDDEN_OPTIONS = [
    "CONFIG_BT_MESH",
    "CONFIG_HIDHOP_FIDO2_LAB",
    "CONFIG_HIDHOP_FIDO2_DEV_TOUCH",
    "CONFIG_HIDHOP_SE_PROVISION",
    "CONFIG_HIDHOP_USB_UPDATE",
    "CONFIG_DEBUG_BOOT_BLINKS",
    "CONFIG_SHELL",
    "CONFIG_BT_SHELL",
    "CONFIG_BT_FIXED_PASSKEY",
    "CONFIG_BT_USE_DEBUG_KEYS",
    "CONFIG_BT_STORE_DEBUG_KEYS",
    "CONFIG_BT_LOG_SNIFFER_INFO",
    "CONFIG_BT_SMP_ALLOW_UNAUTH_OVERWRITE",
    "CONFIG_BT_OOB_DATA_FIXED",
    "CONFIG_BT_TESTING",
    "CONFIG_DEBUG_OPTIMIZATIONS",
    # Turns every attribute permission check off.
    "CONFIG_BT_CONN_DISABLE_SECURITY",
    # A refused pairing request could evict a real bond.
    "CONFIG_BT_KEYS_OVERWRITE_OLDEST",
    "CONFIG_BT_DEVICE_NAME_GATT_WRITABLE",
]
# Any option matching these patterns and set to "y" also fails: Bluetooth
# debug switches and debug-level logging of any module.
FORBIDDEN_PATTERNS = [
    # Any Bluetooth debug output; BT_DEBUG_NONE is the choice of none.
    re.compile(r"^CONFIG_BT_DEBUG_(?!NONE$)\w+$"),
    re.compile(r"^CONFIG_\w*_LOG_LEVEL_DBG$"),
    re.compile(r"^CONFIG_\w*SHELL\w*$"),
    re.compile(r"^CONFIG_MCUMGR\w*$"),
]
# Options every published image has.
REQUIRED_OPTIONS = {
    "CONFIG_BT_SMP": "y",
    "CONFIG_BT_SMP_SC_ONLY": "y",
    "CONFIG_BT_BONDING_REQUIRED": "y",
    "CONFIG_BT_SMP_APP_PAIRING_ACCEPT": "y",
    "CONFIG_BT_SMP_SC_PAIR_ONLY": "y",
    "CONFIG_BT_SMP_ENFORCE_MITM": "y",
    "CONFIG_BT_BONDABLE": "y",
    "CONFIG_BT_MAX_CONN": "2",
}
MAX_LOG_LEVEL = 3  # info
# The reset-button pairing trigger is for the XIAO nRF52840 alone: it has no
# user button, so one press of its reset button is how its owner opens the
# pairing window. Every other board opens the window with a held button, and
# a reset there must never open it.
RESET_PIN_OPTION = "CONFIG_HIDHOP_PAIR_ON_RESET_PIN"
RESET_PIN_BOARD = "CONFIG_BOARD_XIAO_NRF52840"
# Symbols every published image has: the pairing gate (src/ble_hid_service.c).
# Finding it shows the symbol table that was searched is the application's;
# a search of an empty or unrelated table would find no mesh code either.
REQUIRED_SYMBOLS = ["pairing_accept"]

failures = []


def fail(msg):
    failures.append(msg)
    print("FAIL " + msg)


def ok(msg):
    print("ok   " + msg)


def hex_to_bytes(text):
    """Flatten an Intel HEX file into (start, bytes) with gaps as 0xFF."""
    data = {}
    upper = 0
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        if not line.startswith(":"):
            raise ValueError("line %d is not a HEX record" % n)
        raw = bytes.fromhex(line[1:])
        count, addr, rtype = raw[0], (raw[1] << 8) | raw[2], raw[3]
        if sum(raw) & 0xFF:
            raise ValueError("line %d has a bad checksum" % n)
        payload = raw[4:4 + count]
        if rtype == 0:
            base = upper + addr
            for i, b in enumerate(payload):
                data[base + i] = b
        elif rtype == 1:
            break
        elif rtype == 2:
            upper = ((payload[0] << 8) | payload[1]) << 4
        elif rtype == 4:
            upper = ((payload[0] << 8) | payload[1]) << 16
    if not data:
        return 0, b""
    lo, hi = min(data), max(data)
    out = bytearray(b"\xff" * (hi - lo + 1))
    for a, b in data.items():
        out[a - lo] = b
    return lo, bytes(out)


UF2_MAGIC = (0x0A324655, 0x9E5D5157, 0x0AB16F30)
UF2_BLOCK = 512
UF2_PAYLOAD = 256         # data bytes per block, as uf2conv writes them
UF2_FLAG_FAMILY = 0x2000  # the family ID field is present


def uf2_to_bytes(raw):
    """Decode a UF2 file into (start, bytes, family).

    The file must be one image laid out the way uf2conv writes it: blocks
    numbered 0 to n-1 in that order, each saying the file has n blocks, each
    carrying 256 data bytes, with the family flag and no other flag set, at
    addresses that follow one another with no gap, repeat or step back, and
    with zeros in the unused bytes between the data and the final magic. A
    loader writes whatever each block says wherever it says, so a file that
    differs in any of these is refused instead of interpreted."""
    if not raw or len(raw) % UF2_BLOCK:
        raise ValueError("UF2 length %d is not a positive multiple of %d" % (len(raw), UF2_BLOCK))
    count = len(raw) // UF2_BLOCK
    start = family = None
    out = bytearray()
    for index in range(count):
        blk = raw[index * UF2_BLOCK:(index + 1) * UF2_BLOCK]
        m0, m1, flags, addr, size, seq, total, fam = struct.unpack("<8I", blk[:32])
        where = "UF2 block %d" % index
        if (m0, m1) != UF2_MAGIC[:2] or struct.unpack("<I", blk[508:])[0] != UF2_MAGIC[2]:
            raise ValueError("%s has bad magic" % where)
        if seq != index or total != count:
            raise ValueError("%s is numbered %d of %d; the file has %d blocks"
                             % (where, seq, total, count))
        if flags != UF2_FLAG_FAMILY:
            raise ValueError("%s has flags 0x%X; only the family flag 0x%X is allowed"
                             % (where, flags, UF2_FLAG_FAMILY))
        if size != UF2_PAYLOAD:
            raise ValueError("%s carries %d data bytes, not %d" % (where, size, UF2_PAYLOAD))
        if family is None:
            family = fam
        elif fam != family:
            raise ValueError("%s has family 0x%08X, block 0 has 0x%08X" % (where, fam, family))
        if start is None:
            start = addr
        elif addr != start + index * UF2_PAYLOAD:
            raise ValueError("%s is at 0x%X, not 0x%X: addresses must follow one another"
                             % (where, addr, start + index * UF2_PAYLOAD))
        if any(blk[32 + UF2_PAYLOAD:508]):
            raise ValueError("%s has nonzero bytes after its data" % where)
        out += blk[32:32 + UF2_PAYLOAD]
    return start, bytes(out), family


def image_bytes(path):
    """The bytes to search for a served file: decoded where it is encoded."""
    with open(path, "rb") as f:
        raw = f.read()
    if path.endswith(".hex"):
        _, flat = hex_to_bytes(raw.decode("ascii"))
        return raw, flat, None
    if path.endswith(".uf2"):
        start, flat, family = uf2_to_bytes(raw)
        return raw, flat, (start, family)
    return raw, raw, None


def check_file(path, commit):
    try:
        raw, flat, uf2 = image_bytes(path)
    except ValueError as e:
        fail("%s: %s" % (path, e))
        return
    found = [s.decode() for s in FORBIDDEN_BYTES if s in raw or s in flat]
    if found:
        fail("%s contains %s" % (path, ", ".join(found)))
    else:
        ok("%s: no mesh strings (%d bytes searched)" % (path, len(flat)))
    found = [s.decode() for s in DEBUG_LOG_BYTES if s in flat]
    if found:
        fail("%s contains debug log messages (%s)" % (path, ", ".join(found)))
    found = sorted({s.decode() for s in HOST_PATH_BYTES if s in raw or s in flat})
    if found:
        fail("%s contains build machine paths (%s)" % (path, ", ".join(found)))
    if uf2:
        ok("%s: well-formed UF2, %d blocks from 0x%X, family 0x%08X"
           % (path, len(raw) // UF2_BLOCK, uf2[0], uf2[1]))
    if commit and (path.endswith((".bin", ".hex", ".uf2"))):
        # The stamp is a string of its own in the image (APP_GIT_HASH).
        stamp = b"\0" + commit.encode()
        if stamp + b"-dirty\0" in flat:
            fail("%s was built from a tree with changes (%s-dirty)" % (path, commit))
        elif stamp + b"\0" not in flat:
            fail("%s does not carry the commit stamp %s" % (path, commit))
        else:
            ok("%s: stamped with commit %s, clean tree" % (path, commit))


def check_config(path):
    values = {}
    with open(path) as f:
        for line in f:
            m = re.match(r"^(CONFIG_\w+)=(.*)$", line.strip())
            if m:
                values[m.group(1)] = m.group(2)
    bad = [k for k in FORBIDDEN_OPTIONS if values.get(k) == "y"]
    bad += [k for k, v in values.items() if v == "y" and k not in bad
            and any(p.match(k) for p in FORBIDDEN_PATTERNS)]
    for k in sorted(bad):
        fail("%s: %s=y is not allowed in a published image" % (path, k))
    for k, want in REQUIRED_OPTIONS.items():
        if values.get(k) != want:
            fail("%s: %s must be %s (is %s)" % (path, k, want, values.get(k, "unset")))
    level = values.get("CONFIG_LOG_DEFAULT_LEVEL")
    if level is not None and int(level) > MAX_LOG_LEVEL:
        fail("%s: CONFIG_LOG_DEFAULT_LEVEL=%s is debug logging" % (path, level))
    # A module may register its own level; the maximum caps all of them.
    if values.get("CONFIG_LOG") == "y":
        max_level = values.get("CONFIG_LOG_MAX_LEVEL")
        if max_level is None or int(max_level) > MAX_LOG_LEVEL:
            fail("%s: CONFIG_LOG_MAX_LEVEL must be %d or lower (is %s)"
                 % (path, MAX_LOG_LEVEL, max_level or "unset"))
    if not bad:
        ok("%s: no mesh, lab, provisioning, update, shell or debug options" % path)
    xiao = values.get(RESET_PIN_BOARD) == "y"
    reset_pin = values.get(RESET_PIN_OPTION) == "y"
    if xiao and not reset_pin:
        fail("%s: %s must be y on the XIAO nRF52840 (is %s)"
             % (path, RESET_PIN_OPTION, values.get(RESET_PIN_OPTION, "unset")))
    elif reset_pin and not xiao:
        fail("%s: %s=y is allowed only on the XIAO nRF52840 (%s is not set)"
             % (path, RESET_PIN_OPTION, RESET_PIN_BOARD))
    else:
        ok("%s: reset-pin pairing %s" % (path, "on (XIAO nRF52840)" if xiao else "off"))


SHN_ABS = 0xFFF1


def elf_symbols(path):
    """Names in the .symtab of a 32-bit little-endian ELF file, leaving out
    the absolute CONFIG_* symbols Zephyr emits for every Kconfig value (they
    are configuration, which --config checks, not code or data). A file
    without a .symtab (a stripped one) is refused: there is nothing to check."""
    with open(path, "rb") as f:
        elf = f.read()
    if elf[:4] != b"\x7fELF" or elf[4] != 1 or elf[5] != 1:
        raise ValueError("%s is not a 32-bit little-endian ELF file" % path)
    shoff, = struct.unpack_from("<I", elf, 0x20)
    shentsize, shnum = struct.unpack_from("<HH", elf, 0x2E)
    sections = [struct.unpack_from("<10I", elf, shoff + i * shentsize) for i in range(shnum)]
    symtabs = [sh for sh in sections if sh[1] == 2]  # SHT_SYMTAB
    if not symtabs:
        raise ValueError("%s has no symbol table (.symtab), so its code cannot be checked"
                         % path)
    names = []
    for sh in symtabs:
        strtab = sections[sh[6]]
        str_off = strtab[4]
        for off in range(sh[4], sh[4] + sh[5], 16):
            name_off, = struct.unpack_from("<I", elf, off)
            shndx, = struct.unpack_from("<H", elf, off + 14)
            end = elf.index(b"\0", str_off + name_off)
            name = elf[str_off + name_off:end].decode("ascii", "replace")
            if shndx == SHN_ABS and name.startswith("CONFIG_"):
                continue
            names.append(name)
    return names


def check_elf(path):
    try:
        names = elf_symbols(path)
    except ValueError as e:
        fail(str(e))
        return
    missing = [s for s in REQUIRED_SYMBOLS if s not in names]
    if missing:
        fail("%s lacks %s: not a published application image, or its symbol table is "
             "incomplete" % (path, ", ".join(missing)))
    else:
        ok("%s: has %s" % (path, ", ".join(REQUIRED_SYMBOLS)))
    mesh = sorted({n for n in names if "mesh" in n.lower()})
    if mesh:
        fail("%s has mesh symbols: %s%s" % (path, ", ".join(mesh[:8]),
                                           " ..." if len(mesh) > 8 else ""))
    else:
        ok("%s: no mesh symbols among %d" % (path, len(names)))


def check_served(folder, allow_empty):
    if not os.path.isdir(folder):
        if allow_empty:
            ok("%s does not exist: nothing is served (--allow-empty)" % folder)
        else:
            fail("%s does not exist (if nothing is served, give --allow-empty)" % folder)
        return
    present = sorted(os.listdir(folder))
    if not present:
        if allow_empty:
            ok("%s is empty: nothing is served (--allow-empty)" % folder)
        else:
            fail("%s is empty (if nothing is served, give --allow-empty)" % folder)
        return
    info_path = os.path.join(folder, "build-info.json")
    if "build-info.json" not in present:
        fail("%s serves files but has no build-info.json" % folder)
        return
    with open(info_path, "rb") as f:
        info_raw = f.read()
    # build-info.json is served too; it records tool paths, which must not
    # name anyone's home folder.
    found = sorted({s.decode() for s in HOST_PATH_BYTES if s in info_raw})
    if found:
        fail("%s contains build machine paths (%s)" % (info_path, ", ".join(found)))
    info = json.loads(info_raw)
    commit = info.get("git_sha")
    if info.get("clean_tree") is not True:
        fail("%s: build-info.json does not record a clean tree" % info_path)
    listed = info.get("files") or {}
    if not commit or not listed:
        fail("%s: build-info.json names no commit or no files" % info_path)
        return
    for name in present:
        if name != "build-info.json" and name not in listed:
            fail("%s/%s is served but not listed in build-info.json" % (folder, name))
    for name, entry in sorted(listed.items()):
        path = os.path.join(folder, name)
        if name not in present:
            fail("%s is listed in build-info.json but missing" % path)
            continue
        with open(path, "rb") as f:
            data = f.read()
        digest = hashlib.sha256(data).hexdigest()
        if len(data) != entry.get("bytes") or digest != entry.get("sha256"):
            fail("%s does not match build-info.json (%d bytes, %s)" % (path, len(data), digest))
        else:
            ok("%s matches build-info.json (%d bytes, sha256 %s)" % (path, len(data), digest))
        check_file(path, commit)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config")
    ap.add_argument("--elf")
    ap.add_argument("--commit")
    ap.add_argument("--served")
    ap.add_argument("--allow-empty", action="store_true")
    ap.add_argument("files", nargs="*")
    args = ap.parse_args()
    if not (args.config or args.elf or args.files or args.served):
        ap.error("nothing to check")
    if args.allow_empty and not args.served:
        ap.error("--allow-empty goes with --served")
    try:
        if args.served:
            check_served(args.served, args.allow_empty)
        if args.config:
            check_config(args.config)
        if args.elf:
            check_elf(args.elf)
        for path in args.files:
            check_file(path, args.commit)
    except (OSError, ValueError) as e:
        fail(str(e))
    if failures:
        print("%d check(s) failed" % len(failures))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
