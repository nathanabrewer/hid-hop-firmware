#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Checks a signed Stick A build (-DHIDHOP_USB_UPDATE=ON) from its outputs.

No hardware. Run through scripts/check_usb_update.sh, which supplies the
SDK's Python (PyYAML, cryptography and imgtool's own dependencies).

Every check reads what the build produced, never the source configuration:
the question answered is "what is in the files that will be flashed".

  1. layout    the built partition table is the documented one, the
               partitions do not overlap and they cover the flash exactly
  2. fit       the signed application fits its slot with room to spare
  3. boot      the bootloader checks an ECDSA P-256 signature at every
               start, has one slot, and protects its own pages
  4. update    the bootloader's update mode is either absent, or it is USB
               serial recovery entered by the button and nothing else
  5. app       the application contains no update code (no MCUmgr/SMP, no
               DFU class, no shell)
  6. storage   the application reaches its stored data through the
               Partition Manager names, not a devicetree partition index
  7. signature the update file verifies against the signing key and carries
               the version the build was asked for
  8. key       no private key in the repository, and neither the key file
               nor its secret number in anything that is flashed or sent
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

import yaml
from cryptography.hazmat.primitives import serialization

FLASH_SIZE = 0x100000
MIN_MARGIN = 8 * 1024

# The documented layout (docs/USB-UPDATES.md, usb-update/pm_static_*.yml).
EXPECTED = {
    "mcuboot": (0x00000, 0x10000),
    "mcuboot_primary": (0x10000, 0xDC000),
    "mcuboot_pad": (0x10000, 0x200),
    "app": (0x10200, 0xDBE00),
    "mcuboot_primary_app": (0x10200, 0xDBE00),
    "config_partition": (0xEC000, 0x1000),
    "settings_storage": (0xED000, 0x13000),
}
# Partitions that tile the flash; the others are views onto the same bytes.
TILES = ["mcuboot", "mcuboot_pad", "app", "config_partition", "settings_storage"]

failures = []


def check(ok, text):
    print(("  ok    " if ok else "  FAIL  ") + text)
    if not ok:
        failures.append(text)


def read_config(path):
    """Kconfig output as a dict; options that are off are simply absent."""
    values = {}
    for line in path.read_text().splitlines():
        match = re.match(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$", line)
        if match:
            values[match.group(1)] = match.group(2).strip('"')
    return values


def on(config, name):
    return config.get(name) == "y"


def layout(build):
    print("1. layout")
    parts = yaml.safe_load((build / "partitions.yml").read_text())
    flash = {name: p for name, p in parts.items()
             if p.get("region", "flash_primary") == "flash_primary"}
    for name, (address, size) in EXPECTED.items():
        got = flash.get(name)
        check(got is not None and got["address"] == address and got["size"] == size,
              f"{name} at {address:#07x}, size {size:#x}"
              + ("" if got is None else f" (built: {got['address']:#07x}, {got['size']:#x})"))
    extra = sorted(set(flash) - set(EXPECTED))
    check(not extra, "no partition beyond the documented ones" + (f": {extra}" if extra else ""))
    check("mcuboot_secondary" not in parts, "no secondary slot")
    # Walk the table the build produced, not the expected one.
    cursor = 0
    tiled = all(name in flash for name in TILES)
    for name in sorted((n for n in TILES if n in flash), key=lambda n: flash[n]["address"]):
        tiled = tiled and flash[name]["address"] == cursor
        cursor = flash[name]["address"] + flash[name]["size"]
    check(tiled and cursor == FLASH_SIZE,
          "partitions follow one another with no gap or overlap up to 0x100000")

    header = (build / "zephyr/include/generated/pm_config.h").read_text()

    def macro(name):
        match = re.search(rf"^#define {name} (\S+)$", header, re.M)
        return None if match is None else int(match.group(1), 0)

    for name, (address, size) in EXPECTED.items():
        upper = name.upper()
        check(macro(f"PM_{upper}_ADDRESS") == address and macro(f"PM_{upper}_SIZE") == size,
              f"pm_config.h agrees for {name}")
    ids = {name: macro(f"PM_{name.upper()}_ID")
           for name in ("mcuboot_primary", "config_partition", "settings_storage")}
    check(None not in ids.values() and len(set(ids.values())) == 3,
          f"slot, config record and settings storage have distinct flash-map ids {ids}")


def fit(build):
    print("2. fit")
    slot = EXPECTED["mcuboot_primary"][1]
    image = (build / "zephyr/app_update.bin").stat().st_size
    margin = slot - image
    check(margin >= MIN_MARGIN,
          f"signed application {image} bytes in a {slot} byte slot, {margin} bytes free")
    boot = (build / "mcuboot/zephyr/zephyr.bin").stat().st_size
    room = EXPECTED["mcuboot"][1] - boot
    check(room >= 4096, f"bootloader {boot} bytes in {EXPECTED['mcuboot'][1]}, {room} bytes free")

    # The map file is the linker's own account of where the code went.
    text = (build / "zephyr/zephyr.map").read_text(errors="replace")
    match = re.search(r"^FLASH\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)", text, re.M)
    check(match is not None and int(match.group(1), 16) == EXPECTED["app"][0]
          and int(match.group(2), 16) == EXPECTED["app"][1],
          "application linked for 0x10200 with the slot's length"
          + ("" if match is None else f" (map: {match.group(1)} {match.group(2)})"))
    text = (build / "mcuboot/zephyr/zephyr.map").read_text(errors="replace")
    match = re.search(r"^FLASH\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)", text, re.M)
    check(match is not None and int(match.group(1), 16) == 0
          and int(match.group(2), 16) == EXPECTED["mcuboot"][1],
          "bootloader linked for 0x0 with its partition's length"
          + ("" if match is None else f" (map: {match.group(1)} {match.group(2)})"))


def boot(config, build):
    print("3. boot")
    # The option alone does not prove the call was compiled in.
    check(re.search(r"\bfprotect_area\b", (build / "mcuboot/zephyr/zephyr.map")
                    .read_text(errors="replace")) is not None,
          "the write-protect call is linked into the bootloader")
    check(on(config, "CONFIG_BOOT_VALIDATE_SLOT0"), "signature of the slot checked at every start")
    check(not on(config, "CONFIG_BOOT_VALIDATE_SLOT0_ONCE"), "no cached 'validated once' shortcut")
    check(on(config, "CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256"), "ECDSA P-256 signatures")
    check(not on(config, "CONFIG_BOOT_SIGNATURE_TYPE_NONE"), "hash-only images not accepted")
    check(on(config, "CONFIG_SINGLE_APPLICATION_SLOT"), "single application slot")
    check(config.get("CONFIG_UPDATEABLE_IMAGE_NUMBER") == "1", "one image")
    check(on(config, "CONFIG_FPROTECT"), "bootloader write-protects its own pages")
    check(not on(config, "CONFIG_BOOT_ENCRYPT_IMAGE"), "no encrypted-image path")
    check(not on(config, "CONFIG_BOOT_IMAGE_ACCESS_HOOKS"), "no hooks that could replace the check")
    check(not on(config, "CONFIG_BOOT_RAM_LOAD") and not on(config, "CONFIG_BOOT_DIRECT_XIP"),
          "image runs in place from the one slot")
    key = config.get("CONFIG_BOOT_SIGNATURE_KEY_FILE", "")
    check(key.startswith("/") and "bootloader/mcuboot" not in key,
          "bootloader built with a named key file")


def sample_keys(build, ncs):
    """The SDK ships private keys anyone can download. A bootloader holding
    the public half of one of them would accept images anyone can sign."""
    image = (build / "mcuboot/zephyr/zephyr.bin").read_bytes()
    found = []
    samples = sorted((ncs / "bootloader/mcuboot").glob("root-*.pem"))
    for path in samples:
        try:
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            raw = key.public_key().public_bytes(serialization.Encoding.DER,
                                                serialization.PublicFormat.SubjectPublicKeyInfo)
        except Exception:
            continue
        # The key's own bytes sit at the end of the DER wrapping.
        if raw[-32:] in image:
            found.append(path.name)
    check(bool(samples) and not found,
          f"bootloader holds none of the SDK's {len(samples)} public sample keys"
          + (f": {found}" if found else ""))


def update_mode(config):
    print("4. update mode")
    others = ["CONFIG_BOOT_USB_DFU_WAIT", "CONFIG_BOOT_USB_DFU_GPIO", "CONFIG_USB_DFU_CLASS",
              "CONFIG_BT", "CONFIG_SHELL", "CONFIG_MCUMGR", "CONFIG_USB_MASS_STORAGE",
              "CONFIG_NETWORKING"]
    for name in others:
        check(not on(config, name), f"bootloader: {name} off")
    check(not on(config, "CONFIG_UART_CONSOLE"), "bootloader: no serial console")

    if not on(config, "CONFIG_MCUBOOT_SERIAL"):
        check(not on(config, "CONFIG_USB_DEVICE_STACK"), "bootloader: USB stack not built")
        print("  note  the bootloader has NO update mode: it only checks and starts the image.")
        print("        The application is replaced over the debug pads.")
        return

    check(on(config, "CONFIG_BOOT_SERIAL_CDC_ACM"), "update mode uses the USB serial port")
    check(on(config, "CONFIG_BOOT_SERIAL_ENTRANCE_GPIO"), "entered by the button")
    check(config.get("CONFIG_BOOT_SERIAL_DETECT_DELAY", "0") not in ("", "0"),
          "button must be held, not sampled once")
    for name in ("CONFIG_BOOT_SERIAL_WAIT_FOR_DFU", "CONFIG_BOOT_SERIAL_PIN_RESET",
                 "CONFIG_BOOT_SERIAL_BOOT_MODE"):
        check(not on(config, name), f"{name} off (no entry by timeout, reset pin or request)")
    for name in ("CONFIG_MCUBOOT_SERIAL_DIRECT_IMAGE_UPLOAD", "CONFIG_ENABLE_MGMT_PERUSER",
                 "CONFIG_BOOT_MGMT_CUSTOM_STORAGE_ERASE", "CONFIG_BOOT_SERIAL_IMG_GRP_IMAGE_STATE",
                 "CONFIG_BOOT_MGMT_ECHO"):
        check(not on(config, name), f"{name} off")
    check(config.get("CONFIG_USB_DEVICE_PRODUCT") == "HID-HOP Pro update mode",
          "USB product string names the update mode")
    check(on(config, "CONFIG_LOG") is False or not on(config, "CONFIG_LOG_BACKEND_UART"),
          "nothing is logged over USB")


def application(config):
    print("5. application")
    enabled = sorted(name for name, value in config.items()
                     if value == "y" and re.match(r"CONFIG_(MCUMGR|SMP_|IMG_MGMT|OS_MGMT)", name))
    check(not enabled, "no MCUmgr/SMP option enabled" + (f": {enabled}" if enabled else ""))
    for name in ("CONFIG_BT_MESH_DFU_SRV", "CONFIG_BT_MESH_BLOB_SRV", "CONFIG_STREAM_FLASH",
                 "CONFIG_FLASH_SHELL",
                 "CONFIG_MCUMGR", "CONFIG_USB_DFU_CLASS", "CONFIG_SHELL", "CONFIG_IMG_MANAGER",
                 "CONFIG_MCUBOOT_IMG_MANAGER", "CONFIG_DFU_TARGET", "CONFIG_RETENTION_BOOT_MODE",
                 "CONFIG_BT_DFU_SMP", "CONFIG_NCS_SAMPLE_MCUMGR_BT_OTA_DFU"):
        check(not on(config, name), f"{name} off")
    check(on(config, "CONFIG_BOOTLOADER_MCUBOOT") and on(config, "CONFIG_HIDHOP_USB_UPDATE"),
          "built for the bootloader")
    check(on(config, "CONFIG_MCUBOOT_BOOTLOADER_MODE_SINGLE_APP"), "built for one slot")


def storage(build):
    print("6. storage")
    dts = (build / "zephyr/zephyr.dts").read_text()
    check("zephyr,settings-partition" not in dts,
          "no devicetree settings partition chosen (the Partition Manager name is used)")


def signature(build, key_file, imgtool, config):
    print("7. signature")
    update = build / "zephyr/app_update.bin"
    result = subprocess.run([sys.executable, "-I", str(imgtool), "verify", "-k", str(key_file),
                             str(update)], capture_output=True, text=True)
    check(result.returncode == 0 and "Image was correctly validated" in result.stdout,
          "app_update.bin verifies against the signing key")
    wanted = config.get("CONFIG_MCUBOOT_IMGTOOL_SIGN_VERSION", "")
    match = re.search(r"Image version: (\d+\.\d+\.\d+)\+(\d+)", result.stdout)
    check(match is not None and f"{match.group(1)}+{match.group(2)}" == wanted,
          f"image header version is {wanted}")

    # The files that are flashed are signed in a separate step from the
    # update file, so the slot is cut out of each and verified on its own.
    from intelhex import IntelHex
    import tempfile
    start, size = EXPECTED["mcuboot_primary"]
    for name in ("merged.hex", "app_signed.hex"):
        hexfile = IntelHex(str(build / "zephyr" / name))
        end = max(a for a in hexfile.addresses() if start <= a < start + size)
        with tempfile.NamedTemporaryFile(suffix=".bin") as cut:
            cut.write(hexfile.tobinstr(start=start, end=end))
            cut.flush()
            result = subprocess.run([sys.executable, "-I", str(imgtool), "verify", "-k",
                                     str(key_file), cut.name], capture_output=True, text=True)
        check(result.returncode == 0 and "Image was correctly validated" in result.stdout
              and f"Image version: {wanted}" in result.stdout,
              f"the slot inside {name} verifies against the signing key, version {wanted}")


def private_key(build, key_file, repo):
    print("8. key")
    pem = key_file.read_bytes()
    key = serialization.load_pem_private_key(pem, password=None)
    secret = key.private_numbers().private_value.to_bytes(32, "big")
    point = key.public_key().public_bytes(serialization.Encoding.X962,
                                          serialization.PublicFormat.UncompressedPoint)
    check(repo.resolve() not in key_file.resolve().parents, "key file is outside the repository")
    check(key_file.stat().st_mode & 0o077 == 0, "key file readable by its owner only")

    # Tracked, untracked and ignored files alike: the ignore rules cover
    # exactly the names a stray key would have. Build output and dependency
    # caches are left out here; what is flashed from them is checked below.
    listed = b""
    for extra in (["--cached", "--others", "--exclude-standard"],
                  ["--others", "--ignored", "--exclude-standard"]):
        listed += subprocess.run(["git", "-C", str(repo), "ls-files", "-z"] + extra,
                                 capture_output=True, check=True).stdout
    skip = re.compile(r"^(build[^/]*|fido/target|node_modules|\.git)/")
    secret_forms = [secret, secret.hex().encode(), secret.hex().upper().encode()]
    found = []
    for name in sorted(set(filter(None, listed.split(b"\0")))):
        text = name.decode(errors="replace")
        path = repo / text
        if skip.match(text) or not path.is_file() or path.stat().st_size > 20_000_000:
            continue
        data = path.read_bytes()
        # Split so that this file does not match itself.
        if (b"PRIVATE" + b" KEY-----") in data or any(form in data for form in secret_forms):
            found.append(text)
    check(not found, "no private key in any tracked, untracked or ignored file of the repository"
          + (f": {found}" if found else ""))

    flashed = [build / "zephyr/merged.hex", build / "zephyr/app_update.bin",
               build / "zephyr/app_signed.hex", build / "mcuboot/zephyr/zephyr.bin",
               build / "mcuboot/zephyr/zephyr.hex", build / "zephyr/zephyr.bin"]
    flashed += sorted((build / "usb-update-test-images").glob("*")) \
        if (build / "usb-update-test-images").is_dir() else []
    from intelhex import IntelHex
    for path in flashed:
        if not path.is_file():
            check(False, f"{path.relative_to(build)} is missing")
            continue
        data = path.read_bytes()
        if path.suffix == ".hex":
            data = IntelHex(str(path)).tobinstr()
        check(secret not in data and (b"PRIVATE" + b" KEY") not in data,
              f"{path.relative_to(build)} does not contain the private key")
    # Positive control: the same search does find the public key where it
    # must be, so a clean result above is not a search that cannot match.
    check(point[1:] in (build / "mcuboot/zephyr/zephyr.bin").read_bytes(),
          "bootloader contains the matching public key")
    check(point[1:] not in (build / "zephyr/zephyr.bin").read_bytes(),
          "application does not need or carry the key")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("build", type=Path)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--imgtool", type=Path, required=True)
    parser.add_argument("--repo", type=Path, required=True)
    args = parser.parse_args()

    boot_config = read_config(args.build / "mcuboot/zephyr/.config")
    app_config = read_config(args.build / "zephyr/.config")
    layout(args.build)
    fit(args.build)
    boot(boot_config, args.build)
    sample_keys(args.build, args.imgtool.parents[3])
    update_mode(boot_config)
    application(app_config)
    storage(args.build)
    signature(args.build, args.key, args.imgtool, app_config)
    private_key(args.build, args.key, args.repo)

    if failures:
        print(f"\ncheck_usb_update: {len(failures)} check(s) FAILED")
        return 1
    print("\ncheck_usb_update: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
