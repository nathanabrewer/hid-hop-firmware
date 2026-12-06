# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Hardware test for the USB FIDO2 interface, using Yubico python-fido2.

Plug in a HID-HOP built with -DHIDHOP_FIDO2_LAB=ON, then run:
    python3 -m venv /tmp/hidhop-fido-check
    /tmp/hidhop-fido-check/bin/pip install fido2==2.0.0
    /tmp/hidhop-fido-check/bin/python scripts/fido2_device_test.py

Press the board button each time the script asks. Uses a throwaway RP ID;
nothing is registered with any real service.
"""
import hashlib
import os
import sys

from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice

RP = {"id": "hidhop.test", "name": "HID-HOP device test"}
USER = {"id": os.urandom(16), "name": "bench", "displayName": "Bench test"}
ES256 = [{"type": "public-key", "alg": -7}]
UP_FLAG = 0x01


def find_device():
    for dev in CtapHidDevice.list_devices():
        product = getattr(dev.descriptor, "product_name", "") or ""
        if "HID-HOP" in product or "FIDO LAB" in product:
            return dev
    devices = list(CtapHidDevice.list_devices())
    if len(devices) == 1:
        return devices[0]
    sys.exit(f"Expected one HID-HOP FIDO device, found {len(devices)}")


SERIAL_TOUCH = None  # set by --serial-touch PORT (development firmware only)


def prompt(what):
    shown = []

    def on_keepalive(status):
        if not shown:
            shown.append(True)
            if SERIAL_TOUCH:
                print(f"  -> approving '{what}' over serial (dev build)", flush=True)
                SERIAL_TOUCH.write(b'{"cmd":"fido_touch"}\n')
            else:
                print(f"  -> press the HID-HOP button to {what}", flush=True)

    return on_keepalive


def main():
    global SERIAL_TOUCH
    if "--serial-touch" in sys.argv:
        import serial  # pyserial; only for HIDHOP_FIDO2_DEV_TOUCH builds

        SERIAL_TOUCH = serial.Serial(sys.argv[sys.argv.index("--serial-touch") + 1], 115200)
        SERIAL_TOUCH.dtr = True
    dev = find_device()
    print(f"Device: {dev.descriptor}")
    ctap = Ctap2(dev)
    info = ctap.info
    print(f"GetInfo: versions={info.versions} options={info.options}")
    assert "FIDO_2_0" in info.versions

    # 1. Register (needs a touch).
    cdh = hashlib.sha256(b"register-" + os.urandom(8)).digest()
    att = ctap.make_credential(cdh, RP, USER, ES256, on_keepalive=prompt("register"))
    cred = att.auth_data.credential_data
    assert att.auth_data.flags & UP_FLAG, "registration without user presence"
    assert att.auth_data.rp_id_hash == hashlib.sha256(RP["id"].encode()).digest()
    print(f"Registered: credential ID {len(cred.credential_id)} bytes, alg {cred.public_key.ALGORITHM}")

    allow = [{"type": "public-key", "id": cred.credential_id}]

    # 2. Authenticate (needs a touch) and verify the signature.
    cdh = hashlib.sha256(b"login-" + os.urandom(8)).digest()
    assertion = ctap.get_assertion(RP["id"], cdh, allow, on_keepalive=prompt("sign in"))
    assertion.verify(cdh, cred.public_key)
    assert assertion.auth_data.flags & UP_FLAG
    print("Authenticated: signature verified with the registered public key")

    # 3. Silent probe (up=false) must answer without a touch and without UP.
    cdh = hashlib.sha256(b"probe").digest()
    probe = ctap.get_assertion(RP["id"], cdh, allow, options={"up": False})
    probe.verify(cdh, cred.public_key)
    assert not probe.auth_data.flags & UP_FLAG, "silent probe claimed user presence"
    print("Silent probe: answered without touch, UP flag clear")

    # 4. A credential for another RP must not be accepted.
    try:
        ctap.get_assertion("other.test", cdh, allow, options={"up": False})
        sys.exit("FAIL: credential accepted for a different RP")
    except CtapError as e:
        assert e.code == CtapError.ERR.NO_CREDENTIALS, e
        print("Other RP: rejected with NO_CREDENTIALS")

    print("PASS")


if __name__ == "__main__":
    main()
