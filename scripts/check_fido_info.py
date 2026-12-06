# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Decode the Rust-generated GetInfo with Yubico python-fido2 (tested: 2.0.0).

Reads hex from stdin. Never opens or sends commands to a physical authenticator.
"""
import sys
from fido2 import cbor
from fido2.ctap2 import Info

response = bytes.fromhex(sys.stdin.read().strip())
assert response[0] == 0, "GetInfo must succeed"
decoded = cbor.decode(response[1:])
assert cbor.encode(decoded) == response[1:], "CBOR must be canonical"
info = Info.from_dict(decoded)
assert info.versions == ["FIDO_2_0"]
assert info.options == {"rk": False, "up": False, "uv": False, "plat": False}
assert info.max_msg_size == 1024
assert not info.pin_uv_protocols
assert bytes(info.aaguid) == bytes(16), "the transport lab presents no model"
print("Yubico GetInfo decoding: passed (transport lab, no authentication)")
