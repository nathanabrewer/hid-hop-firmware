#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""End-to-end demo of continuous request signing (docs/continuous-signing-design.md).

Plays both sides of "our own web app": the browser (python-fido2 over USB
HID for WebAuthn, and the dongle's serial port for session messages) and the
server (a FIDO2 relying party plus an RFC 9421 verifier).

    python continuous_signing_demo.py --serial /dev/cu.usbmodem1101 [--serial-touch]

Without --serial-touch you press the dongle's button twice (register, then
sign in). --serial-touch approves over the dev serial port instead (dev
firmware only); it exists for automated runs and is never in shipped firmware.
"""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.hid import CtapHidDevice
from fido2.server import Fido2Server
from fido2.webauthn import PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity

RP_ID = "app.hidhop.test"
ORIGIN = "https://app.hidhop.test"
TAG = b"hidhop-session-v1"
OK = 0
ERRORS = {1: "invalid", 2: "no session", 3: "not authorized", 4: "expired",
          5: "params mismatch", 6: "too long", 7: "clock", 8: "random", 9: "log",
          10: "issued values too old"}
MAX_TTL_S = 8 * 3600


def b64(b):
    return base64.b64encode(b).decode()


# ---------------------------------------------------------------- dongle link
class Dongle:
    """Session messages over the dongle's JSONL serial port."""

    def __init__(self, port):
        import serial  # only the dongle link needs pyserial; the verifier doesn't

        self.s = serial.Serial(port, 115200, timeout=0.2)
        time.sleep(0.3)
        self.s.reset_input_buffer()

    def write(self, obj):
        self.s.write((json.dumps(obj, separators=(",", ":")) + "\n").encode())

    def touch_soon(self):
        threading.Timer(0.4, lambda: self.write({"cmd": "fido_touch"})).start()

    def call(self, op, body=b""):
        msg = bytes([op]) + body
        chunks = [msg[i:i + 100] for i in range(0, len(msg), 100)]
        for i, c in enumerate(chunks):
            line = {"cmd": "sess", "h": c.hex()}
            if i == 0:
                line["start"] = 1
            if i < len(chunks) - 1:
                line["more"] = 1
            self.write(line)
        deadline = time.time() + 5
        buf = b""
        while time.time() < deadline:
            buf += self.s.read(512)
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                try:
                    ev = json.loads(raw)
                except ValueError:
                    continue
                if ev.get("event") == "sess":
                    if "error" in ev:
                        raise RuntimeError("dongle: " + ev["error"])
                    resp = bytes.fromhex(ev["h"])
                    return resp[0], resp[1:]
        raise TimeoutError("no session reply from the dongle")


# ---------------------------------------------------------------- the server
class Server:
    """FIDO2 relying party + RFC 9421 verifier for dongle-bound sessions."""

    def __init__(self):
        self.rp = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name="HID-HOP demo"))
        self.creds = []
        self.sessions = {}

    def session_challenge(self, server_nonce, session_pub, ttl):
        return hashlib.sha256(TAG + server_nonce + session_pub + ttl.to_bytes(4, "big")).digest()

    def start(self, session_pub, ttl):
        nonce = os.urandom(32)
        challenge = self.session_challenge(nonce, session_pub, ttl)
        opts, state = self.rp.authenticate_begin(self.creds, user_verification="discouraged",
                                                 challenge=challenge)
        return nonce, opts, (state, session_pub, ttl)

    def finish(self, pending, response):
        """Returns the session id, derived from the key (as the stick does)."""
        state, session_pub, ttl = pending
        # Verifies the assertion and that its challenge is the one bound to
        # this session key: the sign-in vouches for the key.
        self.rp.authenticate_complete(state, self.creds, response)
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + session_pub)
        sid = hashlib.sha256(session_pub).digest()[:8].hex()
        if sid in self.sessions:
            raise ValueError("a session with this key is already open")
        self.sessions[sid] = {"key": key, "expires": time.time() + min(max(ttl, 1), MAX_TTL_S),
                              "last_nonce": 0}
        return sid

    def handle(self, req):
        """Verify one signed request; returns (accepted, reason)."""
        try:
            label, params, components, fields = parse_signature_input(
                req["headers"]["signature-input"])
            nonce, created, keyid = signed_values(fields, components, COMPONENTS)
            sig = parse_signature(req["headers"]["signature"], label)
        except ValueError as e:
            return False, f"bad Signature-Input: {e}"
        sess = self.sessions.get(keyid)
        if not sess:
            return False, "unknown session"
        if time.time() > sess["expires"]:
            return False, "session expired"
        if abs(time.time() - created) > 300:
            return False, "stale created"
        if nonce <= sess["last_nonce"]:
            return False, f"replayed or out-of-order nonce {nonce} (last {sess['last_nonce']})"
        if req["headers"]["content-digest"] != content_digest(req["body"]):
            return False, "body doesn't match content-digest"
        base = signature_base(req, params)
        der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
        try:
            sess["key"].verify(der, base.encode(), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False, "bad signature"
        sess["last_nonce"] = nonce
        return True, "ok"


# ---------------------------------------------------------------- RFC 9421
COMPONENTS = ("@method", "@target-uri", "content-digest", "content-type")


# ---------------------------------------------------------------- RFC 8941
# Signature-Input is parsed as an RFC 8941 dictionary, not split on ";": a
# quoted string may hold ";" and "=" (a tag such as "x;nonce=9" is one
# string), and a name given twice or unknown is refused, so the nonce, time
# and key id read here are the ones the stick checked before it signed.
SIGNATURE_PARAMS = {"created": int, "expires": int, "nonce": str, "keyid": str, "alg": str,
                    "tag": str}
_KEY_FIRST = frozenset("abcdefghijklmnopqrstuvwxyz*")
_KEY_REST = _KEY_FIRST | frozenset("0123456789_-.")
_DIGITS = frozenset("0123456789")


def _sf_key(s, i):
    if i >= len(s) or s[i] not in _KEY_FIRST:
        raise ValueError(f"expected a key at {i}")
    j = i + 1
    while j < len(s) and s[j] in _KEY_REST:
        j += 1
    return s[i:j], j


def _sf_string(s, i):
    out, i = [], i + 1  # past the opening quote
    while i < len(s):
        c = s[i]
        if c == "\\":
            if i + 1 >= len(s) or s[i + 1] not in '"\\':
                raise ValueError("bad escape in a string")
            out.append(s[i + 1])
            i += 2
        elif c == '"':
            return "".join(out), i + 1
        elif " " <= c <= "~":
            out.append(c)
            i += 1
        else:
            raise ValueError("bad character in a string")
    raise ValueError("unterminated string")


def _sf_integer(s, i):
    j = i + 1 if s[i] == "-" else i
    k = j
    while k < len(s) and s[k] in _DIGITS:
        k += 1
    if k == j or k - j > 15:
        raise ValueError("bad integer")
    if k < len(s) and s[k] == ".":
        raise ValueError("decimals are not used here")
    return int(s[i:k]), k


def _sf_bare_item(s, i):
    if i < len(s) and s[i] == '"':
        return _sf_string(s, i)
    if i < len(s) and (s[i] == "-" or s[i] in _DIGITS):
        return _sf_integer(s, i)
    raise ValueError(f"expected a string or an integer at {i}")


def _sf_parameters(s, i):
    params = {}
    while i < len(s) and s[i] == ";":
        i += 1
        while i < len(s) and s[i] == " ":
            i += 1
        key, i = _sf_key(s, i)
        if key in params:
            raise ValueError(f"parameter {key} given twice")
        if i < len(s) and s[i] == "=":
            params[key], i = _sf_bare_item(s, i + 1)
        else:
            params[key] = True
    return params, i


def parse_signature_input(value):
    """`label=("c1" "c2" ...);name=value...` as an RFC 8941 dictionary with
    exactly one member, whose covered components are plain strings and whose
    parameters are the RFC 9421 ones, each at most once.

    Returns (label, the member's value exactly as received, which is the
    signed @signature-params value, the components, the parameters)."""
    s = value.strip(" ")
    if not all(" " <= c <= "~" for c in s):
        raise ValueError("Signature-Input holds a character outside printable ASCII")
    label, i = _sf_key(s, 0)
    if i >= len(s) or s[i] != "=":
        raise ValueError("expected label=")
    start = i = i + 1
    if i >= len(s) or s[i] != "(":
        raise ValueError("expected the covered components in parentheses")
    i += 1
    components = []
    while True:
        while i < len(s) and s[i] == " ":
            i += 1
        if i < len(s) and s[i] == ")":
            i += 1
            break
        if i >= len(s) or s[i] != '"':
            raise ValueError("covered components must be strings")
        name, i = _sf_string(s, i)
        if i >= len(s) or s[i] not in " )":
            raise ValueError("covered components take no parameters and are separated by spaces")
        components.append(name)
    params, i = _sf_parameters(s, i)
    if i != len(s):
        if s[i] == ",":
            raise ValueError("only one signature is accepted")
        raise ValueError(f"unexpected text after the parameters at {i}")
    if len(set(components)) != len(components):
        raise ValueError("a component is listed twice")
    for key, val in params.items():
        want = SIGNATURE_PARAMS.get(key)
        if want is None:
            raise ValueError(f"unknown parameter {key}")
        if type(val) is not want:
            raise ValueError(f"parameter {key} has the wrong type")
    return label, s[start:], tuple(components), params


def parse_signature(value, label):
    """`label=:<base64>:` holding a 64-byte r||s."""
    s = value.strip(" ")
    prefix = label + "=:"
    if not s.startswith(prefix) or not s.endswith(":") or len(s) <= len(prefix):
        raise ValueError("Signature must be the same label with one byte sequence")
    raw = base64.b64decode(s[len(prefix):-1], validate=True)
    if len(raw) != 64:
        raise ValueError("signature must be 64 bytes (r||s)")
    return raw


def signed_values(params, components, required_components):
    """The nonce, created and keyid from a parsed Signature-Input, after
    checking it covers exactly what this verifier rebuilds."""
    if components != tuple(required_components):
        raise ValueError("covered components must be " + " ".join(required_components))
    for key in ("created", "nonce", "keyid", "alg"):
        if key not in params:
            raise ValueError(f"parameter {key} is missing")
    if params["alg"] != "ecdsa-p256-sha256":
        raise ValueError("alg must be ecdsa-p256-sha256")
    nonce = params["nonce"]
    if not (nonce and all(c in _DIGITS for c in nonce) and len(nonce) <= 10):
        raise ValueError("nonce must be a decimal counter")
    return int(nonce), params["created"], params["keyid"]


def content_digest(body):
    return f"sha-256=:{b64(hashlib.sha256(body).digest())}:"


def component(req, name):
    if name == "@method":
        return req["method"]
    if name == "@target-uri":
        return req["url"]
    return req["headers"][name]


def signature_base(req, params):
    lines = [f'"{c}": {component(req, c)}' for c in COMPONENTS]
    lines.append(f'"@signature-params": {params}')
    return "\n".join(lines)


def sign_request(dongle, req, tamper_nonce=False):
    st, r = dongle.call(0x03, int(time.time()).to_bytes(8, "little"))
    if st != OK:
        raise RuntimeError("begin refused: " + ERRORS.get(st, hex(st)))
    nonce = int.from_bytes(r[0:4], "little")
    created = int.from_bytes(r[4:12], "little")
    keyid = r[12:20].hex()
    if tamper_nonce:
        nonce += 5  # a host trying to pick its own nonce
    inner = " ".join(f'"{c}"' for c in COMPONENTS)
    params = f'({inner});created={created};nonce="{nonce}";keyid="{keyid}";alg="ecdsa-p256-sha256"'
    base = signature_base(req, params).encode()
    for i in range(0, len(base), 100):
        st, _ = dongle.call(0x04, base[i:i + 100])
        if st != OK:
            raise RuntimeError("data refused: " + ERRORS.get(st, hex(st)))
    st, r = dongle.call(0x05)
    if st != OK:
        raise RuntimeError("dongle refused to sign: " + ERRORS.get(st, hex(st)))
    sig = r[:64]  # followed by the pre-issued next nonce and created
    req["headers"]["signature-input"] = f"sig1={params}"
    req["headers"]["signature"] = f"sig1=:{b64(sig)}:"
    return req


def make_request(amount):
    body = json.dumps({"to": "savings", "amount": amount}).encode()
    return {"method": "POST", "url": f"{ORIGIN}/api/transfer", "body": body,
            "headers": {"content-type": "application/json", "content-digest": content_digest(body)}}


# ---------------------------------------------------------------- run
class UI(UserInteraction):
    def __init__(self, dongle, auto, say=False):
        self.dongle, self.auto, self.say = dongle, auto, say

    def prompt_up(self):
        if self.auto:
            print("   (approving over dev serial)")
            self.dongle.touch_soon()
        else:
            print("   >>> press the dongle's button")
            if self.say:
                # Spoken, so whoever is at the dongle knows the moment to press
                # (an early press is ignored by design).
                subprocess.Popen(["say", "Press the dongle button now"])

    def request_pin(self, permissions, rp_id):
        return None

    def request_uv(self, permissions, rp_id):
        return False


def step(title):
    print(f"\n== {title}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", required=True)
    ap.add_argument("--serial-touch", action="store_true")
    ap.add_argument("--ttl", type=int, default=600)
    ap.add_argument("--say", action="store_true", help="speak the press prompt (macOS)")
    a = ap.parse_args()

    dongle = Dongle(a.serial)
    dev = next(CtapHidDevice.list_devices(), None)
    if dev is None:
        sys.exit("no FIDO device found")
    client = Fido2Client(dev, DefaultClientDataCollector(ORIGIN), user_interaction=UI(dongle, a.serial_touch, a.say))
    server = Server()

    step("1. Register a passkey for the web app (normal FIDO2)")
    opts, state = server.rp.register_begin(
        PublicKeyCredentialUserEntity(id=b"demo-user", name="demo"), user_verification="discouraged")
    reg = client.make_credential(opts.public_key)
    server.creds.append(server.rp.register_complete(state, reg).credential_data)
    print("   registered")

    step("2. Ask the dongle for a session key (private half stays inside)")
    st, r = dongle.call(0x01)
    assert st == OK, ERRORS.get(st)
    sid, session_pub = r[0:8], r[8:72]
    print(f"   session id {sid.hex()}, public key {session_pub[:8].hex()}…")

    step("3. Sign in with FIDO2; the challenge commits to the session key")
    server_nonce, opts, pending = server.start(session_pub, a.ttl)
    result = client.get_assertion(opts.public_key)
    response = result.get_response(0)
    assert server.finish(pending, response) == sid.hex(), "session id is derived from the key"
    print("   server verified the sign-in and now trusts the session key")

    step("4. Hand the dongle the signed client data to activate the session")
    client_data = bytes(response.response.client_data)
    body = bytes([len(server_nonce)]) + server_nonce + a.ttl.to_bytes(4, "little") + client_data
    st, r = dongle.call(0x02, body)
    assert st == OK, "activate: " + ERRORS.get(st, hex(st))
    print(f"   active for {int.from_bytes(r[0:4], 'little')} s, origin {r[4:].decode()}")

    step("5. Sign and send requests (no more button presses)")
    sent = []
    for amount in (10, 25, 40):
        req = sign_request(dongle, make_request(amount))
        ok, why = server.handle(req)
        print(f"   transfer {amount}: {'ACCEPTED' if ok else 'REJECTED'} ({why})  {req['headers']['signature-input'][-60:]}")
        assert ok
        sent.append(req)

    step("6. Attacks")
    # Tamper with fresh, never-sent requests, so only the digest/signature
    # (not the replay check) can catch them.
    fresh = sign_request(dongle, make_request(50))
    edited = dict(fresh, body=json.dumps({"to": "attacker", "amount": 50}).encode())
    ok, why = server.handle(edited)
    print(f"   man-in-the-middle edits the body: {'ACCEPTED' if ok else 'REJECTED'} ({why})")
    assert not ok and "content-digest" in why
    fresh = sign_request(dongle, make_request(60))
    body = json.dumps({"to": "attacker", "amount": 60}).encode()
    forged = dict(fresh, body=body,
                  headers=dict(fresh["headers"], **{"content-digest": content_digest(body)}))
    ok, why = server.handle(forged)
    print(f"   ...and recomputes the digest too: {'ACCEPTED' if ok else 'REJECTED'} ({why})")
    assert not ok and why == "bad signature"
    ok, why = server.handle(fresh)
    print(f"   the genuine request still goes through: {'ACCEPTED' if ok else 'REJECTED'} ({why})")
    assert ok
    ok, why = server.handle(sent[0])
    print(f"   replay of the first request: {'ACCEPTED' if ok else 'REJECTED'} ({why})")
    assert not ok
    try:
        sign_request(dongle, make_request(99), tamper_nonce=True)
        print("   host picks its own nonce: SIGNED (unexpected)")
        sys.exit(1)
    except RuntimeError as e:
        print(f"   host picks its own nonce: REFUSED by the dongle ({e})")

    step("7. Close the session")
    st, _ = dongle.call(0x06)
    assert st == OK
    try:
        sign_request(dongle, make_request(1))
        print("   after close: SIGNED (unexpected)")
        sys.exit(1)
    except RuntimeError as e:
        print(f"   after close: REFUSED ({e})")
    print("\nALL CHECKS PASSED")


if __name__ == "__main__":
    main()
