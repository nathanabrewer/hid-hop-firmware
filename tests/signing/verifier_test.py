#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Checks of the two reference RFC 9421 verifiers: the signing console's
service (tools/signing-console/server.py) and the end-to-end demo
(scripts/continuous_signing_demo.py).

Run by scripts/check_fido.sh when FIDO_PYTHON is set (needs fido2 and
cryptography; no device, no serial port, no network):

    verifier_test.py

The main case is the line from the 2026-12-05 review: the stick's own
nonce, time and key id, then a tag that a verifier splitting on ";" would
read as a later nonce and time. Both verifiers must read the true values.
The service is also checked for its replay rule (one locked step, under
threads), its session id (derived from the key) and its lifetime cap. All
keys and values here are invented.
"""
import hashlib
import importlib.util
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parents[2]
COMPONENTS = '("@method" "@target-uri" "content-digest" "content-type")'
KEYID = "00112233aabbccdd"
ATTACK_TAG = "x;created=1999999999;nonce=4000000000"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def params(nonce, created, keyid=KEYID, extra=""):
    return (f'{COMPONENTS};created={created};nonce="{nonce}";keyid="{keyid}";'
            f'alg="ecdsa-p256-sha256"{extra}')


def attack_params(nonce, created, keyid=KEYID):
    # The review's line, exactly: the issued values, then the tag.
    return params(nonce, created, keyid, f';tag="{ATTACK_TAG}"')


def refused(parse, value, why):
    try:
        parse(value)
    except ValueError:
        return
    raise AssertionError(f"accepted {why}: {value}")


def check_parser(module, who):
    parse = module.parse_signature_input

    def read(value):
        label, text, components, fields = parse(value)
        nonce, created, keyid = module.signed_values(fields, components, module.COMPONENTS)
        return label, text, nonce, created, keyid, fields

    # The attack line: the true values are read, the tag is one string.
    value = "sig1=" + attack_params(7, 1794200000)
    label, text, nonce, created, keyid, fields = read(value)
    assert (label, nonce, created, keyid) == ("sig1", 7, 1794200000, KEYID), who
    assert fields["tag"] == ATTACK_TAG, who
    assert text == value[len("sig1="):], who  # the signed text, unchanged

    # Escaped quotes inside a string are part of it, not its end.
    _, _, nonce, created, _, fields = read(
        "sig1=" + params(7, 1794200000, extra=r';tag="a\";nonce=\"9"'))
    assert (nonce, created, fields["tag"]) == (7, 1794200000, 'a";nonce="9'), who
    # RFC 8941 spaces after ";" and around the items are fine.
    _, _, nonce, _, _, _ = read(
        'sig1=( "@method" "@target-uri"  "content-digest" "content-type" ); created=5;'
        f' nonce="8";keyid="{KEYID}";alg="ecdsa-p256-sha256"')
    assert nonce == 8, who

    def bad(value, why):
        refused(read, value, f"{who}: {why}")

    bad("sig1=" + params(7, 1, extra=';nonce="4000000000"'), "a second nonce")
    bad("sig1=" + params(7, 1, extra=";created=1999999999"), "a second created")
    bad("sig1=" + params(7, 1, extra=';tag="a";tag="b"'), "a second tag")
    bad("sig1=" + params(7, 1, extra=";foo=1"), "an unknown parameter")
    bad("sig1=" + params(7, 1, extra=";tag"), "a parameter without a value")
    bad("sig1=" + params(7, 1).replace('nonce="7"', "nonce=7"), "a nonce that is not a string")
    bad("sig1=" + params(7, 1).replace("created=1", 'created="1"'), "a created that is a string")
    bad("sig1=" + params("0x7", 1), "a nonce that is not decimal")
    bad("sig1=" + params(7, 1).replace("created=1", "created=1.5"), "a decimal created")
    bad("sig1=" + params(7, 1).replace(';alg="ecdsa-p256-sha256"', ""), "no alg")
    bad("sig1=" + params(7, 1).replace("ecdsa-p256-sha256", "hmac-sha256"), "another alg")
    bad("sig1=" + params(7, 1) + ' ;x', "text after the parameters")
    bad("sig1=" + params(7, 1) + ", sig2=" + params(8, 1), "a second signature")
    bad("sig1=" + params(7, 1).replace('"@method"', '"@method";req'), "a component parameter")
    bad("sig1=" + params(7, 1).replace('"@method" ', '"@method"'), "items not separated")
    bad("sig1=" + params(7, 1).replace('"content-type"', '"content-digest"'), "a component twice")
    bad("sig1=" + params(7, 1).replace(' "content-type"', ""), "fewer components than required")
    bad("sig1=" + params(7, 1, extra=';tag="unterminated'), "an unterminated string")
    bad("sig1=" + params(7, 1, extra=r';tag="a\b"'), "a bad escape")
    bad("Sig1=" + params(7, 1), "an upper-case label")
    bad("sig1=" + params(7, 1, extra=';tag="café"'), "a non-ASCII character")


class Headers(dict):
    """Header lookup as http.server gives it (case-insensitive get)."""

    def get(self, key, default=None):
        for k, v in self.items():
            if k.lower() == key.lower():
                return v
        return default


class Request:
    def __init__(self, command, path, headers):
        self.command, self.path, self.headers = command, path, Headers(headers)


def signed(server, key, nonce, created, keyid, body=b'{"amount":5}', path="/api/transfer",
           attack=False):
    """A request to the service, signed the way the stick signs it."""
    digest = server.content_digest(body)
    text = (attack_params if attack else params)(nonce, created, keyid)
    base = "\n".join([
        '"@method": POST',
        f'"@target-uri": {server.ORIGIN}{path}',
        f'"content-digest": {digest}',
        '"content-type": application/json',
        f'"@signature-params": {text}',
    ])
    r, s = decode_dss_signature(key.sign(base.encode(), ec.ECDSA(hashes.SHA256())))
    sig = server.b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return Request("POST", path, {
        "Content-Type": "application/json", "Content-Digest": digest,
        "Signature-Input": f"sig1={text}", "Signature": f"sig1=:{sig}:",
    }), body


def open_session(server):
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    pub = numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    sid = server.session_id(pub)
    assert sid == hashlib.sha256(pub).digest()[:8].hex()
    with server.lock:
        server.sessions[sid] = {"sid": sid, "key": key.public_key(), "expires": time.time() + 600,
                                "last_nonce": 0, "signed": 0}
    return key, sid


def check_service(server):
    key, sid = open_session(server)
    now = int(time.time())

    # The attack line verifies (it is what the stick signed) with the true
    # nonce; a later honest request is not refused as a replay.
    ok, checks, s = server.verify(*signed(server, key, 7, now, sid, attack=True))
    assert ok, checks
    assert s["last_nonce"] == 7, s["last_nonce"]
    ok, checks, _ = server.verify(*signed(server, key, 8, now, sid))
    assert ok, checks

    # The same request twice: the second is a replay.
    request = signed(server, key, 20, now, sid)
    assert server.verify(*request)[0]
    ok, checks, _ = server.verify(*request)
    assert not ok and checks[-1]["check"] == "nonce increases (no replay)", checks

    # Out of order: a lower nonce after a higher one is refused, and the
    # higher one stays the floor.
    assert server.verify(*signed(server, key, 30, now, sid))[0]
    assert not server.verify(*signed(server, key, 29, now, sid))[0]
    assert server.sessions[sid]["last_nonce"] == 30

    # One request sent many times at once: exactly one gets through.
    request = signed(server, key, 40, now, sid)
    results, start = [], threading.Barrier(16)

    def send():
        start.wait()
        results.append(server.verify(*request)[0])

    threads = [threading.Thread(target=send) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1, results
    assert server.sessions[sid]["last_nonce"] == 40

    # Lifetimes are capped at the stick's maximum.
    assert server.effective_ttl(2 ** 32 - 1) == 8 * 3600
    assert server.effective_ttl(0) == 1
    assert server.effective_ttl(900) == 900

    # A closed session accepts nothing more.
    server.close_session(server.sessions[sid])
    ok, checks, _ = server.verify(*signed(server, key, 50, now, sid))
    assert not ok and checks[-1]["check"].startswith("keyid is a session"), checks


def check_demo(demo):
    server = demo.Server()
    key = ec.generate_private_key(ec.SECP256R1())
    keyid = "a1b2c3d4e5f60718"
    server.sessions[keyid] = {"key": key.public_key(), "expires": time.time() + 600,
                              "last_nonce": 0}
    body = b'{"to":"savings","amount":5}'
    req = {"method": "POST", "url": f"{demo.ORIGIN}/api/transfer", "body": body,
           "headers": {"content-type": "application/json",
                       "content-digest": demo.content_digest(body)}}
    text = attack_params(7, int(time.time()), keyid)
    base = demo.signature_base(req, text).encode()
    r, s = decode_dss_signature(key.sign(base, ec.ECDSA(hashes.SHA256())))
    req["headers"]["signature-input"] = f"sig1={text}"
    req["headers"]["signature"] = "sig1=:" + demo.b64(r.to_bytes(32, "big") + s.to_bytes(32, "big")) + ":"
    ok, why = server.handle(req)
    assert ok, why
    assert server.sessions[keyid]["last_nonce"] == 7


def main():
    server = load("console_server", ROOT / "tools/signing-console/server.py")
    demo = load("signing_demo", ROOT / "scripts/continuous_signing_demo.py")
    check_parser(server, "server.py")
    check_parser(demo, "continuous_signing_demo.py")
    check_service(server)
    check_demo(demo)
    print("RFC 9421 verifier checks passed (server.py and continuous_signing_demo.py)")


if __name__ == "__main__":
    sys.exit(main())
