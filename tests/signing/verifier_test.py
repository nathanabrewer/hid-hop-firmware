#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Checks of the two reference RFC 9421 verifiers: the signing console's
service (tools/signing-console/server.py) and the end-to-end demo
(scripts/continuous_signing_demo.py).

Run by scripts/check_fido.sh when FIDO_PYTHON is set (needs fido2 and
cryptography; no device, no serial port, no network):

    verifier_test.py

The parser case is the line from the 2026-12-05 review: the stick's own
nonce, time and key id, then a tag that a verifier splitting on ";" would
read as a later nonce and time. The stick no longer signs that tag, but a
verifier must still read the true values from it. The service is also
checked for its replay rule (one locked step, under threads), its session id
(derived from the key) and its lifetime cap; both verifiers for the v2
challenge (one test vector shared with the stick's tests), the sign-in time
limit, the clock check that sets a session's offset (including a host that
holds the sign-in back), the allowance for clock drift, the idle limit,
`created` ahead of the server's clock, and `expires`. Sign-ins come from a
software credential made here. All keys and values here are invented.
"""
import hashlib
import http.client
import importlib.util
import os
import socket
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fido2.cose import ES256
from fido2.webauthn import (AttestedCredentialData, AuthenticationResponse,
                            AuthenticatorAssertionResponse, AuthenticatorData,
                            CollectedClientData)

ROOT = Path(__file__).resolve().parents[2]
COMPONENTS = '("@method" "@target-uri" "content-digest" "content-type")'
KEYID = "00112233aabbccdd"
ATTACK_TAG = "x;created=1999999999;nonce=4000000000"
# The challenge vector shared with fido/authenticator/tests/session.rs: nonce
# 00..0f, public key 40..7f, ttl 900, server time 1767225600.
VECTOR = (bytes(range(16)), bytes(range(0x40, 0x80)), 900, 1767225600,
          "47d5db0c44bf2d0843db295047525ccf2d42c46c262680b60b94fba3c7f1dd81")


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
           attack=False, extra=""):
    """A request to the service, signed the way the stick signs it."""
    digest = server.content_digest(body)
    text = attack_params(nonce, created, keyid) if attack else params(nonce, created, keyid, extra)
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
    # A session already through its clock check; the requests here carry
    # wall-clock created values, which the offset maps to the monotonic clock.
    mono = time.monotonic()
    with server.lock:
        server.sessions[sid] = {"sid": sid, "key": key.public_key(), "expires": mono + 600,
                                "offset": mono - time.time(), "clock_token": "done",
                                "clock_at": mono, "last_used": mono, "last_nonce": 0,
                                "signed": 0}
    return key, sid


def check_service(server):
    key, sid = open_session(server)
    now = int(time.time())

    # The review's attack line, signed here as if by a key that would sign
    # it (the stick itself now refuses that tag): the verifier reads the
    # true nonce from it, and a later honest request is not refused as a
    # replay.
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
    mono = time.monotonic()
    server.sessions[keyid] = {"key": key.public_key(), "expires": mono + 600,
                              "offset": mono - time.time(), "clock_token": "done",
                              "clock_at": mono, "last_used": mono, "last_nonce": 0}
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


class Credential:
    """A software FIDO2 credential, to sign in without a device."""

    def __init__(self, rp_id, origin):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.id = os.urandom(16)
        self.rp_id, self.origin, self.count = rp_id, origin, 0
        self.data = AttestedCredentialData.create(b"\0" * 16, self.id,
                                                  ES256.from_cryptography_key(self.key.public_key()))

    def assert_(self, challenge):
        """An assertion with user presence over `challenge`."""
        self.count += 1
        client_data = CollectedClientData.create(type="webauthn.get", challenge=challenge,
                                                 origin=self.origin)
        auth_data = AuthenticatorData.create(hashlib.sha256(self.rp_id.encode()).digest(),
                                             AuthenticatorData.FLAG.UP, self.count)
        sig = self.key.sign(bytes(auth_data) + client_data.hash, ec.ECDSA(hashes.SHA256()))
        return AuthenticationResponse(raw_id=self.id, response=AuthenticatorAssertionResponse(
            client_data=client_data, authenticator_data=auth_data, signature=sig))


def session_key():
    key = ec.generate_private_key(ec.SECP256R1())
    n = key.public_key().public_numbers()
    return key, n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


def v1_challenge(nonce, pub, ttl):
    return hashlib.sha256(b"hidhop-session-v1" + nonce + pub + ttl.to_bytes(4, "big")).digest()


def refused_call(call, why):
    try:
        call()
    except ValueError:
        return
    raise AssertionError(f"accepted {why}")


def check_challenge_vector(module, who):
    nonce, pub, ttl, server_time, want = VECTOR
    assert module.TAG == b"hidhop-session-v2", who
    assert module.session_challenge(nonce, pub, ttl, server_time).hex() == want, who
    assert v1_challenge(nonce, pub, ttl).hex() != want, who


# The tests' clocks: monotonic seconds (what the verifiers measure intervals
# on) and the wall clock (only for server_time), on unrelated bases.
M0 = 5_000.0
WALL = 1_800_000_000.0


def check_service_v2(server):
    """Sign-in, clock check, drift, fast-clock and idle rules of the console's service."""
    cred = Credential("localhost", server.ORIGIN)
    server.creds.append(cred.data)

    def opened(start_at, accept_at, ttl=900):
        key, pub = session_key()
        sid, nonce, server_time, _ = server.start_session(pub, ttl, now=start_at, wall=WALL)
        assert server_time == int(WALL)
        ttl_seen, token = server.activate_session(
            sid, cred.assert_(server.session_challenge(nonce, pub, ttl, server_time)),
            now=accept_at)
        assert ttl_seen == ttl and server.sessions[sid]["offset"] is None
        return key, sid, server_time, token

    nonce = iter(range(1, 100000))

    def check(key, sid, created, at, extra="", ok=True, failed=None, signer=None):
        result, checks, _ = server.verify(
            *signed(server, signer or key, next(nonce), created, sid, extra=extra), now=at)
        assert result == ok, checks
        if failed:
            assert checks[-1]["check"] == failed, checks

    # The stick's created is the server's time from the challenge plus its
    # uptime since ACTIVATE. Here ACTIVATE was at M0 + 8 and the sign-in
    # reached the server at M0 + 10, which issued the clock token.
    key, sid, st, token = opened(M0, M0 + 10)
    stick = lambda t: st + int(t - (M0 + 8))  # the stick's created at time t
    # Before the clock check nothing else is accepted.
    check(key, sid, stick(M0 + 11), M0 + 11, ok=False,
          failed="first request is the clock check")
    check(key, sid, stick(M0 + 11), M0 + 11, extra=';tag="wrong"', ok=False,
          failed="first request is the clock check")
    # The clock check, signed at M0 + 11: offset = token time - its created,
    # so created + offset is on the monotonic clock (here M0 + 10 for M0 + 11).
    check(key, sid, stick(M0 + 11), M0 + 11, extra=f';tag="{token}"')
    assert server.sessions[sid]["offset"] == (M0 + 10) - stick(M0 + 11)
    check(key, sid, stick(M0 + 20), M0 + 20)
    # Ahead of the server's clock: 5 s (and the drift allowance) is allowed.
    check(key, sid, stick(M0 + 20) + 6, M0 + 20)
    # Old: the window counts from created + offset, less the drift allowance
    # (600 ppm of the time since the clock check: 0.19 s here).
    check(key, sid, stick(M0 + 20), M0 + 19 + 299)
    check(key, sid, stick(M0 + 20), M0 + 19 + 300, ok=False, failed="created is fresh")
    # expires is on the session's clock too, and must not have passed.
    check(key, sid, stick(M0 + 330), M0 + 330, extra=";expires=" + str(stick(M0 + 330) + 5))
    check(key, sid, stick(M0 + 330), M0 + 335, extra=";expires=" + str(stick(M0 + 330) + 5),
          ok=False, failed="expires has not passed")
    # Further ahead than allowed, but not signed by the session's key: refused,
    # and the session is kept (an unsigned request can't end it).
    stranger, _ = session_key()
    check(key, sid, stick(M0 + 400) + 7, M0 + 400, ok=False,
          failed="signature verifies (ecdsa-p256-sha256)", signer=stranger)
    assert sid in server.sessions
    # Signed and further ahead than allowed: the stick's clock runs fast, and
    # the session is forgotten.
    check(key, sid, stick(M0 + 400) + 7, M0 + 400, ok=False,
          failed="created not ahead of the server's clock")
    assert sid not in server.sessions

    # Idle for more than 10 minutes: refused, and the session is forgotten.
    key, sid, st, token = opened(M0, M0 + 10)
    stick = lambda t: st + int(t - (M0 + 8))
    check(key, sid, stick(M0 + 11), M0 + 11, extra=f';tag="{token}"')
    last = server.sessions[sid]["last_used"]
    check(key, sid, stick(last + 601), last + 601, ok=False, failed="session not idle")
    assert sid not in server.sessions

    # A clock check that comes back more than 5 s after its token: refused,
    # and the session is forgotten.
    key, sid, st, token = opened(M0, M0 + 10)
    check(key, sid, st + 3, M0 + 15.5, extra=f';tag="{token}"', ok=False,
          failed="clock check came back in time")
    assert sid not in server.sessions

    # The review's case C2: ACTIVATE at M0 + 1, and a host that holds the
    # sign-in back until M0 + 119. Before the clock check, a signature was
    # accepted up to 418 s after it was made. Now the host can only use
    # values issued up to 5 s before the token (the stick's limit), so the
    # offset is wrong by at most about 6 s.
    key, sid, st, token = opened(M0, M0 + 119)
    stick = lambda t: st + int(t - (M0 + 1))
    check(key, sid, stick(M0 + 114), M0 + 123, extra=f';tag="{token}"')
    made = M0 + 200
    check(key, sid, stick(made), made)                  # signed and sent at once
    check(key, sid, stick(made), made + 304)            # held: still in the window
    check(key, sid, stick(made), made + 306, ok=False, failed="created is fresh")

    # A stick whose clock runs 5000 ppm fast (far outside the RC oscillator's
    # declared 500 ppm): a page signing a request a minute is refused, and the
    # session forgotten, once the clock reads ahead beyond the allowance,
    # after about 23 minutes. A signature made just before is then refused
    # too: the fast clock cannot stretch the window.
    key, sid, st, token = opened(M0, M0 + 10, ttl=8 * 3600)
    fast = lambda t: st + int((t - (M0 + 8)) * 1.005)
    check(key, sid, fast(M0 + 11), M0 + 11, extra=f';tag="{token}"')
    t, held = M0 + 11, None
    while sid in server.sessions and t < M0 + 8 * 3600:
        t += 60
        result, checks, _ = server.verify(*signed(server, key, next(nonce), fast(t), sid), now=t)
        if result:
            held = fast(t)
        else:
            assert checks[-1]["check"] == "created not ahead of the server's clock", checks
    assert sid not in server.sessions and t - (M0 + 11) < 1500, t - (M0 + 11)
    check(key, sid, held, t + 30, ok=False, failed="keyid is a session a FIDO2 sign-in vouched for")

    # forget_stale drops a session whose clock check did not come in time,
    # and idle ones.
    key, sid, st, token = opened(M0, M0 + 1)
    server.forget_stale(M0 + 1 + 5)
    assert sid in server.sessions
    server.forget_stale(M0 + 1 + 5.5)
    assert sid not in server.sessions
    key, sid, st, token = opened(M0, M0 + 1)
    check(key, sid, st + 1, M0 + 2, extra=f';tag="{token}"')
    server.forget_stale(M0 + 2 + 600)
    assert sid in server.sessions
    server.forget_stale(M0 + 2 + 601)
    assert sid not in server.sessions

    # A sign-in more than 120 s after the start is refused, and a stale
    # start is forgotten.
    key, pub = session_key()
    sid, n, st, _ = server.start_session(pub, 900, now=M0, wall=WALL)
    good = cred.assert_(server.session_challenge(n, pub, 900, st))
    refused_call(lambda: server.activate_session(sid, good, now=M0 + 121), "a late sign-in")
    assert sid not in server.sessions and sid not in server.pending
    sid, n, st, _ = server.start_session(pub, 900, now=M0, wall=WALL)
    server.forget_stale(M0 + 121)
    assert sid not in server.pending

    # The v1 challenge, or the v2 one with another time or ttl, is refused.
    for why, challenge in [
        ("a v1 challenge", lambda n, st: v1_challenge(n, pub, 900)),
        ("another server time", lambda n, st: server.session_challenge(n, pub, 900, st + 1)),
        ("another ttl", lambda n, st: server.session_challenge(n, pub, 3600, st)),
    ]:
        sid, n, st, _ = server.start_session(pub, 900, now=M0, wall=WALL)
        response = cred.assert_(challenge(n, st))
        refused_call(lambda: server.activate_session(sid, response, now=M0 + 5), why)
        assert sid not in server.sessions, why
    server.creds.remove(cred.data)


class NoWallClock:
    """While active, reading the wall clock fails the test: every interval
    must be measured on the monotonic clock, which a change to the
    computer's clock does not move."""

    def __enter__(self):
        self.real = time.time

        def refuse():
            raise AssertionError("an interval was measured on the wall clock")
        time.time = refuse

    def __exit__(self, *exc):
        time.time = self.real


def check_service_wall_clock(server):
    """The service with its real clocks: after start (which reads the wall
    clock for server_time), sign-in, clock check, requests and forgetting
    never read the wall clock."""
    cred = Credential("localhost", server.ORIGIN)
    server.creds.append(cred.data)
    key, pub = session_key()
    sid, n, st, _ = server.start_session(pub, 900)
    response = cred.assert_(server.session_challenge(n, pub, 900, st))
    with NoWallClock():
        _, token = server.activate_session(sid, response)
        ok, checks, _ = server.verify(*signed(server, key, 1, st, sid, extra=f';tag="{token}"'))
        assert ok, checks
        ok, checks, _ = server.verify(*signed(server, key, 2, st, sid))
        assert ok, checks
        server.forget_stale()
        assert sid in server.sessions
    server.close_session(server.sessions[sid])
    server.creds.remove(cred.data)


def check_demo_v2(demo):
    """The same rules in the demo's verifier."""
    server = demo.Server()
    cred = Credential(demo.RP_ID, demo.ORIGIN)
    server.creds.append(cred.data)
    count = iter(range(1, 100000))

    def opened(accept_at, ttl=900):
        key, pub = session_key()
        nonce, st, _, pending = server.start(pub, ttl, now=M0, wall=WALL)
        assert st == int(WALL)
        sid, token = server.finish(pending, cred.assert_(demo.session_challenge(nonce, pub, ttl, st)),
                                   now=accept_at)
        assert server.sessions[sid]["offset"] is None
        return key, sid, st, token

    def request(key, sid, created, extra=""):
        body = b'{"to":"savings","amount":5}'
        req = {"method": "POST", "url": f"{demo.ORIGIN}/api/transfer", "body": body,
               "headers": {"content-type": "application/json",
                           "content-digest": demo.content_digest(body)}}
        text = params(next(count), created, sid, extra)
        r, s = decode_dss_signature(key.sign(demo.signature_base(req, text).encode(),
                                             ec.ECDSA(hashes.SHA256())))
        req["headers"]["signature-input"] = f"sig1={text}"
        req["headers"]["signature"] = "sig1=:" + demo.b64(r.to_bytes(32, "big")
                                                          + s.to_bytes(32, "big")) + ":"
        return req

    def check(key, sid, created, at, extra="", want="ok", signer=None):
        req = request(signer or key, sid, created, extra)  # signer: another key, this session's id
        ok, why = server.handle(req, now=at)
        assert why == want, (why, want)
        assert ok == (want == "ok")

    ahead = "created is ahead of the server's clock: the stick's clock runs fast"
    key, sid, st, token = opened(M0 + 10)
    stick = lambda t: st + int(t - (M0 + 8))
    check(key, sid, stick(M0 + 11), M0 + 11, want="the first request must be the clock check")
    check(key, sid, stick(M0 + 11), M0 + 11, extra=f';tag="{token}"')
    assert server.sessions[sid]["offset"] == (M0 + 10) - stick(M0 + 11)
    check(key, sid, stick(M0 + 20), M0 + 20)
    check(key, sid, stick(M0 + 20) + 6, M0 + 20)
    check(key, sid, stick(M0 + 20), M0 + 19 + 299)
    check(key, sid, stick(M0 + 20), M0 + 19 + 300, want="stale created")
    check(key, sid, stick(M0 + 330), M0 + 330, extra=";expires=" + str(stick(M0 + 330) + 5))
    check(key, sid, stick(M0 + 330), M0 + 335, extra=";expires=" + str(stick(M0 + 330) + 5),
          want="expires has passed")
    stranger, _ = session_key()
    check(key, sid, stick(M0 + 400) + 7, M0 + 400, want="bad signature", signer=stranger)
    assert sid in server.sessions
    check(key, sid, stick(M0 + 400) + 7, M0 + 400, want=ahead)
    assert sid not in server.sessions

    key, sid, st, token = opened(M0 + 10)
    stick = lambda t: st + int(t - (M0 + 8))
    check(key, sid, stick(M0 + 11), M0 + 11, extra=f';tag="{token}"')
    check(key, sid, stick(M0 + 300), M0 + 300 + 601, want="unknown session")  # idle: forgotten

    # A late clock check (the demo forgets the session before reading the
    # request), and the review's case C2.
    key, sid, st, token = opened(M0 + 10)
    check(key, sid, st + 3, M0 + 15.5, extra=f';tag="{token}"', want="unknown session")
    assert sid not in server.sessions
    key, sid, st, token = opened(M0 + 119)
    stick = lambda t: st + int(t - (M0 + 1))
    check(key, sid, stick(M0 + 114), M0 + 123, extra=f';tag="{token}"')
    check(key, sid, stick(M0 + 200), M0 + 200 + 304)
    check(key, sid, stick(M0 + 200), M0 + 200 + 306, want="stale created")

    # A clock 5000 ppm fast: the session is forgotten once it reads ahead
    # beyond the allowance.
    key, sid, st, token = opened(M0 + 10, ttl=8 * 3600)
    fast = lambda t: st + int((t - (M0 + 8)) * 1.005)
    check(key, sid, fast(M0 + 11), M0 + 11, extra=f';tag="{token}"')
    t = M0 + 11
    while sid in server.sessions and t < M0 + 8 * 3600:
        t += 60
        ok, why = server.handle(request(key, sid, fast(t)), now=t)
        assert ok or why == ahead, why
    assert sid not in server.sessions and t - (M0 + 11) < 1500, t - (M0 + 11)

    # Real clocks: nothing after start reads the wall clock.
    key, pub = session_key()
    nonce, st, _, pending = server.start(pub, 900)
    response = cred.assert_(demo.session_challenge(nonce, pub, 900, st))
    with NoWallClock():
        sid, token = server.finish(pending, response)
        ok, why = server.handle(request(key, sid, st, f';tag="{token}"'))
        assert ok, why
        ok, why = server.handle(request(key, sid, st))
        assert ok, why
        server.forget_idle()
    del server.sessions[sid]

    # A late sign-in and a v1 challenge are refused.
    key, pub = session_key()
    nonce, st, _, pending = server.start(pub, 900, now=M0, wall=WALL)
    good = cred.assert_(demo.session_challenge(nonce, pub, 900, st))
    refused_call(lambda: server.finish(pending, good, now=M0 + 121), "a late sign-in (demo)")
    nonce, st, _, pending = server.start(pub, 900, now=M0, wall=WALL)
    v1 = cred.assert_(v1_challenge(nonce, pub, 900))
    refused_call(lambda: server.finish(pending, v1, now=M0 + 5), "a v1 challenge (demo)")
    assert not server.sessions


def free_loopback_port():
    """A port free on both 127.0.0.1 and ::1 at the moment of asking."""
    for _ in range(50):
        with socket.socket() as s4:
            s4.bind(("127.0.0.1", 0))
            port = s4.getsockname()[1]
            try:
                with socket.socket(socket.AF_INET6) as s6:
                    s6.bind(("::1", port))
                return port
            except OSError:
                continue
    raise RuntimeError("no port free on both loopback addresses")


def check_console_binding(server):
    """The console holds its port on both loopback addresses, refuses to
    start beside a program holding either, and answers only requests that
    name it as localhost."""
    port = free_loopback_port()
    for family, host in ((socket.AF_INET6, "::1"), (socket.AF_INET, "127.0.0.1")):
        with socket.socket(family) as squat:
            squat.bind((host, port))
            squat.listen()
            try:
                server.bind_loopback(port)
            except SystemExit as e:
                assert host in str(e) and "Refusing" in str(e), e
            else:
                raise AssertionError(f"started while {host} port {port} was taken")
        # Nothing of a refused start stays bound.
        for f, h in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            with socket.socket(f) as probe:
                probe.bind((h, port))
    servers = server.bind_loopback(port)
    assert sorted(srv.server_address[0] for srv in servers) == ["127.0.0.1", "::1"]
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        for host in ("127.0.0.1", "::1"):
            def ask(method, name, body=None):
                c = http.client.HTTPConnection(host, port, timeout=5)
                c.request(method, "/api/status" if method == "GET" else "/api/session/start",
                          body=body, headers={"Host": name, "Content-Type": "application/json"})
                r = c.getresponse()
                r.read()
                c.close()
                return r.status
            assert ask("GET", f"localhost:{port}") == 200, host
            for name in (f"127.0.0.1:{port}", f"[::1]:{port}", f"rebound.example:{port}", "localhost"):
                assert ask("GET", name) == 421, (host, name)
                assert ask("POST", name, b"{}") == 421, (host, name)
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()


def main():
    server = load("console_server", ROOT / "tools/signing-console/server.py")
    demo = load("signing_demo", ROOT / "scripts/continuous_signing_demo.py")
    check_parser(server, "server.py")
    check_parser(demo, "continuous_signing_demo.py")
    check_service(server)
    check_demo(demo)
    check_challenge_vector(server, "server.py")
    check_challenge_vector(demo, "continuous_signing_demo.py")
    check_service_v2(server)
    check_service_wall_clock(server)
    check_demo_v2(demo)
    check_console_binding(server)
    print("RFC 9421 verifier checks passed (server.py and continuous_signing_demo.py)")


if __name__ == "__main__":
    sys.exit(main())
