#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Local API service for the HID-HOP continuous-signing console.

A local demonstration, not a service to copy as it is: registration and
session start need no authentication, there is one user, and all state is in
memory. A real service authenticates its users, keys sessions to them, and
keeps the checks below.

Serves the console page and a small "bank" API on http://localhost:8766.
`localhost` can resolve to 127.0.0.1 or ::1, and a program holding the other
address would get the console's origin, and with it the Web Serial
permission granted to the stick. So the server holds the port on both
loopback addresses, without sharing it, and refuses to start if either is
taken. The page stays at localhost because a WebAuthn RP ID cannot be an IP
address. Every request must name localhost and the port in its Host header.
Every /api/* call except the sign-in endpoints must carry an RFC 9421
signature made by the dongle's session key (see
docs/continuous-signing-design.md). Each response reports the checks the
server ran, and how long verification took (Server-Timing).

    python server.py            # needs: fido2, cryptography

State is in memory: restart the server to forget passkeys and sessions.
"""
import base64
import collections
import hashlib
import json
import errno
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from fido2.server import Fido2Server
from fido2.webauthn import (AuthenticationResponse, PublicKeyCredentialRpEntity,
                            PublicKeyCredentialUserEntity, RegistrationResponse)

PORT = 8766
ORIGIN = f"http://localhost:{PORT}"
TAG = b"hidhop-session-v2"
MAX_AGE_S = 300            # a signature is accepted at most this long after its created
MAX_AHEAD_S = 5            # created may be ahead of this server's clock by this much at most
PENDING_S = 120            # a started session must be signed in within this time
IDLE_S = 600               # a session with no accepted request for this long is forgotten
CLOCK_CHECK_S = 5          # a session's first request, the clock check, must come within this
DRIFT_PPM = 600            # allowance for the stick's clock rate (see verify)
# Every interval here (sign-in time, clock check, age, drift, idle, lifetime)
# is measured on time.monotonic(), which a change to the computer's clock
# does not move. The wall clock gives only server_time, the label the
# challenge commits to; a signature's created is put on the monotonic clock
# through the offset the clock check measures. The `now` arguments below
# are monotonic seconds.
MAX_TTL_S = 8 * 3600       # the stick's longest session; never trust a key longer
COMPONENTS = ("@method", "@target-uri", "content-digest", "content-type")
HERE = Path(__file__).resolve().parent

rp = Fido2Server(PublicKeyCredentialRpEntity(id="localhost", name="HID-HOP signing console"),
                 verify_origin=lambda o: o == ORIGIN)
lock = threading.Lock()
creds = []                 # registered FIDO2 credentials
pending = {}               # sid -> {state, pub, ttl, nonce, server_time, started}
sessions = {}              # sid -> {sid, key, expires, offset, clock_token, clock_at,
                           #         last_used, last_nonce, signed}
reg_state = {}
ledger = {"checking": 1000, "savings": 250}
log = collections.deque(maxlen=300)


def note(msg, level="info"):
    log.append({"t": time.time(), "level": level, "msg": msg})


def b64(b):
    return base64.b64encode(b).decode()


def content_digest(body):
    return f"sha-256=:{b64(hashlib.sha256(body).digest())}:"


def session_id(session_pub):
    """The stick's session id: the first 8 bytes of SHA-256 of the session
    key, so the server derives it from the key the sign-in vouched for."""
    return hashlib.sha256(session_pub).digest()[:8].hex()


def effective_ttl(ttl):
    """The lifetime the stick gives a session asked for `ttl` seconds."""
    return min(max(ttl, 1), MAX_TTL_S)


def session_challenge(server_nonce, session_pub, ttl, server_time):
    """The challenge the sign-in must carry (protocol v2): SHA-256 of the tag,
    the nonce, the session key (x || y), ttl as 4 bytes and this server's
    time as 8 bytes, both big-endian. The stick derives every `created` from
    that time, so the host has no say in the session's clock."""
    return hashlib.sha256(TAG + server_nonce + session_pub + ttl.to_bytes(4, "big")
                          + server_time.to_bytes(8, "big")).digest()


def forget_stale(now=None):
    """Drop sign-ins started more than PENDING_S ago, sessions whose clock
    check did not come in time, and sessions idle for more than IDLE_S or
    past their lifetime. A session the stick has ended (a press, the port
    closing, unplugging) can no longer sign a close, so the idle limit is
    what makes the server stop trusting its key soon."""
    now = time.monotonic() if now is None else now
    with lock:
        for sid in [k for k, p in pending.items() if now - p["started"] > PENDING_S]:
            del pending[sid]
        for sid in [k for k, s in sessions.items()
                    if now - s["last_used"] > IDLE_S or now >= s["expires"]
                    or (s["offset"] is None and now - s["clock_at"] > CLOCK_CHECK_S)]:
            del sessions[sid]


class InUse(ValueError):
    """A session with this key is already open."""


def start_session(pub, ttl, now=None, wall=None):
    """Start a sign-in that opens a session for `pub`; returns (sid,
    server_nonce, server_time, WebAuthn options). The id is the server's own,
    from the key. The challenge commits to the ttl the page asked for, as the
    stick computes it (the stick and this server both cap it), and to this
    server's wall-clock time, which fixes the session's clock."""
    now = time.monotonic() if now is None else now
    wall = time.time() if wall is None else wall
    sid = session_id(pub)
    with lock:
        if sid in sessions:
            raise InUse("a session with this key is already open")
    nonce, server_time = os.urandom(32), int(wall)
    challenge = session_challenge(nonce, pub, ttl, server_time)
    opts, state = rp.authenticate_begin(creds, user_verification="discouraged", challenge=challenge)
    with lock:
        pending[sid] = {"state": state, "pub": pub, "ttl": ttl, "nonce": nonce,
                        "server_time": server_time, "started": now}
    return sid, nonce, server_time, opts


def activate_session(sid, response, now=None):
    """The sign-in for a started session came back: check it within
    PENDING_S of the start and against the challenge stored then (the FIDO2
    library compares the client data's challenge with it, so a v1 challenge
    or another time is refused), then trust the key. Returns the session's
    lifetime in seconds and the token for its clock check."""
    with lock:
        p = pending.pop(sid, None)
    if p is None:
        raise ValueError("no sign-in was started for this key")
    now = time.monotonic() if now is None else now
    if now - p["started"] > PENDING_S:
        raise ValueError(f"the sign-in took more than {PENDING_S} s; start again")
    rp.authenticate_complete(p["state"], creds, response)
    accepted = now
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + p["pub"])
    ttl = effective_ttl(p["ttl"])
    # created is server_time plus the stick's uptime since ACTIVATE. How far
    # that runs behind this server's clock depends on when the page sent
    # ACTIVATE, which this server cannot see: measuring it from when the
    # sign-in arrived would let a host that held the sign-in back stretch
    # the freshness window by up to PENDING_S. So the offset is measured by
    # a clock check: the session's first request must carry this token as
    # its tag and arrive within CLOCK_CHECK_S of it. That signature was made
    # after the token went out, on values the stick issued at most 5 s
    # earlier (its ISSUED_MAX_AGE_MS), so the offset taken from it is right
    # to within about 5 s whatever the host does.
    token = base64.urlsafe_b64encode(os.urandom(16)).rstrip(b"=").decode()
    with lock:
        if sid in sessions:
            raise InUse("a session with this key is already open")
        sessions[sid] = {"sid": sid, "key": key, "expires": accepted + ttl,
                         "offset": None, "clock_token": token, "clock_at": accepted,
                         "last_used": accepted, "last_nonce": 0, "signed": 0}
    return ttl, token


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


def verify(handler, body, now=None):
    """Returns (ok, checks, session) for a signed request."""
    checks = []
    now = time.monotonic() if now is None else now

    def check(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        return ok

    h = handler.headers
    sig_input, sig = h.get("Signature-Input"), h.get("Signature")
    if not check("signature headers present", sig_input and sig):
        return False, checks, None
    try:
        label, params, components, fields = parse_signature_input(sig_input)
        nonce, created, keyid = signed_values(fields, components, COMPONENTS)
        raw = parse_signature(sig, label)
    except ValueError as e:  # base64's errors are ValueErrors too
        check("Signature-Input parses (RFC 8941)", False, str(e))
        return False, checks, None
    check("Signature-Input parses (RFC 8941)", True, f"keyid {keyid}, nonce {nonce}")
    with lock:
        s = sessions.get(keyid)
    if not check("keyid is a session a FIDO2 sign-in vouched for", s, keyid):
        return False, checks, None
    idle = now - s["last_used"]
    if not check("session not idle", idle <= IDLE_S, f"{int(idle)} s since its last request"):
        with lock:
            if sessions.get(keyid) is s:
                del sessions[keyid]
        return False, checks, s
    left = s["expires"] - now
    if not check("session not expired", left > 0, f"{int(left)} s left"):
        return False, checks, s
    # created and expires are on the session's clock; + offset puts them on
    # this server's (monotonic) clock. The offset comes from the session's
    # first request, the clock check (see activate_session), and is right to
    # within -6 to +5 s: 5 s of issued age, and up to 1 s of created being
    # whole seconds. After that, the stick's clock may drift: three of the
    # four boards keep time with an RC oscillator, declared to 500 ppm and
    # not yet measured. drift is DRIFT_PPM of the time since the clock
    # check; each limit allows for it in the direction that refuses more.
    # While the clock keeps within DRIFT_PPM, a request is never accepted
    # more than MAX_AGE_S + about 6 s after it was signed, nor more than
    # about 6 s after its expires. A request that reads further ahead than
    # the allowance, once its signature verifies, shows a clock running
    # faster than that: the session is forgotten, so a fast clock cannot
    # stretch the window.
    clock_check = s["offset"] is None
    too_far_ahead = False
    if clock_check:
        if not check("first request is the clock check", fields.get("tag") == s["clock_token"],
                     "its tag must be the token from the sign-in"):
            return False, checks, s
        late = now - s["clock_at"]
        if not check("clock check came back in time", late <= CLOCK_CHECK_S,
                     f"{late:.1f} s after its token (at most {CLOCK_CHECK_S} s)"):
            with lock:
                if sessions.get(keyid) is s:
                    del sessions[keyid]
            return False, checks, s
        offset, drift = s["clock_at"] - created, 0.0
    else:
        offset = s["offset"]
        drift = DRIFT_PPM * 1e-6 * max(0.0, now - s["clock_at"])
        age = now - (created + offset)
        # Judged after the signature: an unsigned request must not be able
        # to make the server forget someone's session.
        too_far_ahead = age < -(MAX_AHEAD_S + drift)
        if not too_far_ahead and not check("created is fresh", age <= MAX_AGE_S - drift,
                                           f"made {age:.1f} s ago"):
            return False, checks, s
    if "expires" in fields:
        left = fields["expires"] + offset - drift - now
        if not check("expires has not passed", left > 0, f"{left:+.1f} s"):
            return False, checks, s
    if not check("Content-Digest matches body", h.get("Content-Digest") == content_digest(body),
                 f"{len(body)} bytes"):
        return False, checks, s
    target = ORIGIN + handler.path
    comp = {"@method": handler.command, "@target-uri": target,
            "content-digest": h.get("Content-Digest"), "content-type": h.get("Content-Type", "")}
    base = "\n".join(f'"{c}": {comp[c]}' for c in COMPONENTS) + f'\n"@signature-params": {params}'
    try:
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        s["key"].verify(der, base.encode(), ec.ECDSA(hashes.SHA256()))
        good = True
    except (InvalidSignature, ValueError):
        good = False
    if not check("signature verifies (ecdsa-p256-sha256)", good, "over method, URL, digest, type"):
        return False, checks, s
    if too_far_ahead:
        with lock:
            if sessions.get(keyid) is s:
                del sessions[keyid]
        check("created not ahead of the server's clock", False,
              f"{-age:+.1f} s ahead, beyond the {MAX_AHEAD_S + drift:.1f} s allowed: the "
              f"stick's clock runs faster than {DRIFT_PPM} ppm; session forgotten")
        return False, checks, s
    # The replay check and the update are one locked step: two copies of one
    # request sent together can't both pass, and last_nonce only ever rises
    # (a request finishing late can't lower it and reopen a replay).
    with lock:
        still_open = sessions.get(keyid) is s
        before = s["last_nonce"]
        fresh = still_open and nonce > before and (s["offset"] is None) == clock_check
        if fresh:
            if clock_check:
                s["offset"] = offset
            s["last_nonce"] = nonce
            s["signed"] += 1
            s["last_used"] = max(s["last_used"], now)
    if not check("session still open", still_open, keyid):
        return False, checks, s
    if not check("nonce increases (no replay)", fresh, f"{nonce} after {before}"):
        return False, checks, s
    return True, checks, s


def close_session(s):
    """Forget a session, so nothing it signed is accepted any more."""
    with lock:
        if sessions.get(s["sid"]) is s:
            del sessions[s["sid"]]
    note(f"session {s['sid']}: closed by the page; its key is no longer trusted", "ok")
    return {"closed": s["sid"]}


class Handler(BaseHTTPRequestHandler):
    server_version = "hidhop-signing-console"

    def log_message(self, *a):
        pass

    def send(self, code, obj, server_ms=None):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if server_ms is not None:
            self.send_header("Server-Timing", f"verify;dur={server_ms:.2f}")
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def host_ok(self):
        """The request must name this server as localhost and its port: a
        page reaching it under another name (a rebound DNS name, an IP
        literal) is not the console's origin."""
        if self.headers.get("Host") == f"localhost:{self.server.server_address[1]}":
            return True
        note(f"{self.command} {self.path}: refused, Host {self.headers.get('Host')!r}", "bad")
        self.send(421, {"error": "the console answers only to its own origin"})
        return False

    def do_GET(self):
        if not self.host_ok():
            return
        forget_stale()
        if self.path in ("/", "/index.html"):
            page = (HERE / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)
        elif self.path.startswith("/api/log"):
            try:
                since = float(self.path.split("since=")[1]) if "since=" in self.path else 0
            except ValueError:
                return self.send(400, {"error": "since must be a number"})
            self.send(200, [e for e in list(log) if e["t"] > since])
        elif self.path == "/api/status":
            self.send(200, {"credentials": len(creds), "sessions": len(sessions)})
        elif self.path == "/api/balance":
            self.protected(b"", lambda s, body: dict(ledger))
        else:
            self.send(404, {"error": "not found"})

    def do_POST(self):
        if not self.host_ok():
            return
        body = self.body()
        forget_stale()
        try:
            if self.path == "/api/register/begin":
                opts, state = rp.register_begin(
                    PublicKeyCredentialUserEntity(id=b"console-user", name="console", display_name="Console user"),
                    creds, user_verification="discouraged", authenticator_attachment="cross-platform")
                reg_state["s"] = state
                return self.send(200, dict(opts))
            if self.path == "/api/register/complete":
                auth = rp.register_complete(reg_state.pop("s"), RegistrationResponse.from_dict(json.loads(body)))
                creds.append(auth.credential_data)
                note("passkey registered", "ok")
                return self.send(200, {"ok": True, "credentials": len(creds)})
            if self.path == "/api/session/start":
                if not creds:
                    return self.send(400, {"error": "register a passkey first (step 2)"})
                req = json.loads(body)
                pub, ttl = bytes.fromhex(req["session_pub"]), int(req["ttl"])
                if len(pub) != 64 or not 0 <= ttl < 2 ** 32:
                    return self.send(400, {"error": "session_pub is 64 bytes, ttl a 32-bit count of seconds"})
                # The id is the server's own, from the key; any id the page
                # sends is not used.
                try:
                    sid, nonce, server_time, opts = start_session(pub, ttl)
                except InUse as e:
                    return self.send(409, {"error": str(e)})
                note(f"session {sid}: challenge bound to its key and time (ttl {effective_ttl(ttl)} s)")
                return self.send(200, {"options": dict(opts), "server_nonce": nonce.hex(),
                                       "server_time": server_time, "sid": sid})
            if self.path == "/api/session/finish":
                req = json.loads(body)
                sid = session_id(bytes.fromhex(req["session_pub"]))
                response = AuthenticationResponse.from_dict(req["assertion"])
                try:
                    ttl, token = activate_session(sid, response)
                except InUse as e:
                    return self.send(409, {"error": str(e)})
                note(f"session {sid}: sign-in verified; key trusted for {ttl} s once its "
                     f"clock check arrives within {CLOCK_CHECK_S} s "
                     f"(forgotten after {IDLE_S} s without a request)", "ok")
                return self.send(200, {"ok": True, "sid": sid, "expires_in": ttl,
                                       "clock_token": token})
            if self.path == "/api/session/clock":
                # The clock check: the session's first signed request, with
                # the token as its tag (see activate_session). It does
                # nothing else.
                return self.protected(body, lambda s, b: {"clock": "set"})
            if self.path == "/api/session/close":
                # Signed with the session's own key, so only its holder can
                # end it.
                return self.protected(body, lambda s, b: close_session(s))
            if self.path == "/api/transfer":
                return self.protected(body, self.transfer)
            if self.path == "/api/echo":
                return self.protected(body, lambda s, b: {"received_bytes": len(b),
                                                          "sha256": hashlib.sha256(b).hexdigest()[:16]})
            self.send(404, {"error": "not found"})
        except Exception as e:  # demo service: report, don't crash
            note(f"{self.path}: {type(e).__name__}: {e}", "bad")
            self.send(400, {"error": f"{type(e).__name__}: {e}"})

    def transfer(self, s, body):
        req = json.loads(body)
        amount, frm, to = int(req["amount"]), req.get("from", "checking"), req.get("to", "savings")
        if to not in ledger or frm not in ledger or amount <= 0 or ledger[frm] < amount:
            raise ValueError(f"can't move {amount} from {frm} to {to}")
        with lock:
            ledger[frm] -= amount
            ledger[to] += amount
        return {"moved": amount, "from": frm, "to": to, "balances": dict(ledger)}

    def protected(self, body, action):
        t0 = time.perf_counter()
        ok, checks, s = verify(self, body)
        ms = (time.perf_counter() - t0) * 1000
        if not ok:
            failed = next(c for c in checks if not c["ok"])
            note(f"{self.command} {self.path}: REJECTED ({failed['check']}: {failed['detail']})", "bad")
            return self.send(401, {"ok": False, "checks": checks}, ms)
        result = action(s, body)
        note(f"{self.command} {self.path}: accepted ({len(body)} B, verify {ms:.1f} ms)", "ok")
        self.send(200, {"ok": True, "checks": checks, "result": result}, ms)


class _Loopback4(ThreadingHTTPServer):
    # Never share the port: with address reuse, another program could hold
    # it beside the console, or keep a wider binding the console would not
    # notice.
    allow_reuse_address = False
    allow_reuse_port = False


class _Loopback6(_Loopback4):
    address_family = socket.AF_INET6


def bind_loopback(port):
    """Bind the port on 127.0.0.1 and ::1. Refuses (SystemExit) if either is
    taken; a computer with no IPv6 loopback serves 127.0.0.1 alone, since
    nothing can hold ::1 there either."""
    servers = []
    for cls, host in ((_Loopback4, "127.0.0.1"), (_Loopback6, "::1")):
        try:
            servers.append(cls((host, port), Handler))
        except OSError as e:
            if host == "::1" and e.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                continue
            for srv in servers:
                srv.server_close()
            raise SystemExit(f"{host} port {port}: {e.strerror}. Refusing to start: whatever "
                             f"holds it would receive the console's origin.") from None
    return servers


def serve(servers):
    for srv in servers[1:]:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    servers[0].serve_forever()


if __name__ == "__main__":
    servers = bind_loopback(PORT)
    note(f"listening on {ORIGIN} (127.0.0.1 and ::1)")
    print(f"HID-HOP signing console: {ORIGIN}")
    serve(servers)
