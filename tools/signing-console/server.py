#!/usr/bin/env python3
# Copyright 2026 The HID-HOP authors
# SPDX-License-Identifier: Apache-2.0

"""Local API service for the HID-HOP continuous-signing console.

A local demonstration, not a service to copy as it is: registration and
session start need no authentication, there is one user, and all state is in
memory. A real service authenticates its users, keys sessions to them, and
keeps the checks below.

Serves the console page and a small "bank" API on http://localhost:8766.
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
import os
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
TAG = b"hidhop-session-v1"
MAX_SKEW_S = 300
MAX_TTL_S = 8 * 3600       # the stick's longest session; never trust a key longer
COMPONENTS = ("@method", "@target-uri", "content-digest", "content-type")
HERE = Path(__file__).resolve().parent

rp = Fido2Server(PublicKeyCredentialRpEntity(id="localhost", name="HID-HOP signing console"),
                 verify_origin=lambda o: o == ORIGIN)
lock = threading.Lock()
creds = []                 # registered FIDO2 credentials
pending = {}               # sid -> (state, session_pub, ttl, server_nonce)
sessions = {}              # sid -> {sid, key, expires, last_nonce, signed}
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


def verify(handler, body):
    """Returns (ok, checks, session) for a signed request."""
    checks = []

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
    left = s["expires"] - time.time()
    if not check("session not expired", left > 0, f"{int(left)} s left"):
        return False, checks, s
    skew = time.time() - created
    if not check("created is fresh", abs(skew) <= MAX_SKEW_S, f"{skew:+.1f} s vs server clock"):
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
    # The replay check and the update are one locked step: two copies of one
    # request sent together can't both pass, and last_nonce only ever rises
    # (a request finishing late can't lower it and reopen a replay).
    with lock:
        still_open = sessions.get(keyid) is s
        before = s["last_nonce"]
        fresh = still_open and nonce > before
        if fresh:
            s["last_nonce"] = nonce
            s["signed"] += 1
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

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            page = (HERE / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)
        elif self.path.startswith("/api/log"):
            since = float(self.path.split("since=")[1]) if "since=" in self.path else 0
            self.send(200, [e for e in list(log) if e["t"] > since])
        elif self.path == "/api/status":
            self.send(200, {"credentials": len(creds), "sessions": len(sessions)})
        elif self.path == "/api/balance":
            self.protected(b"", lambda s, body: dict(ledger))
        else:
            self.send(404, {"error": "not found"})

    def do_POST(self):
        body = self.body()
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
                sid = session_id(pub)
                with lock:
                    in_use = sid in sessions
                if in_use:
                    return self.send(409, {"error": "a session with this key is already open"})
                nonce = os.urandom(32)
                # The challenge commits to the ttl the page asked for, as the
                # stick computes it; the stick and this server both cap it.
                challenge = hashlib.sha256(TAG + nonce + pub + ttl.to_bytes(4, "big")).digest()
                opts, state = rp.authenticate_begin(creds, user_verification="discouraged", challenge=challenge)
                pending[sid] = (state, pub, ttl, nonce)
                note(f"session {sid}: challenge bound to its key (ttl {effective_ttl(ttl)} s)")
                return self.send(200, {"options": dict(opts), "server_nonce": nonce.hex(), "sid": sid})
            if self.path == "/api/session/finish":
                req = json.loads(body)
                sid = session_id(bytes.fromhex(req["session_pub"]))
                state, pub, ttl, _ = pending.pop(sid)
                rp.authenticate_complete(state, creds, AuthenticationResponse.from_dict(req["assertion"]))
                key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + pub)
                ttl = effective_ttl(ttl)
                with lock:
                    in_use = sid in sessions
                    if not in_use:
                        sessions[sid] = {"sid": sid, "key": key, "expires": time.time() + ttl,
                                         "last_nonce": 0, "signed": 0}
                if in_use:
                    return self.send(409, {"error": "a session with this key is already open"})
                note(f"session {sid}: sign-in verified; key trusted for {ttl} s", "ok")
                return self.send(200, {"ok": True, "sid": sid, "expires_in": ttl})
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
            note(f"{self.command} {self.path}: REJECTED ({failed['check']})", "bad")
            return self.send(401, {"ok": False, "checks": checks}, ms)
        result = action(s, body)
        note(f"{self.command} {self.path}: accepted ({len(body)} B, verify {ms:.1f} ms)", "ok")
        self.send(200, {"ok": True, "checks": checks, "result": result}, ms)


if __name__ == "__main__":
    note(f"listening on {ORIGIN}")
    print(f"HID-HOP signing console: {ORIGIN}")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
