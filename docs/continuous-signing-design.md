# Continuous request signing: design

Status: a prototype in the firmware, over USB serial only. First written as
a design on 2026-11-08; updated on 2026-12-05 to say what the code does,
after a security review. The changes of that date have not yet been seen
working on a stick.

## 1. Goal

A web application we control signs **every API request** with a key held in
the HID-HOP dongle, after one FIDO2 sign-in. The server can then tell that
each request came from the dongle, in order, while the sign-in was valid. A
stolen cookie or bearer token is useless on its own, because each request
needs a signature from the dongle. Without a phone to set the dongle's
clock, a host can have signatures dated ahead and use them later without
the dongle (section 7), so "fresh" holds only with a phone.

This is the hardware equivalent of Device Bound Session Credentials: the
session key is generated in the dongle, and no command exports it. It is
held in RAM, so that holds against software, not against someone with the
dongle and laboratory tools (section 7).

Non-goals: signing for arbitrary websites. A session belongs to one origin and
one sign-in.

## 2. Flow

```
page                     dongle (USB serial today)    server
 |-- SESSION_PREPARE ------>|  new P-256 session key      |
 |<-- session_pub, sid -----|  (inactive); sid = SHA-256(session_pub)[0..8]
 |-- start(session_pub, ttl) -------------------------->  |  sid derived the same way
 |<-- server_nonce ------------------------------------   |
 |   challenge = SHA-256("hidhop-session-v1" || server_nonce || session_pub || ttl)
 |-- WebAuthn get(challenge) --> (FIDO2 over USB HID; one button press)
 |<-- assertion (authData, sig, clientDataJSON)          |
 |-- SESSION_ACTIVATE(clientDataJSON, server_nonce, ttl) ->|
 |       dongle checks SHA-256(clientDataJSON) is the clientDataHash it signed
 |       last, with UP, within 60 s; challenge matches; type is webauthn.get;
 |       records origin; session active for ttl clamped to 1 s .. 8 h
 |-- assertion + session_pub ------------------------->  |  verifies assertion
 |                                                      |  with the registered
 |                                                      |  credential, recomputes
 |                                                      |  challenge: trusts
 |                                                      |  session_pub until ttl
 |                                                      |  (capped at 8 h)
 |== per request ==========================================================
 |-- SIGN_BEGIN ----------->|  nonce = counter, created = session clock
 |<-- nonce, created, keyid |
 |   page builds the RFC 9421 signature base with those exact params
 |-- SIGN (the whole base) ->|  checks the base (section 3): its components,
 |<-- signature (r||s), ----|  its @target-uri origin, and that its params
 |    next nonce + created  |  carry the issued nonce/created/keyid
 |-- request + Signature-Input + Signature -----------> |  parses Signature-Input
                                                         (RFC 8941), verifies,
                                                         requires nonce > last
```

SIGN_DATA and SIGN_FINISH send the base in pieces instead of one SIGN.

## 3. What the dongle enforces

- **No session without a real sign-in.** Activation needs the client data the
  dongle actually signed, with user presence, in the last 60 seconds, and its
  challenge must commit to this session key. A page can't open a session by
  itself, and can't reuse someone else's assertion. The client data must be
  one JSON object with nothing but whitespace after it.
- **One origin per session.** Taken from the client data. The dongle signs a
  request only if the base's `@target-uri` is on that origin: the same
  scheme, host and port, with 443 for https and 80 for http when no port is
  written. Anything else (another site, user info before the host, an upper
  case host, a fragment straight after the host) is refused with "not
  authorized". A fragment after a path or a query is not checked yet. (The page origin is
  what the browser put in client data; the dongle trusts the browser for it,
  the same way FIDO2 does.)
- **The session belongs to the serial port, not to the page.** The dongle
  cannot tell which program sends a session message. While the port is open,
  whatever holds it can use the session: sign requests, read its origin and
  count (INFO), or end it. Whether something else can open the port while
  it is held depends on the operating system; that is a stated limit, not
  something the dongle stops. What the dongle does: the session ends when
  the port's holder lets go of it (DTR drops: the tab is closed, reloaded or
  crashes, the program exits), and when the USB bus is reset, disconnected
  or suspended (a host restart with power kept, a KVM switch, a sleeping
  host). A fast user switch on the same computer does not reset or suspend
  the bus, so it does not end the session. The DTR line is checked every
  20 ms: anything that opens the port within 20 ms after the holder lets go,
  another program or another web page that keeps trying to open it,
  inherits the session. A message half sent by the old holder is dropped.
- **What it signs.** An RFC 9421 signature base, parsed strictly. Every line
  but the last is a component line, `"<name>": <value>`, with a lowercase
  name (an optional `@`, then letters, digits, `-`, `_`, `.`) and a printable
  ASCII value. The last line is `"@signature-params": (<list>)<parameters>`.
  The list names exactly the component lines, in the same order, each once,
  with no parameters on them; it must include `"@method"` and
  `"@target-uri"`, and may not include `"@signature-params"`. So nothing is
  signed that the list doesn't declare, and nothing declared is left out.
  This is the dongle's minimum; a verifier still requires its own list.
- **Its own nonce and time.** The nonce is a per-session counter starting at 1.
  `created` comes from the session's clock, which is fixed once: at
  activation from the dongle's own clock if a PIN-unlocked phone has set it
  since power-up; otherwise at the first BEGIN, from the phone-set clock if
  there is one by then, else from the host's time in that BEGIN. After that,
  every `created` is that time plus the dongle's own uptime since; later host
  times are ignored. The parameters must be exactly one each of `created`,
  `nonce`, `keyid` (the session id) and `alg="ecdsa-p256-sha256"` with the
  issued values, optionally one `expires` (later than `created`) and one
  `tag` of letters, digits and `- _ . : /` only, and nothing else; a name
  given twice is refused. The tag rule keeps a tag from carrying text that a
  careless verifier could read as a second `nonce` or `created`.
- **Issued values go stale.** Each signature pre-issues the next nonce and
  `created`, so a page can sign its next request in one message. The dongle
  signs issued values only within 30 seconds of issuing them (by its own
  uptime); older ones are refused with "issued values too old" (0x0A) and
  the page asks again with BEGIN. A signature's `created` is therefore never
  more than 30 seconds (plus the rounding down to a whole second) behind the
  session's clock at the moment it was made. How close that clock is to real
  time depends on where it came from (above, and section 7).
- **Limits.** The page asks for a lifetime; the dongle clamps it to between
  1 second and 8 hours. There is no default and no cap on the number of
  requests. A button press, the serial port closing, a USB reset, disconnect
  or suspend, unplugging or SESSION_CLOSE ends it. Only one session at a time
  in the prototype.
- **No command exports the session key.** It's generated in RAM per session
  and wiped on close; section 7 says what that does and does not protect
  against. Later it moves into the ATECC608B.
- **The session id is derived from the key**: the first 8 bytes of
  SHA-256 of the session public key. A verifier computes it from the key the
  sign-in vouched for instead of taking the page's word for it.
- **Nonce care.** Each ECDSA signature uses a fresh random k, precomputed
  while idle and used once. If the random generator ever gives an r equal to
  one still in the pool or to the last one used (the same k twice, which
  would give away the session key), the dongle signs nothing ("random") and
  empties the pool.

## 4. What the server does

The reference is `tools/signing-console/server.py`. It is a local
demonstration: registration and session start need no authentication, there
is one user, and state is in memory. A real service keeps the checks below
and adds its own users.

- Registers the user's FIDO2 credential normally (the existing passkey).
- `start`: returns a random `server_nonce` bound to `session_pub` and `ttl`.
  The session id is derived from `session_pub`; one already in use is
  refused.
- After the assertion: verifies it with the registered credential (RP ID,
  origin, UP, signCount if used). Recomputes the challenge from
  `server_nonce || session_pub || ttl`, then stores
  `{sid, session_pub, expires, last_nonce = 0}`, with the lifetime capped at
  the dongle's 8 hours.
- Each request: parses `Signature-Input` as an RFC 8941 dictionary (quoted
  strings honoured with their escapes, a name given twice or unknown
  refused, one signature only) and takes `nonce`, `created` and `keyid` from
  that parse alone. Verifies the RFC 9421 signature (`ecdsa-p256-sha256`,
  covered components exactly `@method @target-uri content-digest
  content-type`). Requires `created` within a small window, the session not
  expired, and `nonce > last_nonce`; the comparison and the update of
  `last_nonce` are one locked step, and `last_nonce` only ever rises.
- Closing: the page sends a close request signed with the session, and the
  server forgets the session; then the page closes it on the dongle.
- Not checked yet: the reference verifiers ignore `expires`.
- A session the dongle has ended (a press, the port closing, unplugging)
  can no longer sign a close, so the server keeps trusting its key until the
  session's own lifetime runs out. A real service should also end a session
  that has been idle for a short while; the reference does not.

## 5. Audit log

One record per session, not per request, so the 64-entry ring doesn't fill
up: origin, opened (dongle time), closed, number of signatures, how it ended.
The phone syncs it like sign-ins. The count is written before signatures 1,
2, 4, 8 and so on, at least once a minute while signatures keep coming, and
at the close, so after a power cut the record shows more than half of the
signatures made. A session ended because its transport went away is
recorded as closed.

## 6. Transports

1. **Prototype: USB serial (JSONL)**, driven by a Python demo that plays the
   browser (python-fido2 for WebAuthn) and the server. Proves the protocol.
2. **WebHID:** a 5th, vendor-defined HID interface (usage page 0xFF00) for
   Chrome/Edge pages. Browsers block FIDO and keyboard collections in WebHID,
   so it needs its own interface. It carries the same messages. WebUSB is
   possible but needs a vendor-class interface and WinUSB descriptors on
   Windows, for no gain over WebHID.
3. **iOS:** the same messages over the BLE command link, for a native app.

## 7. Limits to state plainly

- While a session is open, the dongle signs whatever is asked of it for that
  origin, with no press per request. That's what "continuous" means; the
  time limit, the single origin and the log bound it.
- The session belongs to the serial port (section 3). Anything that holds the
  port while the session is open can use it: another program if the
  operating system lets it open the port, or anything that opens the port
  within 20 ms after the page lets go, including another web page. Binding
  the session to the page that opened it (a secret only the opener holds,
  required on every message) is not built.
- Without a phone, the session's clock is the host's word at the first
  BEGIN. A host can date a whole session's signatures hours ahead and use
  them later without the dongle, until the server's record of the session
  expires (at most 8 hours after it started); it cannot date each signature
  as it likes. Anchoring the clock to the server's time is not built.
- On today's dongle (plain flash) the device is the trust anchor only against
  software attackers. Physical key extraction needs the secure element to
  resist it. Session keys are in RAM only, so extracting them needs a live
  attack during the session.

## 8. Phase 2: encryption with the same session key

Signing stops a man-in-the-middle from changing, forging or replaying
requests, but not from reading them. TLS already encrypts on the wire; what
encryption adds is protection from a middlebox that can see inside TLS: a
TLS-inspecting proxy, a rogue root CA, or a compromised CDN or load balancer.

- At `start`, the server also sends an ephemeral P-256 public key. It's
  included in the challenge the FIDO2 sign-in commits to, so it's
  authenticated by the same button press.
- The dongle runs ECDH between the session key and the server key, and derives
  per-direction AEAD keys with HKDF. Bodies are encrypted in HPKE (RFC 9180)
  style with AES-256-GCM; the request signature then covers the ciphertext
  (`content-digest` of the encrypted body).
- **Where the plaintext lands decides who is protected:**
  - Decrypted in the **page**: this beats network and TLS-inspecting
    attackers, but not malware in that browser.
  - Decrypted **only on the dongle or the phone** (a secret shown on the
    phone, or typed by the dongle): this also beats a compromised computer.
    This is the mode the password-fill design wants.
- The dongle does the AEAD itself, so the session secret never leaves it.
  Throughput is bounded by USB HID (~64 KB/s), which is fine for API payloads
  but not for bulk data. Bulk data should use a per-message key the dongle
  unwraps for the page, which gives up the compromised-computer property.
