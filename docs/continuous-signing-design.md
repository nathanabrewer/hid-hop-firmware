# Continuous request signing: design

Status: a prototype in the firmware, over USB serial only. First written as
a design on 2026-11-08; updated on 2026-12-05 to say what the code does,
after a security review, and again the same day for protocol v2 (a session
handle, and a clock taken from the server), after a re-check of those fixes.
Updated on 2026-12-06 after a review of v2: the handle is made from a
secret of the page's and a half from the dongle, the reference verifiers
measure the session's clock with a clock check, and the dongle checks its
random generator where it reads it. The changes of both dates have not yet
been seen working on a stick.

## 1. Goal

A web application we control signs **every API request** with a key held in
the HID-HOP dongle, after one FIDO2 sign-in. The aim is that the server can
tell each request came from the dongle, in order, while the sign-in was
valid; today it can tell only that each was signed with a key the sign-in
vouched for, not that the dongle made that key (section 7). A stolen cookie
or bearer token is useless on its own, because each request needs a
signature with the session key. The dongle dates every signature itself,
from the server's own time (fixed by the sign-in) plus its uptime, so the
host cannot choose `created`: by waiting before it asks for a signature, it
can only make `created` up to 5 seconds older than the signature. The
reference verifiers measure how that clock stands against theirs with a
clock check (section 4); with it, a signature a host holds back is accepted
at most about 5 minutes and 6 seconds after it was made, while the dongle's
clock keeps within the accuracy the verifiers allow (section 7).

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
 |<-- server_nonce, server_time ------------------------  |  server_time: its own clock
 |   challenge = SHA-256("hidhop-session-v2" || server_nonce || session_pub
 |                       || ttl || server_time)
 |-- WebAuthn get(challenge) --> (FIDO2 over USB HID; one button press)
 |<-- assertion (authData, sig, clientDataJSON)          |
 |-- SESSION_ACTIVATE(server_nonce, ttl, server_time, page_secret,
 |                    clientDataJSON) ->|
 |       dongle checks SHA-256(clientDataJSON) is the clientDataHash it signed
 |       last, with UP, within 60 s; challenge matches (so server_time is the
 |       one the server put in it); type is webauthn.get; records origin;
 |       session active for ttl clamped to 1 s .. 8 h; session clock starts
 |       at server_time; draws its half of the handle
 |<-- expires_in, stick_half, origin
 |   both sides: handle = SHA-256("hidhop-session-v2-handle" || page_secret
 |                                || stick_half)[0..16]
 |-- assertion + session_pub ------------------------->  |  within 120 s of start:
 |                                                      |  verifies assertion
 |                                                      |  with the registered
 |                                                      |  credential, recomputes
 |                                                      |  challenge
 |<-- clock_token -------------------------------------  |
 |-- first request, signed with tag = clock_token ---->  |  within 5 s of the token:
 |                                                      |  takes the clock offset
 |                                                      |  from it; trusts
 |                                                      |  session_pub until ttl
 |                                                      |  (capped at 8 h) or
 |                                                      |  10 min without a request
 |== per request (every message starts with the handle) ==================
 |-- SIGN_BEGIN(handle) --->|  nonce = counter, created = session clock
 |<-- nonce, created, keyid |
 |   page builds the RFC 9421 signature base with those exact params
 |-- SIGN(handle, base) --->|  checks the base (section 3): its components,
 |<-- signature (r||s), ----|  its @target-uri origin, and that its params
 |    next nonce + created  |  carry the issued nonce/created/keyid
 |-- request + Signature-Input + Signature -----------> |  parses Signature-Input
                                                         (RFC 8941), verifies,
                                                         requires nonce > last
```

SIGN_DATA and SIGN_FINISH send the base in pieces instead of one SIGN.

### Wire format (protocol v2)

Every message is one op byte and a body; every answer starts with a status
byte. Integers in the frames are little-endian.

| Op | Request body | Answer after the status byte |
|---|---|---|
| 0x01 PREPARE | (empty) | sid[8], session_pub[64] |
| 0x02 ACTIVATE | nlen u8, server_nonce[nlen] (16 to 64 bytes), ttl_s u32, server_time_s u64, page_secret[16], clientDataJSON | expires_in_s u32, stick_half[16], origin |
| 0x03 BEGIN | handle[16], nothing else | nonce u32, created u64, sid[8] |
| 0x04 DATA | handle[16], bytes of the signature base | (empty) |
| 0x05 FINISH | handle[16] | signature r‖s[64], next nonce u32, next created u64 |
| 0x06 CLOSE | handle[16] | (empty) |
| 0x07 INFO | handle[16] | active u8, expires_in_s u32, signed u32, origin |
| 0x08 SIGN | handle[16], the whole signature base | as FINISH |

Statuses: 0x00 ok, 0x01 invalid, 0x02 no session, 0x03 not authorized,
0x04 expired, 0x05 parameters, 0x06 too long, 0x07 clock, 0x08 random,
0x09 log, 0x0A issued values too old.

The challenge is SHA-256 of `hidhop-session-v2`, the server nonce, the
session public key (x then y, 64 bytes), ttl_s as 4 bytes and server_time_s
as 8 bytes, both big-endian (unlike the frames). `server_time_s` must be 1
to 999,999,999,999,999 (an RFC 8941 integer); ACTIVATE refuses any other
with "clock". A test vector shared by the dongle's tests and the reference
verifiers' tests: server nonce the bytes 0x00 to 0x0f, public key the bytes
0x40 to 0x7f, ttl 900, server time 1767225600 give
`47d5db0c44bf2d0843db295047525ccf2d42c46c262680b60b94fba3c7f1dd81`.

The handle is the first 16 bytes of SHA-256 of `hidhop-session-v2-handle`,
the page's secret and the dongle's half. The page draws its secret from a
cryptographic generator for every ACTIVATE; a secret of one repeated byte
(a buffer never filled) is refused as invalid. Test vector: secret the bytes
0xa0 to 0xaf and half the bytes 0xb0 to 0xbf give the handle
`de4b9d57e7d0d006b5b40c5568a95364`.

There is no v1 compatibility: sessions exist only in development builds, and
the clients change together. A v1 BEGIN (8 bytes of host time after the op)
is shorter than a handle, so it gets "no session", and ends a session if
one is open; the handle followed by anything else gets "invalid".

## 3. What the dongle enforces

- **No session without a real sign-in.** Activation needs the client data the
  dongle actually signed, with user presence, in the last 60 seconds, and its
  challenge must commit to this session key, the lifetime asked for and the
  server's time. A page can't open a session by itself, and can't reuse
  someone else's assertion. The client data must be one RFC 8259 JSON object
  with nothing but whitespace after it: UTF-8, every member well formed
  (strings with valid escapes and no control characters, numbers in JSON's
  grammar with no leading zeros, `true`, `false`, `null`, arrays and objects
  with matched brackets, at most 8 deep, and a `\u` escape for a surrogate
  only as a high-low pair), so the dongle never reads a text that a
  server's strict JSON parser would refuse or read differently. It is
  stricter than JSON in two ways no browser's client data needs: an escape
  in a top-level member name, and white space or a byte order mark before
  the opening brace, are refused.
- **One origin per session.** Taken from the client data. The dongle signs a
  request only if the base's `@target-uri` is on that origin: the same
  scheme, host and port, with 443 for https and 80 for http when no port is
  written. Anything else (another site, user info before the host, an upper
  case host, a `#` anywhere in the URI) is refused with "not authorized".
  (The page origin is what the browser put in client data; the dongle trusts
  the browser for it, the same way FIDO2 does.)
- **The session belongs to the page that opened it, by its handle.**
  The page sends 16 random bytes of its own in ACTIVATE; the dongle answers
  with a 16-byte half of its own, and both make the handle from the two
  (section 2). The page's secret goes only from the page to the dongle, so
  whatever reads ACTIVATE's answer in the page's place (a program that opens
  the port just after the page let go of it, before reading the answer) has
  the dongle's half and not the handle; the order in which the page reads
  the answer and sends the sign-in to the server does not matter for it.
  The dongle's half is a hash of a draw from the same generator as the
  session key, never the draw itself; if the generator fails, no session
  opens ("random"). Every later message for the session (BEGIN, DATA,
  FINISH, CLOSE, INFO, SIGN) must start with the handle; the dongle compares
  it in constant time. A message without it gets "no session" (0x02), the same answer as
  when no session is open, and if a session is open it also ends it: someone
  other than its opener holds the port. With no session open, such a message
  changes nothing. So whatever holds the serial port after the page (another
  program, or another web page the person gave the port to earlier) can do
  nothing with the session but end it, which it could do anyway: PREPARE
  needs no handle and ends the open session (opening a new one still takes a
  fresh sign-in with a press), and so do a message without the handle and
  closing the port. The handle is wiped with the session, whichever way it
  ends, and is never written to the sign-in log or the debug log.
- **The session also ends when its transport goes away**: when the port's
  holder lets go of it (DTR drops: the tab is closed, reloaded or crashes,
  the program exits), when the host sets a new line coding (opens the port
  again; Zephyr reports this only when the rate differs from the last one,
  so it catches a reopen at a different rate), and when the USB bus is
  reset, disconnected or suspended (a host restart with power kept, a KVM
  switch, a sleeping host). This is built and not yet seen on a stick, and
  the DTR end depends on the host dropping DTR when the port closes. The DTR
  line is checked every 20 ms, so a close and a new open inside that gap
  leave no trace; the handle is what keeps the new holder out. A fast user
  switch on the same computer neither resets nor suspends the bus, and the
  first user's tab may keep the port; again the handle keeps others out.
  At every end the dongle drops a session message the old holder had only
  partly sent, and empties its serial send buffer, so nothing queued before
  the end (a reply to the old holder among it) is sent after it; a text line
  cut off mid-way is dropped by the serial port's older pause rule. A reply
  to a request queued before the end is dropped, not sent. What the USB
  stack already holds can still leave: usually 64 or 65 bytes, and up to
  about 129 when its buffer wraps (section 7).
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
  `created` comes from the session's clock: the server's time from the
  challenge, fixed at activation, plus the dongle's own uptime since. BEGIN
  carries nothing but the handle, and neither the host's time nor a clock a
  phone set is used for sessions, so the host cannot choose `created`. By
  waiting between the values being issued and asking for the signature it
  can only make `created` up to 5 seconds older than the signature; values
  older than that are refused as stale. A host that passes another server time at activation has to change the
  challenge, and then the server's check of the sign-in fails. The
  parameters must be exactly one each of `created`, `nonce`, `keyid` (the
  session id) and `alg="ecdsa-p256-sha256"` with the issued values,
  optionally one `expires` (later than `created`) and one `tag` of letters,
  digits and `- _ . : /` only, and nothing else; a name given twice is
  refused. The tag rule keeps a tag from carrying text that a careless
  verifier could read as a second `nonce` or `created`.
- **Issued values go stale.** Each signature pre-issues the next nonce and
  `created`, so a page can sign its next request in one message. The dongle
  signs issued values only within 5 seconds of issuing them (by its own
  uptime); older ones are refused with "issued values too old" (0x0A) and
  the page asks again with BEGIN, one more round trip after a quiet spell.
  A signature's `created` is therefore never more than 5 seconds (plus the
  rounding down to a whole second) behind the session's clock at the moment
  it was made. This is also what bounds the error of the server's clock
  check (section 4).
- **Limits.** The page asks for a lifetime; the dongle clamps it to between
  1 second and 8 hours. There is no default and no cap on the number of
  requests. A button press, SESSION_CLOSE, PREPARE, a message without the
  handle, the serial port closing or reopening at a different rate, a USB
  reset, disconnect or suspend, or unplugging ends it. Only one session at a
  time in the prototype.
- **No command exports the session key.** It's generated in RAM per session
  and wiped on close; section 7 says what that does and does not protect
  against. Later it moves into the ATECC608B.
- **The session id is derived from the key**: the first 8 bytes of
  SHA-256 of the session public key. A verifier computes it from the key the
  sign-in vouched for instead of taking the page's word for it.
- **Nonce care.** Each ECDSA signature uses a fresh random k, precomputed
  while idle and used once. The random values come from `sys_csrand_get`,
  which on these boards is the CryptoCell's CTR_DRBG (NIST SP 800-90A),
  reseeded from the CryptoCell's hardware generator; its library documents
  no health test, so the dongle checks what it reads:
  - every draw (the session key, the dongle's half of the handle, each k)
    goes through one check, kept by the authenticator across sessions: it
    fails if it is one repeated byte or if its first 16 bytes match any of
    the last 64 draws, which it remembers as short fingerprints. A failure
    means "random", ends the session, and no session opens again until the
    dongle restarts;
  - within a session the dongle also remembers the r of the last 16
    signatures as well as those waiting in the pool, and refuses an r equal
    to one of them (the same k twice) or to the x of the session's own
    public key (k was the session key itself, which a generator cycling
    since before the key was drawn can bring round). Either would give the
    key away; the dongle signs nothing ("random"), empties the pool and
    ends the session, which the log records like any other end.
  These catch a stuck generator and one cycling through up to 64 values,
  whether the cycle falls within one session or across several; they are a
  tripwire, not a test of the generator's quality (they are not the health
  tests of NIST SP 800-90B).

## 4. What the server does

The reference is `tools/signing-console/server.py` (the demo,
`scripts/continuous_signing_demo.py`, verifies the same way). It is a local
demonstration: registration and session start need no authentication, there
is one user, and state is in memory. A real service keeps the checks below
and adds its own users.

The console is served at `http://localhost:8766` (a WebAuthn RP ID cannot be
an IP address). `localhost` can resolve to 127.0.0.1 or ::1, and a program
holding the other address would receive the console's origin, with the Web
Serial permission granted to the stick. So the console holds the port on
both loopback addresses without sharing it, refuses to start if either is
taken, and refuses any request whose `Host` is not `localhost:8766`.

- Registers the user's FIDO2 credential normally (the existing passkey).
- `start`: returns a random `server_nonce` and `server_time`, its own clock
  in whole seconds, and remembers both with `session_pub` and `ttl`. The
  session id is derived from `session_pub`; one already in use is refused.
  A started session whose sign-in has not come back within 120 seconds is
  forgotten.
- After the assertion: verifies it with the registered credential (RP ID,
  origin, UP, signCount if used) against the challenge recomputed from what
  it stored, so a v1 challenge, another time or another ttl is refused. It
  then stores `{sid, session_pub, expires, last_nonce = 0}`, with the
  lifetime capped at the dongle's 8 hours, and answers with a random clock
  token.
- The clock check. The session's clock is `server_time` plus the dongle's
  uptime since ACTIVATE, and only the host knows when it sent ACTIVATE:
  taking the offset from when the sign-in arrived would let a host that
  held the sign-in back move it by up to 2 minutes, and stretch the
  freshness window by as much. So the session's first request must carry
  the token as its `tag` and arrive within 5 seconds of the token going
  out; the console sends it to `/api/session/clock`, which does nothing
  else. The offset is the time the token went out minus that request's
  `created`. The signature was made after the token went out, on values the
  dongle issued at most 5 seconds before, and `created` counts whole
  seconds, so whatever the host does the offset is right to within 6
  seconds one way and 5 the other. Any other first request is refused; a
  session whose clock check is late is forgotten.
- Each request: parses `Signature-Input` as an RFC 8941 dictionary (quoted
  strings honoured with their escapes, a name given twice or unknown
  refused, one signature only) and takes `nonce`, `created`, `keyid` and
  `expires` from that parse alone. Verifies the RFC 9421 signature
  (`ecdsa-p256-sha256`, covered components exactly `@method @target-uri
  content-digest content-type`). Requires `created` plus the offset to be
  at most 5 minutes old and at most 5 seconds ahead of its clock, `expires`
  plus the offset (if present) not passed, the session neither expired nor
  idle for more than 10 minutes, and `nonce > last_nonce`; the comparison
  and the update of `last_nonce` are one locked step, and `last_nonce` only
  ever rises. The dongle's clock may drift (section 7), so each limit
  allows 600 ppm of the time since the clock check (17 seconds after 8
  hours) in the direction that refuses more: the age limit shrinks by it,
  the ahead limit grows by it, and `expires` counts it. The offset's own
  error is not allowed for: a request can be accepted up to about 6 seconds
  past 5 minutes old, or past its `expires`. A request that, once its
  signature verifies, reads further ahead than the ahead limit shows a
  clock running faster than 600 ppm, and the server forgets the session
  (section 7).
- Closing: the page sends a close request signed with the session, and the
  server forgets the session; then the page closes it on the dongle.
- A session the dongle has ended by itself (a press, the port closing,
  unplugging, a sleeping computer) can no longer sign a close. The server
  forgets it once it has had no accepted request for 10 minutes, or when its
  lifetime ends, if that is sooner.

## 5. Audit log

One record per session, not per request, so the 64-entry ring doesn't fill
up: origin, opened (dongle time), closed, number of signatures, how it ended.
The phone syncs it like sign-ins. The count is written before signatures 1,
2, 4, 8 and so on, at least once a minute while signatures keep coming, and
at the close, so after a power cut the record shows more than half of the
signatures made. The handle is never in it. A session ended because its
transport went away, by a message without its handle, or by a failing
random generator is recorded as closed, as one the page or the button closed:
the iPhone app shows no line at all for a state it does not know, so these
get states of their own only once the app can show them.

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

- The server learns that a FIDO2 sign-in vouched for the session key, not
  that the key was made by the stick: a script running in the origin when
  the session starts can substitute a key of its own. The person's press
  then vouches for that key, and the server accepts requests signed with
  it, with no stick involved, until the session ends (8 hours at most in
  the reference verifiers). Closing this needs the stick to prove to the
  server that it made the key; that is not built yet.
- While a session is open, the dongle signs whatever is asked of it for that
  origin, with no press per request. That's what "continuous" means; the
  time limit, the single origin and the log bound it.
- The handle keeps a later holder of the port from using the session, not
  from ending it (section 3). It does not help against a program that holds
  the port at the same time as the page and sees both what the page writes
  and what the dongle answers: that program has the page's secret and the
  dongle's half, so the handle. One that sees only the answers has the half
  alone. Keeping the port to one holder is the operating system's part.
- At an end the dongle has seen, a reply it already handed to the USB stack
  can still leave: usually 64 or 65 bytes, and up to about 129 when the USB
  serial class's buffer wraps, which is enough for the 128 hex characters of
  a signature's r and s. A close and a new open inside one 20 ms DTR check,
  at the same rate, show the dongle nothing, and then a whole reply can
  reach the next holder. Either way, what can leak is one signature over the
  old holder's own request, usable once within the verifier's window, or
  ACTIVATE's answer, which holds the dongle's half and not the handle.
  Whether every operating system stops reading a closed port is not
  verified.
- The session's clock is the server's time at `start` plus the dongle's
  uptime since activation; the reference verifiers measure its offset with
  the clock check (section 4) to within 6 seconds one way and 5 the other.
  Uptime drifts: the nRF52840 Dongle, Raytac and Stick A builds keep time
  with the chip's RC oscillator, which Zephyr declares as 251 to 500 ppm
  (not measured on our boards yet); only the XIAO build has a crystal. At
  500 ppm a clock gains or loses 14 seconds over an 8-hour session. The
  reference verifiers allow 600 ppm. A slower clock only shortens the
  window. A faster one would stretch it, because the clock check runs once,
  so the verifiers forget the session at the first signed request that
  reads ahead of their clock beyond the allowance, and say why. The bound
  below holds for a clock within that accuracy, which is why our boards'
  drift is to be measured on the bench before an image is released for
  people. A host that holds every request back can keep a too-fast clock's
  session going a while longer, since its requests then arrive older; what
  it gains is the clock's excess drift and no more.
- A signature can be used by whoever holds it until the verifier's window
  closes: in the reference verifiers at most 5 minutes plus about 6 seconds
  after it was made, while the dongle's clock keeps within 600 ppm, and only
  while the server still trusts the session (the reference verifiers cap a
  session at 8 hours and forget one idle for 10 minutes).
- On today's dongle (plain flash) the device is the trust anchor only against
  software attackers, and for a session only against those that are not
  running in the origin when it starts (first point above). Physical key
  extraction needs the secure element to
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
- The dongle does the AEAD itself, and no command exports the session
  secret. Throughput is bounded by USB HID: at full speed an interrupt
  endpoint moves at most one 64-byte packet per 1 ms frame (USB 2.0
  specification), 64 × 1,000 = 64,000 bytes a second, which is fine for API
  payloads but not for bulk data. Bulk data should use a per-message key the
  dongle unwraps for the page, which gives up the compromised-computer
  property.
