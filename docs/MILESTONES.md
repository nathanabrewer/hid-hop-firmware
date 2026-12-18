# Milestones

## 2026-11-09 (later): continuous signing in the browser, fast

Firmware `master` (a7b8551 fast signing, a41a89a console) on the Raytac dongle.
Seen working:

- **Browser signing console** (`tools/signing-console`): Chrome talks to the
  dongle over Web Serial and to a local API over AJAX. One WebAuthn sign-in
  opens a dongle session; every API call (balance, transfer, echo up to 1 MB)
  is then signed by the dongle. The page shows each server check, the exact
  RFC 9421 base, and the response. Attacks are refused: edited body,
  recomputed digest, replay, unsigned, page-chosen nonce, after close.
- **Fast:** ~18-23 ms per signed request (~40/s) while the pool of 16
  precomputed signature halves lasts; ~170 ms (~6/s) sustained after it
  empties. Before: 414 ms (2.4/s). Payload size doesn't matter to the
  dongle, which signs the digest (1 MB hashes in 0.7 ms in the browser).
- How: precomputed ECDSA (R = k*G while idle, each k used once and wiped),
  one serial round trip per request (next nonce/time pre-issued with each
  signature), and crypto crates built at opt-level 3.

Next for speed: a bigger pool for longer bursts; the nRF52840's CryptoCell-310
for a higher sustained rate; a benchmark that reports bursts and sustained
traffic separately.

## 2026-11-09: phone-connected security key, hardware-verified

Firmware `master` on the Raytac MDBT50Q-CX-40, with the iOS app (`hid-hop-ios`
tag of the same name). Every item below was seen working on the real dongle.

- **FIDO2 / CTAP 2.1 security key:** register and sign in in Chrome (webauthn.io,
  token2.com, the local test bench). PIN, passkeys, credential management.
- **Signing audit log:** every sign-in is logged on the dongle, pushed to the
  phone the moment it happens (notification), and synced with exact times
  (phone-set clock anchors). *Qualified 2026-12-18 (security review): in this
  build a phone whose access-PIN session had lapsed still got a short notice
  that something was signed, and the app then unlocked and fetched the record.
  Later firmware dropped that notice: it pushes only to a phone that has used
  the dongle in the last five minutes (the session's idle limit); otherwise the
  phone hears at its next sync.*
- **Change the browser PIN from the phone:** CTAP clientPIN over Bluetooth,
  restricted to PIN management.
- **Face ID instead of the PIN:** the dongle offers built-in verification while
  the opted-in phone is connected. Chrome verified by Face ID (UV=true) with no
  PIN box, and falls back to the PIN with the setting off. *Withdrawn
  2026-12-05 (security review R41): the dongle took the phone's word that Face
  ID passed. See docs/FIDO2.md, Limits.*
- **Continuous request signing:** a FIDO2 sign-in opens a session. The dongle
  signs RFC 9421 requests with its own nonce and time. Verified with real
  button presses: edited, digest-recomputed, replayed and host-nonce requests
  were all rejected (`scripts/continuous_signing_demo.py --say`). *Qualified
  2026-12-05 (security review R47): in the version verified, without a phone
  the time was the host's word at the session's first request, and the
  session belonged to the serial port, not to the page. Protocol v2 (a clock
  from the server's time, a handle only the opening page holds) is built and
  not yet seen on a stick. See docs/continuous-signing-design.md, section 7.*
- **Code review fixes** (b2afdee, 51fa2aa): replies and pushes go to the right
  phone, the Face ID handoff is locked, signing sessions can't revive, and the
  signature parameters are parsed structurally.

Not yet verified on hardware: several dongles connected to one phone at once,
and background relaunch with state restoration. Not pushed.
