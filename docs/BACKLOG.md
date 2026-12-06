# Backlog: parked ideas

Ideas agreed in principle but not scheduled. Each says why it's parked and what
it would take. Newest first.

## Trust and compliance before selling hardware

Needed before any stick is sold; none of it is started.

- **Our own identity as a security key:** an AAGUID and an attestation
  certificate of our own, so a website can tell a HID-HOP from any other key
  and nothing is borrowed from another maker.
- **A signature counter that counts,** so a cloned key can be noticed by the
  website. Today it stays at zero.
- **Keys in the secure element** on HID-HOP Pro (milestone F3 in
  `docs/STICK-A-FIRMWARE-PLAN.md`), only after its own review.
- **A USB vendor ID of our own** (pid.codes or USB-IF) in place of the
  Nordic and SDK test IDs used on the bench.
- **An FCC Part 15B test** for the finished stick.
- **FIDO certification** is optional. It costs money and time and is not
  needed for a key to work with websites; decide later.

## Optional typed one-time codes ("YubiKey-style OTP"), off by default

**Decided 2026-11-09:** not needed by default; offer it as a switch in the iOS
app for people who want the behaviour.

- **What it is:** a YubiKey types a one-time code (Yubico OTP) when touched
  with nothing asking for a security key. HID-HOP is also a USB keyboard, so it
  could do the same, for old systems that only accept a typed code.
- **Why not by default:**
  - typed codes can be phished;
  - stray touches spam text into whatever window is open;
  - our button already means three things: approve a FIDO2 request, end a
    signing session (a press with nothing waiting), and open pairing (hold 2 s).
- **If enabled:**
  - **Switch:** iOS Settings → "Type a one-time code" (off by default), sent
    to the dongle over BLE, session-gated, stored in the dongle's settings.
  - **Gesture:** a deliberate one, such as a double-tap, never a single
    touch, and never while a FIDO2 request or signing session is waiting.
  - **Format:** standard **HOTP (RFC 4226)**, so any server can check it.
    Optionally Yubico-OTP-compatible output for existing YubiCloud/self-hosted
    validators.
  - **Logging:** every typed code is a record in the activity log (pushed to
    the phone like a sign-in).
  - **Secret:** set from the app, stored with the FIDO keys; it moves to the
    ATECC608B with them.
- **Better fit for the product goal:** phone-approved typing of authenticator
  codes (TOTP) for sites stored in the app (approve-to-type). It's
  phishing-aware and logged, and it only types when asked.
