# Stick A firmware plan

Written 2026-11-27, as ten assembled Stick A boards are in transit. This is a
proposal: nothing in it is built unless a line says "today". `GOALS.md` holds
the goals; this says how the firmware gets there. The companion document is
`STICK-A-FLASHING.md`.

Words used: **verified** (seen on real hardware), **built** (written and
tested in software), **proposed** (this document).

**Reviewed 2026-11-27** (`reviews/stick-a-plans-security-review-2026-11-27.md`).
The review's verdict: safe to act on through milestone F2, not beyond. Its
findings are folded in below and are binding. Its facts about the secure
element come from the public ATECC608A datasheet, because the full 608B
datasheet is not public; each must be shown on a real 608B before it is relied
on.

## 1. What exists today

Verified on the Raytac MDBT50Q-CX-40 dongle, 2026-11-09 (`MILESTONES.md`):

- USB: keyboard, mouse, consumer control, serial, and a FIDO2 interface.
- FIDO2 / CTAP 2.1 in Rust (`fido/`), linked into the Zephyr image: PIN, 32
  passkeys, credential management, hmac-secret, credProtect.
- Bluetooth link to the phone (Secure Connections only, bonded, PIN session).
- Activity log pushed to the phone, PIN change from the phone, continuous
  request signing (RFC 9421). (Face ID in place of the PIN was withdrawn on
  2026-12-05, review R41, until the signed design replaces it.)

Facts about that build that matter below:

- NCS 2.5.0 sources with the v2.3.0 toolchain. Application at `0x1000`, behind
  the dongle's factory bootloader. Image is about 567 KB.
- All keys are in the settings store in plain internal flash.
- One image carries everything: Bluetooth mesh, the RC and tunnel modes,
  remote GPIO, the JSONL serial console, and FIDO2 behind a build flag
  (`HIDHOP_FIDO2_LAB`). Mesh debug logging is on in `prj.conf`.
- USB vendor ID is `0x1915`, which belongs to Nordic. Product string in the
  FIDO build is "HID-HOP FIDO LAB".
- No attestation; the AAGUID is the "HID-HOP" (keys in flash) value, a
  self-claim; signature counter fixed at 0.
- Debug access (SWD) is open. Nothing checks the firmware's signature.

## 2. What Stick A changes

Taken from the schematic and checked against the fabrication files on
2026-11-17.

| Thing | Raytac dongle | Stick A |
|---|---|---|
| Button | P1.06 | **P1.09**, switch to ground, internal pull-up |
| White LED | P0.06, on = low | P0.06, on = low |
| Red LED | P0.08, on = low | P0.08, on = low |
| Secure element | none | ATECC608B, I2C `0x60`, SDA **P0.26**, SCL **P0.04** |
| 32.768 kHz crystal | fitted | none: internal RC only |
| DC/DC inductor | n/a | none: leave the high-voltage DC/DC off |
| Supply | per dongle | 3.3 V regulator feeding VDD and VDDH |
| Reset | n/a | P0.18 to a test pad only; no reset button |
| Debug | wires on pads | Tag-Connect pads (bottom) |
| Bootloader | Nordic open bootloader, preloaded | **none**: the module is ours to load |

Two consequences:

- **One button does everything.** It approves FIDO2 requests, ends signing
  sessions, opens pairing (hold), and will be the only way into an update
  mode. Each meaning must be unmistakable (section 6a).
- **The stock bootloader for Nordic's dongle must not be used.** It accepts
  unsigned images, enters update mode on a pin reset that Stick A has only on
  a test pad, and its board file names P1.09 as an LED. Details in
  `STICK-A-FLASHING.md`.

## 3. Shape of the firmware (proposed)

One source tree, one new board, three builds.

### 3.1 Board

`boards/arm/hidhop_stick_a/`: the pins above, `i2c0` on P0.26/P0.04 at
100 kHz with the secure element as a child node, RC low-frequency clock, no
DC/DC, USB device, and a partition table chosen with the bootloader
(`STICK-A-FLASHING.md` section 5).

The same pins can be exercised before boards arrive on the prototype rig
(`hid-hop-hardware/stick-a/prototype/`).

### 3.2 Builds

| Build | Purpose | Contains | Never contains |
|---|---|---|---|
| **bring-up** | First power-on and per-unit test | LEDs, button, USB serial, I2C read of the secure element's serial and revision, a Bluetooth advertisement, a report line per unit | Keys, FIDO2, any write to the secure element |
| **dev** | Daily work on the bench | Everything in release, plus RTT logging and the JSONL console | The serial "approve" command, unless a bench test needs it and the unit never leaves the bench |
| **release** | Any unit that leaves the bench | Section 3.3 | Debug consoles, the serial "approve" command, mesh debug logs, open SWD |

A label is not enough to keep a dev build away from a tester, so three things
enforce it:

- **Two signing keys.** Bench bootloaders carry a dev public key. Bootloaders
  on any unit that leaves the bench carry only the release key.
- **The release build refuses to configure** if any of these is set: the
  serial "approve" option, RTT, the console, mesh, debug logging, printing
  asserts.
- **The signing step refuses** any image whose embedded build type is not
  "release".

Each build also names itself in its USB product string and version reply.

### 3.3 What is in the release build

The current image grew from a general HID bridge. A security key should carry
only what it needs: each extra radio protocol and command set is code that
handles outside input.

| Feature | Release build | Why |
|---|---|---|
| USB keyboard (typing logins) | in | the product |
| USB FIDO2 | in, no longer behind a "lab" flag | the product |
| Bluetooth link to the phone | in | the product |
| Activity log, PIN change, request signing | in | verified features (Face ID verification withdrawn, R41) |
| USB mouse and consumer control | **decide** | used by the older app; not needed to type a login |
| USB serial (JSONL console) | **out** by default | it accepts commands from any program on the computer. If the browser helper truly needs it, the exact commands are listed here, each with why it is safe unauthenticated, and that list is reviewed |
| Bluetooth mesh, provisioner, relay | **out** | large, always listening, not part of this product |
| RC, tunnel and mesh modes; remote GPIO | **out** | same |

"Out" means compiled out of the Stick A release, not deleted: the Raytac and
XIAO builds keep them. This is the largest decision in the plan and it is the
owner's (section 9).

### 3.4 Parts inside

```
            USB keyboard     USB FIDO2      Bluetooth (phone)
                  |              |                 |
              typing path   CTAPHID (Rust)   command channel
                  |              |                 |
                  +------ approval (button) -------+
                                 |
                    authenticator (Rust, fido/)
                                 |
                         key store interface      <- new
                          /                \
              flash backend (today)   secure element backend (new)
                                           |
                                    ATECC608B driver (new, I2C)
```

The one new seam is the **key store interface**. Today the C side hands the
Rust library a 32-byte root and stores records in settings. The plan puts a
narrow interface there ("derive", "sign with slot", "agree with slot",
"count", "random") with two backends. The flash backend is today's behaviour
and stays for the Raytac dongle. Nothing above the seam knows which is in use,
except that the device reports it truthfully to the phone.

NCS 2.5 has no ATECC608 driver. The plan is a small driver of our own (wake,
sleep, CRC, the dozen commands needed) with host tests against recorded
exchanges, in preference to porting Microchip's full library. To be weighed
when the driver is started.

## 4. Using the secure element (proposed)

### 4.1 What it can and cannot give

- It **can** hold P-256 private keys that never leave it, sign and do key
  agreement with them, keep counters that only go up, and (once its
  configuration is locked) produce random numbers.
- It **cannot** stop the firmware asking it to use a key. If the firmware is
  replaced, the new firmware can ask too. Two things in the element decide
  what replaced firmware gets, and both are configuration bytes:
  1. **Forced encrypted output.** Key-agreement and derivation results can be
     made to leave the element only encrypted to a transport key. That key
     lives in the microcontroller's flash, so wiping the microcontroller
     destroys the ability to read the results.
  2. **Authorization before use, with a ceiling on attempts.** A slot can
     demand proof of a secret (derived from the PIN) before each use, and a
     counter can cap how many uses are possible.
- **Signing slots get neither** unless configured to demand authorization.
- It **cannot** hold a private key per website. It has 16 slots.
- Its I2C lines are on the board. Encryption of what crosses them hides it
  but does not protect it from being altered (4.3).
- It is **not proof against a laboratory.** Published laser attacks have read
  secrets out of this chip family's data slots.
- Until the configuration is locked, its random output is a fixed test
  pattern. Its random numbers are never used alone for a secret or a signing
  value: they are mixed with the nRF52840's generator.

### 4.2 Three ways to back FIDO2 credentials

A: the root lives in an element data slot and is read into RAM. B: a secret in
the element derives each credential's key, which is returned to the
microcontroller to sign. C: the private key is a slot and the element signs
or agrees.

What matters is what each kind of attacker gets:

| Attacker | A | B | C, signing | C, key agreement |
|---|---|---|---|---|
| Holds the stick, cannot read flash | can use credentials that need only a touch; copies nothing | same | same | needs the PIN, if the element enforces it |
| Holds the stick and has read its flash | the root: every credential, forever | every credential whose ID they have, forever. That includes all passkeys | can use while they hold it | one use yields that vault entry's secret, forever |
| Runs code inside our genuine firmware | as the row above, remotely | same | same | same |
| Wiped the chip and loaded their own firmware | nothing, if output is forced encrypted | nothing, same condition | **signs freely** unless the slot demands authorization | nothing, same condition |

So B is better than A mainly against wiped-and-reloaded firmware and against a
flash dump taken without the stick. It is **not** "never copied". An earlier
draft of this table overstated B and C; the review corrected it.

**Proposed, subject to 4.6:** B for website credentials, with two derivation
secrets: one ungated for credentials that need only a touch, one behind the
PIN authorization for credentials that require user verification. C for the
vault-opening keys and the device identity key, each demanding authorization.

Signing sessions keep their short-lived session key in RAM as today.

### 4.3 Rules for way B

- **A key received from the element is checked before it is used.** The
  element's output encryption has no integrity check, so someone with probes
  on the I2C lines could flip bits of a derived key, and signatures made with
  the altered key could leak the real one. The public key is recomputed and
  compared with a value bound into the credential ID at registration. On a
  mismatch nothing is signed and the event is logged. Tested with a device on
  the bus that flips one bit.
- **Call budget.** A key that only authenticates credential IDs is derived
  once per power-up and kept in RAM; it signs nothing. A credential's signing
  key is derived only after presence is established. hmac-secret is counted
  separately. The budget is written down and measured.

### 4.4 Slot plan

Illustrative only. **Do not implement.** The real 128 configuration bytes come
out of milestone F2b.

| Holds | Used for |
|---|---|
| P-256 private, made inside, authorization required | Device identity |
| P-256 private, made inside, authorization required | Vault-opening keys (key agreement), one per vault or spare |
| secret, ungated, output forced encrypted | Derivation for touch-only website credentials |
| secret, PIN-authorized, output forced encrypted | Derivation for user-verified website credentials |
| secret | Transport key, mirrored in the microcontroller |
| secret derived from the PIN and a microcontroller secret | The authorization key |
| counters | Attempt ceiling; signature counter |

### 4.5 Steps that cannot be undone

Locking the element's configuration is permanent for that chip, and every
open question below is a configuration byte.

1. **No Stick A element is locked until** every item in 4.6 has a written
   answer, each answer has been shown on an ATECC608B breakout with a
   failed-attempt test, and the exact 128 configuration bytes are committed
   with a line-by-line rationale and reviewed.
2. The bring-up and dev builds cannot send a lock command at all. Locking is
   a separate provisioning tool (`STICK-A-FLASHING.md` section 7).
3. Breakouts for this work must be ATECC608**B**, at least six.

**Decision, 2026-11-30, later the same day (owner): no secure element is
locked by us.** The product is a general utility; whether and how to lock
the element is the end user's choice, to be offered as a deliberate action.
This supersedes the decision below. State of board 01's chip: the
development configuration was written and verified and the lock was NOT
sent, so the chip is unlocked, holds no keys, and its configuration zone is
no longer the factory image (SHA-256 `<withheld>`; the "blank chip"
check therefore reads false on this board). The provisioning tool, the
configuration design and its review are kept as reference for a
user-initiated lock. An unlocked ATECC608 cannot generate, hold or use
keys, so until an element is locked nothing in section 4 is available and
every key stays in the microcontroller.

**Decision, 2026-11-30 (owner):** board 01's element is the first to be
locked, as the project's permanent test chip, with a development
configuration (`docs/secure-element/DEV-CONFIG-01.md`). Board 01 carries a
revision 2 nRF52840 and can never be a sold unit, so it takes the place of a
breakout for the F2b experiments. Rule 1 still holds for every other board:
none is locked until the questions in 4.6 are answered, on board 01 or on
breakouts, and the product configuration is committed and reviewed. The
development configuration itself is reviewed before the lock is sent, and
the lock is sent only by the provisioning tool, never by the normal
firmware.

### 4.6 Not settled (the work of milestone F2b)

- **A PIN the element itself enforces.** The design to test: an authorization
  slot holding a secret derived from the PIN mixed with a microcontroller
  secret (so the bus exchange cannot be used to guess the PIN offline); the
  protected slots require that authorization and are limited-use; a counter
  ceiling that is raised only after a successful authorization. Three tests
  on a 608B: key agreement on a protected slot with no prior authorization
  must fail; derivation likewise; after the ceiling is reached a correct PIN
  must also fail until the ceiling is raised, and the ceiling must not be
  raisable without the PIN. The review estimates 32 to 63 guesses per theft
  with this pattern. **If any test fails, the stick is not offered as a way
  into the vault on its own.**
- **How the phone knows a key lives in the element.** The fitted part is
  Microchip's blank one and carries no Microchip certificate. So on Stick A
  this can only mean "signed by us at provisioning": it rests on custody of
  the boards and an honest provisioning station, not on the chip. The
  element's own statement about a slot does not cover every setting that
  matters and cannot tell a key made inside from one written before the data
  lock. A manufacturer-certified chain would need a different part
  (Trust&GO or TrustFLEX) and a board revision. `vault-access.md` conditions
  2 and 8 need rewording to say this; that edit is not made here.
- What a full chip erase leaves behind (`STICK-A-FLASHING.md` section 6).

## 5. Milestones

Each is done when the line under "Done when" has been seen on a real board.

| # | Milestone | Done when | Needs |
|---|---|---|---|
| F0 | **Bring-up** | All ten boards report: enumerates over USB, both LEDs, button on P1.09, secure element serial read, advertisement seen, chip revision recorded | Boards, programmer, cable |
| F1 | **Parity** | Today's verified features (FIDO2 in Chrome, log, signing, a typed username) pass on Stick A with keys still in flash | F0 |
| F2 | **Secure element, read only** | Driver reads serial, revision, configuration and lock state; host tests pass. Randomness cannot be shown on an unlocked chip; the build fails loudly if it sees the test pattern | Rig or F0 |
| F2b | **The configuration, on breakouts only** | Every item in 4.6 answered and shown on 608B breakouts by failed attempts; the 128 bytes committed with a rationale; reviewed | F2, six 608B breakouts |
| F3 | **Keys in the element, on a board named for it** | The F2b configuration locked on one board; FIDO2 works with way B. With the flash dump but not the element, no sign-in can be made. With the element but a wiped microcontroller, no sign-in can be made. Both shown by failed attempts | F2b |
| F4 | **Firmware that cannot be swapped quietly** | The checklist in `STICK-A-FLASHING.md` stage 2, each line proven by a failed attempt, on a chip of revision 3 or later | Bootloader decision, key ceremony |
| F5 | **Logins sealed to the stick, a press per fill** (goal 5) | Phone seals each login to the stick's key on top of the Bluetooth link; the stick types only after a press; a replayed or altered message types nothing | F1; review of the design |
| F6 | **The stick can open a vault** (goal 6) | All eight conditions in `vault-access.md` hold, each shown | F3, F4, F5, F2b |
| F7 | **Fit to sell** (goal 12) | Own USB vendor ID, own AAGUID and attestation, a counter that counts, the release build of 3.3 | F4, compliance work |

F0 to F2 can start now on the rig. F2b happens on breakouts only. F3 onward
changes how secrets are held and used, so each needs its own adversarial
review before code is merged.

## 6. To fix before any unit leaves the bench

- USB vendor ID `0x1915` is Nordic's. Use a test ID on the bench and get our
  own before a unit is handed to anyone (pid.codes or USB-IF).
- The Bluetooth access PIN defaults to `123456`. A release build must force a
  new one at first pairing, and until it is replaced there is no session, no
  Face ID path and no typing. Also: a lockout that survives power loss and is
  counted before the comparison; no plain-text PIN at rest; the
  challenge-response stub in `security.c` finished or deleted.
- No real credential or vault on any unit that has not passed F4.
- Product string "HID-HOP FIDO LAB", mesh debug logs, RTT logging.
- The serial "approve" command must be impossible to enable in a release
  build, not merely off.
- Signature counter fixed at 0; the AAGUID is a self-claim (attestation
  `none`).
- Open SWD and unsigned updates (F4).

## 6a. One button, many meanings

Today the button approves a FIDO2 request, ends a signing session, opens
pairing and confirms a FIDO2 Reset. Stick A adds update mode, and goals 5 and
6 add "type this login" and "open the vault". Proposed rules, to be reviewed
with F5:

| Meaning | Gesture | Must not be pending | Light |
|---|---|---|---|
| Update mode | already held when power arrives | n/a | to be chosen |
| Approve a website sign-in | short press while the request waits | any other approval | white, fast |
| Type a login | short press while the fill waits | any other approval | to be chosen |
| End a signing session | short press with nothing waiting | anything | red, once |
| Open pairing | hold 2 s with nothing waiting | anything | white, slow |
| Confirm FIDO2 Reset | press after power-up, button not held at power-up | anything | red, fast |
| Open the vault | a gesture a website sign-in never uses (for example hold, release, press) | any CTAP request in the last few seconds | to be chosen |

- Only one kind of approval may be pending. A second kind arriving cancels
  both.
- A button already down at power-up counts for update mode only: never as
  presence, pairing or Reset.
- A short press never does two things.
- Each row gets a test.

## 7. Risks

- **The chip revision is a gate, not only a risk.** Only nRF52840 revision 3
  (build code Fxx) has hardened debug protection; on earlier revisions a
  published fault attack reopens it and Nordic offers no fix. The "V2" in the
  module's name came in with build code Dxx, which is a vulnerable revision,
  so these ten may be either. F0 reads it. **No unit below revision 3 is
  closed, handed to anyone, or accepted by the phone for a vault; if the ten
  are older, the modules are replaced before F4.** Even revision 3 is not
  proof against fault injection in general: what a stolen stick relies on is
  the element-side protection in 4.1.
- **Space.** The image is about 567 KB with mesh in it. Removing mesh frees
  room; a signed bootloader and a second image slot would take room. Measured
  once the bootloader is chosen.
- **Timing.** Calls to the element take tens of milliseconds or more. The
  request-signing fast path does not use it; FIDO2 sign-in will get slower by
  the call budget in 4.3. To be measured.
- **The white LED** has little voltage headroom at 3.3 V and may be dim.
- **Radio.** Range and antenna tuning on a bare board in a metal USB port are
  unknown until measured.

## 8. What can start before the boards arrive

1. The `hidhop_stick_a` board definition, built and run on the rig.
2. The bring-up build and the per-unit report format.
3. The secure element driver, read-only commands first, with host tests;
   then F2b on 608B breakouts.
4. The key store interface, with the flash backend behaving exactly as today.
5. The release build's Kconfig split (3.3), checked by building both ways.

## 9. Decisions for the owner

1. Is the Stick A release build a security key and typer only, with mesh, RC,
   tunnel and remote GPIO compiled out (3.3)?
2. Keep USB mouse and consumer control in the release build?
3. Which bootloader (`STICK-A-FLASHING.md` section 5)?
4. Whether a board revision with a manufacturer-certified secure element is
   wanted, given 4.6.
5. Whether buyers may load their own firmware, and what that costs them
   (`STICK-A-FLASHING.md` section 6).
