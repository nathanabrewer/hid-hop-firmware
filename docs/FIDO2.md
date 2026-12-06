# FIDO2 on HID-HOP (development grade)

Status, updated 2026-12-03. The authenticator implements CTAP 2.1 and passes
host tests, including python-fido2 over simulated CTAPHID. **Seen working on
hardware** on 2026-11-09, on the Raytac MDBT50Q-CX-40 in Chrome (webauthn.io,
token2.com): registration and sign-in, PIN, passkeys, credential management,
the sign-in log pushed to the phone, and Face ID as user verification
(`MILESTONES.md`). The device root, PIN state and passkeys are kept in the
settings store in the chip's internal flash, which is not protected hardware
storage (see below). Not yet seen on hardware: the XIAO build, and HID-HOP Pro
(Stick A). Development and second-factor use.

## What works in this build

With `-DHIDHOP_FIDO2_LAB=ON` the firmware adds a fourth USB HID interface (FIDO
usage page, 64-byte reports) next to keyboard, mouse, consumer control and CDC.
The default build does not enable it.

- CTAPHID: INIT, PING, CBOR, CANCEL, KEEPALIVE; fragmentation, channel
  contention, timeouts and reset (`fido/core`).
- CTAP 2.1 (`fido/authenticator`), GetInfo versions `FIDO_2_0`, `FIDO_2_1`:
  - MakeCredential / GetAssertion with ES256. Non-discoverable credentials as
    before: the credential ID carries a nonce, a policy byte and a MAC, and
    the key is re-derived from the device root. IDs from earlier builds work.
  - Discoverable credentials (passkeys): up to 32, one 316-byte record each
    (user ID, name, display name, RP ID, credential ID). Same RP and user ID
    overwrites. Discovery returns the newest first, with
    GetNextAssertion for the rest. Names are only returned after user
    verification.
  - ClientPIN with PIN/UV auth protocols 2 and 1: set, change, PIN tokens with
    permissions (mc, ga, cm) bound to an RP, the legacy getPinToken. 8 tries,
    counted in flash before each check; 3 wrong in a row need a power cycle.
    Minimum 4 characters. Only LEFT(SHA-256(PIN), 16) is stored.
  - Credential management (`0x0A` and the `0x41` preview alias): counts,
    list sites and passkeys, rename, delete. Needs a PIN token with cm.
  - Reset: only within 10 s of power-up and with a button press. Draws a new
    root for every key slot (voiding every credential) and erases the PIN and
    passkeys. A reset cut short by a power loss is finished at the next
    power-up; until then the stick makes and signs nothing.
  - Selection, credProtect (levels 1-3), hmac-secret (both PIN protocols; the
    per-credential secret is derived from the root, nothing extra stored).
  - No built-in user verification: GetInfo has no `uv` option, so a browser
    asks for the PIN. Verification by the paired phone (Face ID instead of the
    PIN) was built and then withdrawn (see Limits). The authenticator keeps its
    built-in-UV logic, tested on the host only; the firmware has no way in.
- User presence: a request that needs it is held while the key sends
  KEEPALIVE(UP needed) every 100 ms, until a press of board button 1, a CANCEL
  (answered `KEEPALIVE_CANCEL`), or 30 s (`USER_ACTION_TIMEOUT`). Only a press
  that happens while a request is waiting counts. That press does not also
  trigger the button's BLE disconnect. Silent probes (`up=false`) answer
  without a touch and with the UP flag clear. While only the phone is
  awaited the keepalive says PROCESSING.
- Key storage: on first boot a 32-byte root is drawn from the nRF52840 CSPRNG,
  conditioned in Rust (`generate_master_key`), and saved in the settings store
  as `fido/root0` (slot 0), with a slot table `fido/slots` beside it (key
  slots, below). Erasing settings or the chip voids every registration made
  with this key.

## What the firmware still has to provide

The Rust library calls back into C for state it cannot keep in RAM. In this
build `src/fido2_usb.c` only has fail-closed stubs, so on hardware setting a
PIN, creating a passkey and Reset answer with an error (CTAP1_ERR_OTHER) even
though GetInfo advertises them:

- `int hidhop_fido_store_read(uint16_t key, uint8_t *buf, size_t cap)`:
  length, `-ENOENT` if absent, other negative on error (also if the record
  is larger than `cap`). `int hidhop_fido_store_write(uint16_t key, const
  uint8_t *data, size_t len)` and `int hidhop_fido_store_erase(uint16_t key)`
  return 0 on success. Keys: `0x0000` PIN record (20 bytes), `0x0100 + n`
  passkey `n` (n < 32, `hidhop_fido_store_record_max()` = 316 bytes). Each
  write must replace the whole value atomically (NVS does).
- The key slots: `hidhop_fido_slots_read/_write` (the 9-byte table),
  `hidhop_fido_root_read(slot, out)` (32 bytes, read straight into the
  authenticator; no copy stays in C), `hidhop_fido_save_root(slot, root)` and
  `hidhop_fido_root_erase(slot)`. Each write replaces the whole value or
  nothing. The worker calls `hidhop_fido_boot(now)` once, after the sign-in
  log is ready and before anything else.
- Built-in UV has no firmware entry point. `hidhop_fido_set_uv_available`,
  `hidhop_fido_uv_prompt` and `hidhop_fido_uv_result` exist only in host-test
  builds (cargo feature `test-phone-uv`, a compile error for an embedded
  target), and `scripts/check_fido.sh` checks that the firmware's build of the
  library lacks them. `hidhop_fido_waiting_for_uv()` stays, always false.

`now` passed to `hidhop_fido_receive`/`_poll` must be milliseconds since
boot: it also times the Reset window and PIN-token lifetimes.

## Key slots

Built, not yet seen on a unit; the bench checks are listed at the end of
`docs/reviews/key-slots-v1-2026-12-04.md`. Nothing in this section is a
protection until a unit has shown it.

A stick holds up to eight independent FIDO2 identities, one 32-byte root per
slot. One slot is active: every registration and sign-in uses it, and the
passkeys of the others neither sign nor show. Slot 0 is the one every stick
starts with; nothing changes for someone who never makes another.

**From the paired phone only.** The app can create a slot (from the stick's
random source, optionally mixed with 32 bytes from the phone, which can never
replace the stick's own), make a slot active, or erase a slot. No root ever
leaves the stick, and loading a root from outside is refused in every build.
Each change needs, on every message: an LE Secure Connections bond, the app's
PIN session on that connection, and an app PIN changed from the factory value
(otherwise the stick answers "change the access PIN first"). Then it needs a
press of the stick:

- the press must come at least 1.5 s after the stick starts waiting, and a
  button already held does not count. The button must read the same for
  25 ms before a change of it counts, so a contact that bounces as it is let
  go gives no second press;
- a slot change cannot start for 3 s after a sign-in or registration stopped
  waiting for a press, and none starts while one waits, or while the phone's
  own PIN request waits or is being answered;
- a computer's sign-in or registration cancels a slot change still waiting
  for its press as soon as it is on its way (being received, held by the
  sign-in log, or waiting for the phone's verification), not only once it
  waits for a press. No press counts for that request until 1.5 s after
  the cancel: a press that goes down in that time is used up, and a button
  held through it does not count;
- while a slot change is anywhere from waiting for its press to being
  applied, setting or changing the PIN from the phone is refused as busy
  before it waits for a press, so it never takes the change's press;
- erasing needs a hold of 3 s or more, while the light shows a look used only
  for erasing; a short press declines it. With reduced motion the erase look
  differs from the others only in brightness, in dark mode nothing is shown,
  and a single-LED board shows it as the phone's wait: there the 3 s hold is
  what sets an erase apart;
- a press that goes down while a slot change is asked for or waiting, or
  within 3 s after it stopped waiting for its press (pressed, cancelled,
  expired, refused, or its phone gone), never counts towards the 2 s hold
  that lets a new phone pair, nor towards the 10 s hold that forgets every
  phone (`PAIRING.md`). A hold that began before the phone asked keeps its
  meaning, and its forget warning outranks the slot's light;
- a press no sign-in waits for ends a signing session, also while a slot
  change waits for its press;
- after three changes that end without a press, none can start for five
  minutes, whatever connection asks, and a disconnect does not lift that. A
  change ends without a press when it times out, is cancelled, its phone
  disconnects or loses its session or PIN, or a sign-in cancels it; an erase
  declined by a short press counts the same. A change that is pressed and
  done starts the count again. The app can read (4103) how many changes
  since power-up got no press: those that ended without one and those the
  five-minute limit refused. Both are kept in RAM only, so the restart the
  app can order over Bluetooth is refused while either holds anything;
  unplugging the stick clears them.

What a press proves: it approves the change the connected phone asked for. The
stick cannot show which change that is; the app shows it. A bonded phone's
other apps, or a second bonded phone, that know the app PIN can ask too: the
press is what limits them. Every change is recorded in the sign-in log before
it takes effect (ops 11-13, `docs/AUDIT-LOG-TOUCHLESS.md`), and a change whose
record cannot be written does not happen. A change also ends the signing
session, the PIN token and anything else a request earned under the old slot.

The stick accepting the final message means "accepted, applying", not
"done": the app confirms from the info read and the log record.

**Info** is version 3, 11 bytes: `[3, 11, occupied, active|255, 1, state,
pending|255, storage_error, op, begin_id]`, with `begin_id` a 16-bit
little-endian number. State is 0 idle, 1 waiting for the press, 2 pressed,
3 applying, 4 unavailable.

- `op` and `begin_id` describe the reading connection's own latest change.
  Any other connection reads op 0 and begin_id 0, and state 4 while someone
  owns a change.
- `begin_id` starts at a random value at power-up and goes up by one at
  every accepted change, skipping 0; a refused one takes none.
- While the change runs (states 1 to 3), op and begin_id are its own.
- Done: state 0, with op and begin_id kept until that connection's next
  accepted change or its disconnect.
- Not done (it expired, was cancelled, or was refused or failed after it was
  accepted): state 4 with op and begin_id, until the app reads it or 5 s
  pass; after that state 0 with op 0 and begin_id kept.

So the app counts a change as done only on state 0 with its own op and
begin_id; a 0 that follows a 4 is never a success. Without the access-PIN
session on that connection, or while the access PIN is the factory one, the
read is refused (ATT error 0x08), and so is the 4103 count; the earlier
8-byte version 2 is no longer sent.

When a change is not done, the table in info is as it now is, and the log
says why:

- no new record: nothing changed (refused when it was applied, or its record
  could not be written);
- a record with result 0x7F: the change did not take effect;
- a record with result 0x00: only for an erase whose slot is already out of
  use but whose passkeys or root could not all be deleted yet; the next
  power-up finishes it without a further record.

**Erasing.** The active slot cannot be erased; make another active first.
Wiping everything is Reset's job. When a slot is erased the stick stops using
it at once; its bytes stay in flash until that flash is reused (the debug
port is open on HID-HOP by design). The stick never claims an erased root is
unreadable, gone or wiped.

**What sites and computers see.** New credential IDs carry no slot number.
GetInfo has no remaining-passkeys count, since the 32 passkey records are
shared by every slot. Credential management lists and deletes only the active
slot's passkeys; its count of passkeys still free (getCredsMetadata) is for
the store as a whole, so it shrinks when another slot saves one. What slots
do not do:

- the same account registered in two slots is two separate identities;
- one slot can fill the passkey store for all of them;
- slots are not hidden from a computer that holds the PIN, and every slot
  presents the same AAGUID;
- malware on a computer can block slot changes by keeping a request waiting.

**Power-up.** The table and the roots are checked before FIDO2 is served. An
unreadable or inconsistent table, a listed slot without its root, or roots or
passkeys a stick without a table cannot explain make the stick fail closed:
it makes and signs nothing, and the phone is told the storage failed. The
stick checks again at every power-up, so the first step is to plug it in
again; if it persists, the way out is Reset (within 10 s of plugging in, with
a press), which starts again from slot 0 alone and removes every passkey. A change cut short by a power loss is finished at the next
power-up. Once the table is final, the stick also checks the newest slot
change a request recorded (since the last reset, and since any older
firmware last ran): if its record says done but the table is not the one the
record says the change left, because the power went out between the record
and the change, the record is rewritten as 0x7F. It looks only at the
records the log can still reach by their number. Nothing is deleted because
of this check. If the log cannot be read or the record rewritten, no slot
change can start until the next power-up, which tries again (the app is told
the storage failed); sign-ins and registrations go on. If the key store
itself could not be read at power-up, the check waits until it can (after a
Reset in the same power-up). Roots or passkeys of a slot the table does not list (left, for
example, by older firmware after a downgrade) are recorded in the log before
they are deleted; if that record cannot be written, nothing is deleted and
the stick fails closed for that power-up.

**Older firmware** knows only slot 0, and its Reset touches only slot 0.

## AAGUID

The AAGUID names the model in GetInfo and in each new credential's attested
data. There is one per way of holding credential keys, never one per board,
so every unit of a model presents the same value
(`fido/authenticator/src/aaguid.rs`):

| Value | Presented by |
|---|---|
| `5af7c73c-9ae0-4ab3-a45e-fab21227ba3b` "HID-HOP" | every build whose credential keys come from a root in the chip's flash: today every board, Stick A included |
| `58fb4719-3aba-4706-8607-d037befaf30f` "HID-HOP Pro" | no build yet. Reserved for a build that keeps its credential keys in the secure element, once that has been seen working on hardware |
| all zero | development builds (`CONFIG_HIDHOP_FIDO2_DEV_TOUCH`, where a serial command counts as a press), so no allow-list can take one for a model |

- It is a claim, not a proof. Attestation is `none`, so anyone can build
  firmware that presents any of these values; an allow-list by AAGUID only
  sorts keys that tell the truth. Only attestation could make it checkable.
  Nothing outside the key vouches for it: no metadata entry lists it.
- The build's options choose it (`hidhop_fido_model()` in `src/fido2_usb.c`);
  there is no setting for an arbitrary value.
- It is no input to credential IDs, credential keys or the roots: credentials
  made by earlier builds, which presented zero, keep working.
- A fork that holds keys differently should make its own random version 4
  UUID rather than present these.
- `scripts/check_aaguid_image.py <build dir> hidhop|none` checks which model a
  built image presents, and that the reserved value is in no image.
- Not yet seen on a unit: the bench has not yet registered a credential with
  a build that presents it.

## Limits, stated plainly

- The root sits in plain internal flash. No secure element, no APPROTECT, no
  secure boot: anyone with SWD access or a malicious firmware update can copy it.
  PIN retries live in the same flash; an attacker with SWD can reset them.
- The signature counter is always 0. No U2F/CTAP1, no attestation (format
  `none`), no largeBlob, credBlob, minPinLength or authenticatorConfig, no
  enterprise attestation, no always-UV.
- The AAGUID is the key's own claim about its model, not a proof (below).
- **No Face ID instead of the PIN.** It was built, then withdrawn by the
  security review (R41, 2026-12-05): the stick took the paired phone's word
  that Face ID passed. Anyone holding the stick could open the pairing window
  with the button, pair their own phone, unlock it with the Bluetooth access
  PIN (`123456` unless changed; 3 tries, then a 5-minute wait; the wait
  and a wrong try are not saved to flash, so unplugging the stick normally
  starts the count over) and approve
  verification themselves, never meeting the security-key PIN and its 8-try
  limit. The firmware no longer handles the phone's verification commands
  (0xDC-0xDE answer as unknown commands) and never offers `uv`. It returns
  only as a design in which setting it up takes the security-key PIN and a
  press, and each approval is a signature, made by a key the phone keeps
  behind Face ID, that the stick checks.
- **Continuous signing sessions sign whatever is asked of them over the
  serial port** until they close (time limit, button press, the port
  closing or reopening at a different rate, a USB reset, disconnect or
  suspend, unplug, a message without the session's handle). Every message
  must carry the session's handle, made from a secret the page sent when
  the session opened and a half from the stick, so a later holder of the
  port can end the session but not use it. A program that sees both sides
  of the port while the page has it can make the handle, and when the port
  changes hands inside one 20 ms check a reply can reach the next holder.
  Sessions sign only requests to one origin, which must belong to the site
  whose credential was touched. A session's clock is the server's time from
  the sign-in plus the stick's uptime, so the host cannot choose `created`
  (by waiting before it asks for a signature it can only make `created` up
  to 5 seconds older); with the reference verifiers' clock check, a
  signature is accepted at most about 5 minutes and 6 seconds after it was
  made, while the stick's clock keeps within the accuracy the verifiers
  allow. The server learns that the sign-in vouched for the session key,
  not that the stick made it: a script running in the origin when the
  session starts can substitute a key of its own
  (docs/continuous-signing-design.md, section 7). This behaviour, from
  2026-12-05 and 2026-12-06, has not yet been seen working on a stick.
- Unaudited. Register it as a second key next to one you trust, never alone.

## Testing

Host checks (no hardware): `bash scripts/check_fido.sh`; with
`FIDO_PYTHON=/tmp/hidhop-fido-check/bin/python` it also builds the library
for the host (`host-sim` feature, RAM storage) and runs
`scripts/fido2_host_interop.py`, where python-fido2 sets a PIN, registers
passkeys, signs in without an allow list, uses hmac-secret, manages and
deletes credentials, approves through a simulated phone and resets, all
over CTAPHID reports.
On a flashed dongle: `scripts/fido2_device_test.py` registers and signs in
against a throwaway RP with python-fido2 and verifies the signature. Then
try https://webauthn.io in Chrome. PIN and passkey tests on hardware need
the store callbacks above.

## Earlier transport-lab notes

`src/fido2_usb.c` handles Zephyr USB callbacks and serializes all mutable Rust calls
through one worker. The C boundary has fixed-size buffers; the pure Rust parser
forbids unsafe code. Rust is linked into the same firmware image as Zephyr.
Neither USB interfaces nor Rust modules provide memory isolation from other
privileged firmware on the chip.

## Can the Seeed XIAO do FIDO over NFC?

Yes, it is a plausible **powered prototype** target. The nRF52840 NFCT peripheral
is wired to NFC antenna pads. Seeed's example demonstrates Type 2 tags; FIDO NFC
requires ISO-DEP / ISO 7816 APDUs instead. Nordic supplies Type 4 tag emulation
with a raw PICC mode that delivers APDUs to the application. The locally installed
SDK already exposes `NFC_T4T_EMUMODE_PICC` in `nfc_t4t_lib.h`.

The future NFC adapter must implement FIDO application selection (AID
`A0000006472F0001`), CTAP message framing, chaining, response status, timing and
field-loss cancellation. A URL/NDEF tag is not a FIDO authenticator. Use USB or
battery power for the XIAO; an antenna alone does not turn it into a passive,
battery-free YubiKey. Antenna tuning and iOS/Android interoperability need bench
testing. NFC and USB must arbitrate access to the same authenticator state.

Sources: [Seeed NFC hardware and examples](https://wiki.seeedstudio.com/XIAO-BLE-Sense-NFC-Usage/),
[Nordic Type 4 library](https://nrfconnectdocs.nordicsemi.com/ncs/latest/nrfxlib/doxygen/html/group__nfc__t4t__lib.html),
[FIDO CTAP specification, USB and NFC transports](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html).

## Is this protected hardware storage like a YubiKey?

The boards have useful cryptographic hardware, but are not ready-made secure
elements. A standalone authenticator generates and uses signing credentials on
the dongle. That differs from Hidhop typing a password selected from a phone vault.
FIDO sends a site-bound signature instead of typing the credential secret.
This does not make a compromised host trustworthy: the browser enforces origin
checks, and malware on the host may still misuse sessions after login.

nRF52840 has CryptoCell and Nordic supports a hardware-unique-key configuration:
the immutable bootloader provisions a dedicated root-key partition accessible by
CryptoCell. That requires a deliberate boot chain and partition design; it is not
enabled by this branch. Nordic's documentation explicitly distinguishes encrypted
storage without TrustZone separation. A hash of the public chip identifier is
not a secret encryption key. The older Trusted Storage library is now deprecated;
evaluate the current Secure Storage subsystem when choosing the SDK baseline.

YubiKey's dedicated secure element and memory separation offer a different level
of resistance to firmware compromise and physical extraction. Adding an antenna,
Rust, an encrypted file or a button does not reproduce those protections. An
external secure element is worth evaluating for a production design, including
whether it supports the required signing operations, key capacity and lifecycle.

Sources: [Nordic protected-storage architecture and nRF52840 HUK requirements](https://nrfconnectdocs.nordicsemi.com/ncs/latest/nrf/libraries/security/trusted_storage.html),
[current secure storage guidance](https://nrfconnectdocs.nordicsemi.com/ncs/latest/nrf/security/secure_storage.html),
[Yubico hardware architecture](https://developers.yubico.com/Developer_Program/Guides/YubiKey_Hardware.html).

## Authentication boundary and next milestones

1. **Select the authenticator engine.** Evaluate a pinned OpenSK revision and its
   Zephyr adaptation before writing cryptography or a full CTAP command engine.
   OpenSK is Rust and supports nRF52840 targets, but its development branch is a
   research platform, not automatically a certified production authenticator.
   Preserve license notices and record the revision and supported CTAP subset.
2. **Make the first real USB registration/assertion.** Implement or adapt reviewed
   ES256 operations, hardware entropy, RP binding, credential-handle protection,
   persistent state and physical user presence. Begin with disposable test-server
   accounts; verify signatures independently. Do not substitute a phone-vault
   password, fixed test key, public device ID or BLE pairing PIN for a FIDO key.
3. **Establish the storage and update trust chain.** Choose root-key provisioning,
   signed boot and updates, rollback policy, debug protection, atomic credential
   writes and recovery/reset semantics. Test interrupted writes/updates and loss
   of power. Flashing through the mobile apps must preserve credentials and reject
   untrusted firmware. The separate mobile-updater prototype is not merged here.
4. **Add PIN and discoverable credentials.** A button demonstrates presence, not
   identity. Passwordless flows may also require PIN/user verification. Persist
   retry limits and other security state across reboots; define capacity and
   deliberate credential reset. No phone, mesh or serial command may synthesize
   a physical confirmation. One confirmation belongs to one pending request.
   *Done in the authenticator (CTAP 2.1, 32 passkeys, Reset); the phone can
   verify the user but never confirms presence. Still open: the Zephyr store
   callbacks and the phone (BLE) side.*
5. **Add the XIAO NFC adapter.** Share the authenticator engine, not USB framing.
   Implement APDU conformance, NFC presence policy, field-loss behavior and
   arbitration with USB. Test actual readers and phone OS versions.
6. **Assess the combined product.** Keyboard/mouse and FIDO can enumerate together,
   but BLE, mesh, GPIO, serial and firmware updates widen the trusted code base.
   Review that attack surface before real credentials. Test host interoperability
   and pursue independent review/conformance testing before security claims.

[OpenSK source and development-status guidance](https://github.com/google/OpenSK).
Full YubiKey 5 parity also includes separate protocols such as PIV, OpenPGP and
OATH/OTP; none are part of this milestone.

## Buttons and board layouts

The Raytac board definition here uses P0.18 for `sw0`; upstream Zephyr documents
P1.6 for its MDBT50Q-CX-40 board. Resolve the exact module/revision and wiring
before interpreting a press as user presence. Keep the bootloader-entry gesture
distinct from authentication and the existing runtime disconnect gesture.

The current XIAO board definition has no user-button alias. Its reset button
cannot simply confirm a pending USB authentication if it resets the MCU. Plan a
separate GPIO button for USB or a separately reviewed NFC presence mechanism.

The XIAO lab overlay keeps one CDC interface and limits NVS to end at 0xf4000,
reserving the usual Adafruit UF2 loader and settings region above it. The base
board's storage region extends to the end of flash. This overlay is not a storage
migration for deployed units. Read the installed bootloader version and verify
both boards' real flash maps before flashing; the Raytac map also requires review.

Sources: [Raytac upstream button mapping](https://docs.zephyrproject.org/latest/boards/raytac/mdbt50q_cx_40/doc/index.html#push-buttons),
[Adafruit nRF52840 bootloader linker layout](https://github.com/adafruit/Adafruit_nRF52_Bootloader/blob/master/linker/nrf52840.ld).

## Build and verify

From an activated nRF Connect SDK / west environment, with this checkout as the
current directory:

```sh
rustup target add --toolchain stable thumbv7em-none-eabi
west build -p always -b raytac_mdbt50q_cx_40 -d build-fido-raytac . -- \
  -DBOARD_ROOT="$PWD" -DHIDHOP_FIDO2_LAB=ON
west build -p always -b xiao_nrf52840 -d build-fido-xiao . -- \
  -DBOARD_ROOT="$PWD" -DHIDHOP_FIDO2_LAB=ON
bash scripts/check_fido.sh
```

CMake selects the Rust target to match Zephyr's floating-point ABI. The checked
configuration uses soft-float `thumbv7em-none-eabi`. For a hard-float Zephyr
configuration, also install `thumbv7em-none-eabihf`. Select a rustup toolchain with
`-DHIDHOP_RUST_TOOLCHAIN=...`; `RUSTC` is resolved explicitly to avoid accidentally
using a different compiler on PATH. No external Rust crates are required.

An optional independent CBOR compatibility check uses Yubico's Python library:

```sh
python3 -m venv /tmp/hidhop-fido-check
/tmp/hidhop-fido-check/bin/pip install fido2==2.0.0
FIDO_PYTHON=/tmp/hidhop-fido-check/bin/python bash scripts/check_fido.sh
```

The script runs formatting, Rust transport tests, Clippy, a C-to-Rust ABI test
with maximum-response buffer guards and, when requested, Yubico GetInfo decoding.
It never opens a hardware authenticator. Transport tests cover fragmentation,
timeouts (including clock wrap), invalid channels, contention, reset, malformed
reports, bounded pseudo-random input and rejection of credential operations.

Local validation completed with nRF Connect SDK 2.5.0 / Zephyr 3.4.99-ncs1,
the installed Nordic GCC 12.1 toolchain, and Rust 1.93.1: both board builds,
11 Rust tests, the C ABI test, Clippy, formatting and Yubico decoding passed.
The lab profile uses minimal libc and the device-tree code partition as its link
limit. Existing mesh callback const-qualification warnings and deprecated mesh
debug options remain in this SDK; this is not a warning-free firmware build.
Small compatibility fixes use the SDK's public random header and mesh APIs and
declare the standard C functions used by existing code.

CTAP 2.1 update (same SDK and Rust): 35 authenticator tests, 20 transport
tests, the C ABI test (including phone approval and MakeCredential through
the C boundary) and the python-fido2 interop run pass. The Raytac lab image
is 558,563 bytes of flash (text + data), up from 524,247; the Rust part grew
by about 34 KB.

Bench validation remains outstanding: enumerate every USB interface; verify
keyboard/mouse/consumer behavior; exercise INIT/PING/GetInfo using a real FIDO
client; disconnect/reconnect during fragmented transfers; measure worker stack
use and USB behavior under BLE/mesh load. No hardware has been flashed or tested
by this change. NFC and authentication remain unimplemented.
