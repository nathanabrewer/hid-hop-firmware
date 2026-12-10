# Secure element: what the firmware does with it today

Written 2026-11-30, revised the same day after the first hardware run and
after the signing path and the provisioning build were added; section 2
updated 2026-12-09 for the signed start. Words used as
in `GOALS.md`: **verified** (seen on real hardware), **built** (written and
tested in software only), **proposed**.

> **State on 2026-11-30, in one paragraph.** Identification (wake, Info, the
> configuration Read, Random) is **verified** on board 01's ATECC608B. The
> signing path of the normal firmware (section 4b) and the separate
> provisioning build (section 4c) are **built and host-tested and have not
> been run on the chip**. The chip itself is still blank: its configuration
> is not written and nothing is locked. Until stage A of
> `secure-element/PROVISIONING-STAGE-A.md` has been run, the normal firmware
> answers "not provisioned" to every challenge, exactly as before.

## 1. The short answer

**No. The firmware does not use the secure element for anything that protects
a secret.** Every key and every secret the firmware holds is in the nRF52840's
internal flash or RAM, exactly as on the Raytac dongle, which has no secure
element at all.

Before the work described in section 4, nothing in the firmware talked to the
chip. The Stick A board definition enabled the I2C bus on the right pins
(`boards/arm/hidhop_stick_a/`, `CONFIG_I2C=y`), and that was all: no source
file under `src/`, `inc/` or `fido/` included an I2C header, named the part,
or made a bus call. This was checked by searching those trees for `i2c`,
`atecc`, `atca`, `twim` and "secure element"; the only hits were the board
files, and comments in `Kconfig` and `src/fido2_usb.c` saying there is no
secure element. NCS 2.5.0 ships no driver for this part either (nothing under
`zephyr/drivers` or `nrf/drivers` names it).

After that work, the firmware can **identify** the chip: wake it, read its
revision and its public configuration, and report them. That is **verified**:
on 2026-11-30 board 01 answered with revision `00 00 60 03`, serial
`01 23 xx xx xx xx xx xx EE`, both zones unlocked (`55 55`), no slot locked
(`FF FF`), configuration SHA-256 `<withheld>`, and the generator in
its test pattern. It moves no secret into the element.

Since then the firmware has also been given the means to **use one key**: to
have the element sign a challenge digest with the key in slot 0 and to return
that key's public half (section 4b). That is built and host-tested, and
cannot do anything on today's chip: it acts only when the element's
configuration is locked with the reviewed rules in slot 0, and this chip is
blank. The key in question protects nothing: every secret in section 2 is
still where the table says.

## 2. Where every secret lives today

All "flash" below is the nRF52840's internal flash. It is not encrypted. The
build does not close the debug port (`CONFIG_NRF_APPROTECT_LOCK` is not set),
so anything in flash can be read by whoever holds the board and a debug probe,
or by any code that runs in the firmware. Signed start: in the signed Stick A
build (`-DHIDHOP_USB_UPDATE=ON`), MCUboot checks a development signature at
every start, seen on board 01. An unsigned image has not yet been seen refused.
"Element" is the ATECC608B.

| Secret | Where it is | What protects it | In the element? |
|---|---|---|---|
| FIDO2 root (32 bytes). Every credential's private key, the credential-ID MAC and the hmac-secret value are derived from it | Settings store (NVS, `storage` partition at `0xe1000`), key `fido/root0`. Copied into RAM in the Rust authenticator at start-up and kept there | Nothing beyond being in flash. Created from the nRF52840's random generator on first boot (`load_keys()` in `src/fido2_usb.c`) | No |
| Other FIDO2 root slots (1 to 7) | Not provisioned by this build; `hidhop_fido_save_root()` would put them at `fido/rootN` in the same store | Same | No |
| FIDO2 PIN record: 16-byte truncated SHA-256 of the PIN, retry counter, policy | Settings store, `fido/s/0000` | Nothing at rest. The retry counter is enforced by firmware only | No |
| Passkey records (up to 32): credential ID, site hash, site name, user ID and names | Settings store, `fido/s/01xx` | Nothing at rest. They hold no private key, but with the root they are everything needed to use each passkey | No |
| Credential private keys | Never stored. Re-derived in RAM from the root for each use | The root's protection, i.e. none | No |
| PIN/UV token, key-agreement key, hmac-secret working values | RAM only, wiped after use | Lost at power-off | No |
| Request-signing session key and its precomputed signature halves | RAM only (`fido/authenticator/src/session.rs`), wiped when the session ends | Lost at power-off; a session needs a button press to open | No |
| Bluetooth bonds: long-term keys and identity keys for paired phones | Settings store (`CONFIG_BT_SETTINGS=y`), under `bt/` | Nothing at rest | No |
| Bluetooth access PIN (default `123456`) | Raw flash, `config` partition at `0xe0000`, **in plain text** with a CRC-32 (`src/config.c`) | Nothing at rest. The lockout timer is in RAM and clears on power-off | No |
| Mesh network key and application key | Only in a mesh bench image, which is never released. **Compiled into the image as constants**, generated at build time from the bench's own key file (`-DHIDHOP_MESH_KEYS`); the mesh stack also persists its state in the settings store. Earlier firmware had them fixed in the source (ASCII `HID-HOP-NETKEY01` / `HID-HOP-APPKEY01`), and the build now refuses those | Nothing in the image. They are no longer in the source; every unit built from one key file shares them | No |
| Mesh per-peer session keys | RAM only, derived from the access PIN and exchanged challenges | Lost at power-off | No |
| Activity (audit) log: 64 records with site hash, result, counters | Settings store, `fido/log/NN`, `fido/logmeta`, `fido/tanch` | Nothing. Records are not signed or chained; firmware that can write flash can rewrite them | No |
| Attestation key | Does not exist. Attestation format is "none"; the AAGUID is the "HID-HOP" model value, the key's own claim (FIDO2.md, AAGUID); signature counter is fixed at 0 | n/a | No |
| Firmware signing key (development) | Its private half is not on the stick: it stays with whoever builds the image. The bootloader (MCUboot, signed build only) holds the public half and checks the image with it at every start | The stick never holds the private half | No |

Random numbers for all of the above come from the nRF52840's generator
(`sys_csrand_get`). The element's generator is not used; see section 4.

## 3. What "using the secure element" would have to mean

None of this is built. Each line points to where the plan defines it; this
document does not redesign any of it.

| Secret | What use of the element would mean | Defined in | Earliest milestone |
|---|---|---|---|
| FIDO2 root | Replaced by derivation secrets held in element slots, output forced encrypted to a key in the microcontroller ("way B"), with every derived key checked before use | `STICK-A-FIRMWARE-PLAN.md` 4.2, 4.3 | F3, after F2b |
| FIDO2 PIN | An authorization slot holding a secret derived from the PIN, with an attempt ceiling the element itself enforces | plan 4.6 (not settled) | F2b decides; F3 |
| Passkey records | Stay in flash. Their protection would come from the derivation secret for user-verified credentials sitting behind the PIN authorization | plan 4.2 | F3 |
| Vault-opening key, device identity key | P-256 private keys generated inside the element, never leaving it, each demanding authorization | plan 4.2, 4.4; `STICK-A-FLASHING.md` 7 | F3, F6 |
| Signature counter | An element counter in place of the fixed 0 | plan 4.4 | F3 / F7 |
| Attestation | A key of our own, provisioned and signed by us (the fitted part carries no Microchip certificate) | plan 4.6 | F7 |
| Bluetooth bonds, access PIN, mesh keys, audit log, session keys | The plan does not move these into the element. The access PIN and mesh are handled by other items (plan 6, 3.3) | plan 3.3, 6 | n/a |

Two limits from the plan that hold even when all of that is built: the element
cannot stop firmware from asking it to use a key (plan 4.1), and a secret that
the microcontroller must hold to read the element's replies stays in flash.

The security review of 2026-11-27 approves work only through milestone F2 and
forbids any Lock command or any write to the element until F2b is complete
(`docs/reviews/stick-a-plans-security-review-2026-11-27.md`, C2). That rule
is about product chips and a product configuration. Board 01 can never be
sold; its chip was set aside as the project's permanent test chip, with its
own configuration (`secure-element/DEV-CONFIG-01.md`) and its own review
(`reviews/dev-config-01-review-2026-11-30.md`, verdict: lock only with the
listed changes, which are applied). The provisioning build of section 4c
serves that one chip and refuses any other.

## 4. What exists now: identification (milestone F2, verified on board 01)

Files: `src/atecc608_proto.c`, `inc/atecc608_proto.h` (protocol logic, no
hardware dependency), `src/atecc608.c`, `inc/atecc608.h` (I2C transport),
`tests/atecc608/proto_test.c`, `scripts/check_atecc.sh`. Built only when
`CONFIG_HIDHOP_SECURE_ELEMENT=y`, which defaults on for `hidhop_stick_a` only.

The identification pass does this, and only this:

- Wakes the element, checks the wake response `04 11 33 43`.
- **Info** (opcode `0x30`): the 4-byte hardware revision. `00 00 60 03` is a
  608B, `00 00 60 02` a 608A.
- **Read** (opcode `0x02`) of the 128-byte **configuration zone**, as four
  32-byte reads. From it: the 9-byte serial number, the address byte, the two
  lock bytes, the per-slot lock bits, and a SHA-256 of the 128 bytes.
- **Random** (opcode `0x1B`), once, solely to see whether the generator is
  still in the fixed test mode it has before the configuration is locked
  (`FF FF 00 00` repeated). The bytes are classified and wiped. They are never
  printed, stored or used.
- Sends the element back to sleep.
- Reports the result on the USB serial console as `{"cmd":"se_info"}` and in
  one log line at start-up. An absent or faulty element is reported; start-up
  continues.
- Reports `sign_slot`: `"0"` if the configuration is locked and slot 0
  carries the reviewed rules (section 4b), otherwise `"none"`. It is read from
  the configuration alone and does not say that a key exists.
- Reports `expected_blank`: true only for a 608B revision with configuration
  unlocked, data unlocked, address byte `c0` and the generator in test mode.
  This is the supply-chain tripwire the review asked for (M8). It catches a
  wrong, swapped or already-configured part. It does not prove the part is
  genuine: every value it checks is public, and anything on the bus could
  give the same answers.

Everything printed is public. The serial number and configuration zone can be
read by anyone with access to the chip's two bus pins.

The normal firmware does **not**:

- store any key or secret in the element, or create or replace a key in it;
- change where any secret in section 2 lives. That table is unchanged;
- write to, configure or lock the element. It cannot: the frame builder
  accepts an enum with six members (section 4b lists them), every opcode and
  mode comes from one table, Read is fixed to the configuration zone, GenKey
  exists in public-key mode only, and there is no function that takes an
  opcode, a mode or raw bytes. The host test drives the builder with every
  possible input and fails unless the commands that come out are exactly
  those six;
- use the element's random output for anything;
- make any statement about the element true for a person holding the stick.
  A stolen Stick A running this firmware gives up exactly what a stolen
  Raytac dongle does.

### 4b. Signing a challenge with slot 0 (built 2026-11-30, not run on the chip)

Three commands were added to the driver, and nothing else:

| Command | Opcode | Mode | Parameters | What it does |
|---|---|---|---|---|
| Nonce | `0x16` | `0x43` only | 32 bytes | Copies the bytes unchanged into the volatile Message Digest Buffer. TempKey is not touched |
| Sign | `0x41` | `0xA0` only | slot from an allow-list that holds slot 0 only | Signs the contents of that buffer with the slot's private key |
| GenKey | `0x40` | `0x00` only | same allow-list | Computes the public key of the stored private key. Creates nothing; mode bit 2 (create a key) cannot be expressed |

So the normal firmware's complete command set is `0x30`, `0x02`, `0x1B`,
`0x16`, `0x41`, `0x40`, each with exactly one parameter shape.
`scripts/check_atecc.sh` enforces it by sweeping every input of the frame
builder (1.9 million requests; nine are honoured) and by structural checks.
Write, Lock, PrivWrite, GenKey in create mode and every other opcode remain
unbuildable in the normal image.

What the firmware does with them (`src/se_service.c`):

- **Which slot.** Slot 0, and only if the configuration zone is locked
  (byte 87 exactly `00`) and slot 0's SlotConfig and KeyConfig are exactly
  the reviewed `0x2081` and `0x0033`. Under any other rules no signature is
  made, whatever the slot holds.
- **What is signed.** Only
  `SHA-256("HID-HOP SE challenge v1" || serial || slot || challenge)`, built
  in the firmware from the serial number the element itself just reported.
  The 32 bytes a caller sends are an input to that hash and never the thing
  signed. There is one call to the driver's signing function in the normal
  firmware, and the host check fails if a second appears.
- **How.** Random (discarded), Nonce, Sign in one wake period, with the
  driver's lock held from before the wake to after the final sleep. Nothing
  is retried inside the sequence; after an ECC fault, a generator health-test
  failure or a transfer error the whole sequence is run again, at most three
  times.
- **How often.** At least one second between signatures; a request that
  comes sooner is answered "busy".
- **A button press** is not required. Whether it should be is an open review
  question; the status value for "declined" and its path exist.
- **Statuses.** Any refusal or fault of the element is reported as `0x05`.
  A slot that is not the reviewed one is `0x02` (not provisioned).

This is a test capability on a test chip. A signature from slot 0 proves that
this chip answered; it does not prove genuine firmware, and until the slot is
locked it does not even prove "the same key as last time"
(`DEV-CONFIG-01.md` section A.2, experiment 1).

### 4c. The provisioning build (built 2026-11-30, not run on the chip)

A **separate image**, built only with `-DHIDHOP_SE_PROVISION=ON`
(`profiles/stick-a-provision.conf`, `CONFIG_HIDHOP_SE_PROVISION`), USB name
"HID-HOP PROVISIONING". It does not start Bluetooth or the mesh and has no
security-key interface. Its code is in `src/se_provision.c`,
`src/se_provision_proto.c` and one guarded section of `src/atecc608.c`; none
of it is compiled into the normal image (checked from the linked image: no
provisioning symbol, string or table is present).

It implements stage A of `secure-element/PROVISIONING-STAGE-A.md` for one
chip, the one its chip file names (`-DHIDHOP_SE_PROV_CHIP`; format in
`secure-element/chip.example.txt`; for board 01, serial
`01 23 xx xx xx xx xx xx EE`): write the reviewed
configuration image, verify it, lock the configuration zone, create the key
in slot 0, read its public key, try a signature. Besides the normal driver's
commands it can send fifteen frames and no others: the thirteen
configuration writes of the image, one Lock of the configuration zone in the
CRC-checked form with that chip's CRC (`<withheld>` for board 01), and GenKey
create for slot 0. It cannot
address bytes 0-15 or 84-87, the data zone, the OTP zone or a slot lock.
Stage B (secrets, the data-zone lock) does not exist in any form.

### Over Bluetooth (built 2026-11-30, not yet seen working)

The same identification is offered to a phone, inside an authenticated
session, by three commands defined in `SECURE-ELEMENT-BLE.md`
(`src/se_service.c`, `src/se_ble_proto.c`):

- `CMD_SE_INFO` runs one identification pass and returns status, flags,
  revision, serial number and the configuration hash: the same public facts
  as `se_info`. The "challenge key" flag is set only if the element also
  returns slot 0's public key when asked.
- `CMD_SE_CHALLENGE` and `CMD_SE_PUBKEY` run the backends of section 4b. On
  today's blank chip both answer "not provisioned". So do the serial
  commands `{"cmd":"se_challenge",...}` and `{"cmd":"se_pubkey",...}`.

The Bluetooth layer has no bus access of its own and builds no element
command. It may call five driver functions (identify, sign a digest, public
key, which slot is the reviewed one, error text), and
`scripts/check_atecc.sh` fails if it calls another.

A pass takes about 0.1 s of bus time and a signature about 0.2 s more, so
requests, including the console's, run on a small work queue of their own,
not on the Bluetooth receive thread or the system work queue, and the answer
is sent to the connection that asked, only while it still holds the session.

### Verification state

| What | State |
|---|---|
| Wake pulse, Info, the four configuration Reads, Random, the `se_info` console line, on board 01's ATECC608B | **Verified 2026-11-30** (values in section 1) |
| CRC, frame bytes, response parsing, status decoding, configuration decoding, console line, the six-command allow-list | Built; host test passes (`bash scripts/check_atecc.sh`) |
| Nonce, Sign and GenKey frames (known-answer frames, cross-checked against an independent Python implementation); their response parsing; the reviewed-slot rule | Built; host test passes |
| Provisioning, for an invented example chip: image equal to the reviewed template with the chip's bytes filled in, its CRC and SHA-256, the generator refusing the example chip in a real build and refusing a chip file whose recorded values do not match, the fifteen frames equal to the review's and no others buildable, the state classifier, every refusal, behaviour when the element refuses or does not answer | Built; host test passes against a **simulated** element |
| Firmware builds: `hidhop_stick_a` normal, `hidhop_stick_a` provisioning, `raytac_mdbt50q_cx_40` (no driver there) | Built |
| Bluetooth request parsing, response frames, status mapping, challenge digest (two known-answer vectors) | Built; host test passes (same script) |
| Signature verification on the host (`scripts/se_verify.py`) | Checked against the RFC 6979 P-256 vector. Never given a signature from the element |
| Nonce, Sign, GenKey, Write or Lock sent to a real ATECC608B; the provisioning image on a board; the `se_pubkey`, `se_challenge` and `se_prov_*` serial commands on a board | **Not verified. Never run** |
| The three commands exchanged with a phone; the answer arriving on the asking connection | **Not verified. Never run** |
| Configuration-zone test vectors in the driver's host test | Synthetic. The provisioning test uses the real factory zone of board 01, reconstructed and matched to its SHA-256 |

Milestone F2 (identification) was seen on a real board on 2026-11-30.

## 5. First hardware run

**Done on board 01 on 2026-11-30**: the `se_info` line came back as described
below, with the values in section 1. The procedure is kept for the next
board. The next hardware step for board 01 is
`secure-element/PROVISIONING-STAGE-A.md`.

Needs a board, a probe and a person; firmware loading is in
`STICK-A-FLASHING.md` (stage 0).

1. `bash scripts/check_atecc.sh` passes.
2. Build and load the `hidhop_stick_a` image.
3. Open the USB serial port (the console answers only once the host asserts
   DTR, and only in device modes that start the console) and send
   `{"cmd":"se_info"}`.

Expected on a blank ATECC608B, one line:

```
{"event":"se_info","present":true,"revision":"00006003","part":"ATECC608B","serial":"0123............ee","i2c_addr":"c0","config_locked":false,"data_locked":false,"lock_config":"55","lock_value":"55","slot_locked":"ffff","config_revnum":"........","config_sha256":"<64 hex digits>","random":"test_pattern","sign_slot":"none","expected_blank":true}
```

- `serial` is unique per chip; most parts of this family start `0123` and end
  `ee`. Record it in the unit ledger with `config_sha256`.
- `config_revnum` is configuration bytes 4 to 7. Microchip says it is not the
  device identity; only `revision` (from Info) is.
- `slot_locked` is expected to be `ffff` on a blank part. The tripwire does
  not check it.
- Run it several times: every field must be identical each time.

In the RTT log at start-up, expect:

```
secure element: present=1 revision=00006003 (ATECC608B) config_locked=0 data_locked=0 expected_blank=1
secure element: random output is the fixed TEST PATTERN (configuration unlocked); it is not randomness and is not used
secure element: no signing slot with the reviewed configuration
```

Also expect, once per wake, an I2C driver line like
`Error 0x0BAE0001 occurred for message 0`. That is the wake pulse: it is a
write to address `0x00`, which nothing acknowledges. It is not a fault.

The real 128 configuration bytes of board 01 are in the provisioning host
test (`tests/atecc608/se_prov_test.c`, `FACTORY`), checked there against the
SHA-256 the chip reported.

### If it does not work

| `se_info` says | Takes | Most likely | How to tell |
|---|---|---|---|
| `"present":false,"error":"i2c transfer timed out"` | about 0.5 s | A bus line is stuck low or has no pull-up (R1, R2), or a short | With the board idle, SDA (P0.26) and SCL (P0.04) must both sit at 3.3 V. The log also shows `Error on I2C line occurred` |
| `"present":false,"error":"no wake response"` | under 0.1 s | The bus works but nothing answers at `0x60`: chip missing, unpowered or rotated; wake pulse too short; SDA and SCL swapped; or the chip answers at another address | Scope SDA during `se_info`. The first event must be SDA low for at least 60 us (about 85 us is expected). If the pulse is there and the read of address `0x60` (byte `C1`) is still not acknowledged, suspect power, orientation or address. A pulse that appears on SCL instead means swapped lines. A chip at another address means it is not blank: stop and record it |
| `"present":false,"wake":"ffffffff","error":"unexpected wake response"` | under 0.1 s | Address acknowledged but no data: the element was awake and out of step. The driver already retries after a sleep, so if this persists something else is acknowledging `0x60` | Logic analyser on the bus; check for an acknowledge with the chip removed |
| `"wake":"<other bytes>"` | | Bit errors: slow edges, weak pull-ups, noise | Scope rise time; compare bytes with `04113343` |
| `"present":true,"error":"wake: element reports self-test failure"` | | The part reports a failed self-test (status `07`) | Power-cycle; if it persists the part is faulty |
| `"present":true,"error":"info: no response to command"` or `"...: bad response crc"` | | Woke, then the exchange failed: timing or signal quality. Each command is tried three times first | Logic analyser: is the command frame `03 07 30 00 00 00 03 5D` acknowledged byte by byte, and how long until address `C1` is acknowledged |
| `"error":"...: element watchdog about to expire"` or `"element restarted mid-exchange"` | | A pass ran past the element's own 0.7 s cut-off | Not expected: a pass takes about 0.1 s. Capture the timing |
| `"revision":"00006002"`, `"part":"ATECC608A"`, `"expected_blank":false` | | The fitted part is a 608A | Record it; the plan requires a 608B |
| `"config_locked":true` or `"data_locked":true` or `"i2c_addr"` not `c0` | | The part is not blank | Stop. Do not use the board; record everything |
| `"random":"not_test_pattern"` with `"config_locked":false` | | The part does not behave as an unlocked ATECC608 | Stop and record |

Clock stretching: the ATECC608A datasheet describes no clock stretching. The
element shows it is busy by not acknowledging its address, and the driver
polls for that. The nRF52840's I2C controller tolerates stretching in any
case. If SCL is seen held low by the element, capture it: that is outside
what the driver was written against.

## 6. What was relied on, and what is not certain

Sources:

- ATECC608A preliminary datasheet (2017), full text:
  <https://news.bit2me.com/wp-content/uploads/2020/08/ATECC608A-chip-ColdCard.pdf>.
  Wake (7.1.1), word addresses (table 7-2), sleep and idle (7.3, 7.4), reading
  (7.5, 7.6), timing (figure 9-2: wake low 60 us minimum, wake high delay
  1.5 ms, watchdog 0.7 / 1.3 / 1.7 s), I/O groups and CRC (10.1), status codes
  (table 10-3), address and zone encoding (10.5), Info (11.8), Random (11.14),
  Read (11.15), configuration zone (table 2-4), locking (2.4).
- ATECC608B summary datasheet DS40002239B (the full 608B datasheet is not
  public): same wake and watchdog figures, plus a 20 ms wake delay when
  power-on self-test is enabled:
  <https://ww1.microchip.com/downloads/aemDocuments/documents/SCBU/ProductDocuments/DataSheets/ATECC608B-CryptoAuthentication-Device-Summary-Data-Sheet-DS40002239B.pdf>.
- Microchip AN2237, "Migrating from the ATECC608A to the ATECC608B": the two
  revision values, that only Info identifies the part, and that a 32-byte
  configuration read takes about 1.2 ms on the 608B:
  <https://ww1.microchip.com/downloads/en/Appnotes/Migrating-from-the-ATECC608A-to-the-ATECC608B-DS40002237A.pdf>.
- Microchip CryptoAuthLib, read as a cross-check and not copied
  (<https://github.com/MicrochipTech/cryptoauthlib>, commit `d0b9a77`):
  opcodes, the CRC routine, the wake method, status decoding, and
  - `lib/calib/calib_execution.c`, `device_execution_time_608_m0` (the table
    for clock divider 0, which this configuration keeps): Info 5, Read 5,
    Random 23, Nonce 20, Sign 115, GenKey 115, Write 45, Lock 35 ms;
  - `lib/calib/calib_command.h`: response sizes (Nonce pass-through and
    Write and Lock answer with a 4-byte status group; Sign and GenKey with
    64 bytes, count `0x43`), mode constants (`NONCE_MODE_PASSTHROUGH` 0x03,
    `NONCE_MODE_TARGET_MSGDIGBUF` 0x40, `SIGN_MODE_EXTERNAL` 0x80,
    `SIGN_MODE_SOURCE_MSGDIGBUF` 0x20, `GENKEY_MODE_PUBLIC` 0x00,
    `GENKEY_MODE_PRIVATE` 0x04, `LOCK_ZONE_CONFIG` 0x00, `LOCK_ZONE_NO_CRC`
    0x80);
  - `lib/calib/calib_sign.c` (`calib_sign`: Random, then Nonce to the Message
    Digest Buffer, then Sign with mode `A0` on a 608), `calib_genkey.c`,
    `calib_nonce.c`.
  No figure differed between these files, the design and the review.
- ATECC608A datasheet again for the new commands: GenKey (11.7), Lock
  (11.10), Nonce (11.12), Sign (11.20), Write (11.23).
- Zephyr `drivers/i2c/i2c_nrfx_twim.c` and nrfx `nrfx_twim.c` as shipped in
  NCS 2.5.0, for how a refused address and a stalled bus are reported.

The Info frame `07 30 00 00 00 03 5D` and the wake response's own checksum
(`33 43` over `04 11`) both come out of the CRC code here and out of a second,
differently written implementation, so the CRC is believed right.

Not certain:

- **Everything beyond identification on the real chip.** Wake, Info, Read and
  Random have been seen working. Nonce, Sign, GenKey, Write and Lock are from
  608A documents, the review and the library, and have never been sent.
- **What the element answers for a slot that holds no key** (GenKey mode
  `00`, Sign). No available document says. The firmware therefore reports
  that case as "element error" (`0x05`), not "not provisioned", and logs the
  element's status byte. The Info command's KeyValid mode would settle it; it
  is not in the reviewed command set.
- **Whether Sign works after the configuration lock and before the data
  lock.** The design says yes; stage A's last step asks the chip.
- **Wake pulse margin.** About 85 us against a 60 us minimum, set by the
  100 kHz bus clock. The build refuses a faster bus. If a board fails to wake,
  measure this first.
- **AN2237 says the last revision byte "may change over time".** A newer 608B
  could report something other than `03`. The tripwire would then say
  `expected_blank:false`, which is the safe direction, and a person decides.
- **Self-test failure response.** CryptoAuthLib matches the literal
  `04 07 C4 40`; the documented CRC of `04 07` is `40 C2`. The driver treats
  any 4-byte wake answer with status `07` as a self-test failure and does not
  depend on which is right.
- **Status `08`** (generator health-test failure) is in CryptoAuthLib but not
  in the 608A datasheet's table. It is decoded.
- **The default value of `slot_locked` and of `config_revnum`** on a blank
  608B are not taken from a document; they are reported, not checked.
- The plan's F2 line says the build "fails loudly" on the test pattern. Here
  the pattern is the expected state of a blank part, so it is reported by name
  and logged as a warning, and nothing is done with the output. Whether a
  harder failure is wanted in the bring-up build is a decision for that build.
