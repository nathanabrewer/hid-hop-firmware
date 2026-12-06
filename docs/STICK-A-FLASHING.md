# Flashing Stick A

Written 2026-11-27. A plan: no Stick A has been flashed yet. Companion to
`STICK-A-FIRMWARE-PLAN.md`. Reviewed the same day
(`reviews/stick-a-plans-security-review-2026-11-27.md`); its findings are
folded in and are binding. No command here has been run on a Stick A.

## 1. What arrives

- Ten assembled boards. The nRF52840 module on each is whatever Raytac ships:
  it has **no HID-HOP firmware and no bootloader of ours**. What Raytac
  preloads, if anything, is not verified; the first read (section 4) settles
  it.
- The USB plug cannot load firmware until something that speaks USB has been
  put on the chip. **The first load has to go through the debug pads.**
- The secure element should arrive unconfigured and unlocked (Microchip's
  standard part). That part carries no Microchip certificate, so nothing on
  the chip proves where it came from.
- **Supply chain.** The boards were assembled by a contract manufacturer from
  parts it sourced. A swapped or pre-configured element cannot be ruled out by
  inspection. Bring-up fails any board whose element is not exactly: 608B
  revision, configuration unlocked, data unlocked, default address. The
  ledger records distributor, lot and date code where known. This reduces the
  risk; it does not remove it.

## 2. The debug pads

Six Tag-Connect TC2030-NL pads on the bottom, under the middle of the board.

| Pad | Signal | nRF52840 |
|---|---|---|
| 1 | 3.3 V (the board's rail; sensed by the programmer, not powered from it) | VDD |
| 2 | SWDIO | SWDIO |
| 3 | Reset | P0.18 |
| 4 | SWDCLK | SWDCLK |
| 5 | Ground | GND |
| 6 | SWO | P1.00 |

The "NL" cable has no retaining legs: it is held against the pads by hand, or
with Tag-Connect's clip board. The stick must be powered from USB while it is
programmed (a USB extension lead leaves the bottom reachable).

## 3. Tools

On this Mac today (checked 2026-11-27):

| Tool | Version | Use |
|---|---|---|
| `nrfjprog` | 10.24.2 | program, erase, read over SWD |
| SEGGER J-Link software | 7.94e | driver for the programmer |
| `nrfutil` with `nrf5sdk-tools` | 7.6.0 / 1.0.1 | update packages, signing keys |
| `pyocd`, `openocd` | installed | alternatives to J-Link |
| `west`, `imgtool`, NCS 2.5.0 with MCUboot | installed | builds; MCUboot signing |

Missing:

- **A programmer.** None was connected when last checked (2026-11-17). Either
  a SEGGER J-Link or a Nordic nRF52840 DK, whose "Debug out" socket takes the
  Tag-Connect cable directly.
- **The cable:** Tag-Connect TC2030-CTX-NL (6 pads to a 10-pin Cortex plug).
  Optional: the TC2030 clip board, which holds the cable so both hands are
  free.
- **The nRF5 SDK (17.1)**, only if Nordic's own bootloader is rebuilt for
  this board (section 5). It is not installed.

## 4. First contact, one board at a time

Number the boards 01 to 10 with a marker first.

1. Plug the stick into a USB extension lead. Check 3.3 V on pad 1 with a
   meter on the first board.
2. Hold the cable on the pads and try to read:

   ```sh
   nrfjprog --ids                      # the programmer is seen
   nrfjprog -f nrf52 --deviceversion   # chip and revision
   nrfjprog -f nrf52 --memrd 0x10000060 --n 8      # the chip's unique ID
   nrfjprog -f nrf52 --memrd 0x10001000 --n 0x308  # UICR
   ```

3. Two outcomes:
   - **The reads work.** The chip is revision 2 or older, or Raytac loaded
     something that opened it. Record which. Save what is there:
     `nrfjprog -f nrf52 --readcode --readuicr units/01-factory.hex`
   - **The reads are refused.** This is what a blank revision 3 chip does:
     its protection is on from the factory. Nothing can be saved. Run
     `nrfjprog -f nrf52 --recover`, then repeat the reads.
4. Write the chip ID, revision and the protection word (`0x10001208`) to the
   unit ledger (section 8).

`--recover` erases the whole chip and, on revision 3, writes the "open" value
to the protection word and loads a small helper program. After it, a full
chip erase would close the chip again, so later loads use a sector erase.

**The revision is a gate.** Only revision 3 (build code Fxx) or later can be
closed in a way that holds (`STICK-A-FIRMWARE-PLAN.md` section 7).

## 5. Three stages of loading firmware

**Added 2026-11-30.** A signed build now exists for the bench (built, not
yet seen on a board): MCUboot with one application slot, an ECDSA P-256
signature checked at every start, and a development key. Its bootloader has
no update mode yet; updating over USB is designed but not switched on, and
it cannot refuse an older signed version. Layout, first installation, test
images and limits: `USB-UPDATES.md`. The stages below are unchanged.

### Stage 0: bring-up over the debug pads only

For the first days. The bring-up build is linked to start at address 0 with
no bootloader and written with:

```sh
nrfjprog -f nrf52 --recover        # once per board
nrfjprog -f nrf52 --program build-stick-a-bringup/zephyr/zephyr.hex --sectorerase --verify --reset
```

Every change needs the cable. Good enough for ten boards and a short test.

### Stage 1: updates over USB, for the bench

So firmware can be changed without the cable. Four ways, compared:

| Option | Signed updates | Refuses older versions | Protects itself | Today's web flasher | Work needed |
|---|---|---|---|---|---|
| **Nordic open bootloader, rebuilt for Stick A** | no | no | no | works | install nRF5 SDK 17.1, add a board file, build, load with the MBR. Same layout as today (application at `0x1000`) |
| **Nordic secure bootloader with our key** | if configured (list in stage 2) | if configured | if configured | works, same protocol | as above, plus keys and signed packages. The nRF5 SDK is in maintenance |
| **MCUboot** (in NCS) | yes | optional, by configuration | by flash protection, to be configured | needs a flasher that speaks MCUmgr; open-source Web Serial clients exist (not verified here) | new partition table, signing with `imgtool`, serial recovery over USB. The maintained path |
| **Adafruit UF2** | no | no | no | drag and drop | board file, build |

**Do not load the stock bootloader built for Nordic's PCA10059 dongle.** It
accepts unsigned images. It enters update mode on a pin reset, and Stick A
has reset only on a test pad. Its board file also names P1.09, our button, as
an LED, so nRF5 code built for that board that drives its LEDs would drive a
pin the button shorts to ground.

How the update mode is entered needs settling too: holding the only button
while plugging in is the natural gesture (what the Raytac dongle's own
bootloader does has not been read, so that comparison is unverified). A
button held at power-up means update mode and nothing else
(`STICK-A-FIRMWARE-PLAN.md` section 6a).

### Stage 2: anything that leaves the bench

Required before a stick is handed to anyone, tester or buyer
(`vault-access.md` condition 4, firmware milestone F4). Only on a chip of
revision 3 or later.

What must be true:

1. Only firmware signed with the release key loads. Bench units use a
   different, dev key.
2. Older versions are refused.
3. The bootloader cannot be replaced except by one signed with our key, and
   the application cannot write to the bootloader or its settings.
4. Debug access is closed and stays closed.

With the Nordic secure bootloader these are true **only if** all of this
holds; each line is a setting that can be got wrong:

- a non-debug bootloader build (debug variants skip version checks);
- signed application updates required; downgrade prevention on;
- the version rule understood: it accepts an equal version, so re-sending the
  same version is allowed;
- whether the signature is checked at every boot or only at update, decided
  and written down;
- the settings page generated with the real application and bootloader
  versions, since that page is the baseline;
- on revision 3: the bootloader built with Nordic's MDK 8.45.0 or later with
  protection enabled, and the application built with
  `CONFIG_NRF_APPROTECT_LOCK=y`;
- the protection word written to "enabled" (`0x00`), not merely left erased,
  and read back as not `0x5A`;
- update mode entered by the button only.

Accepted only after each of these attempts is seen to fail: an unsigned
image; an image signed with the wrong key; a dev-signed image on a release
unit; an older signed image; a package flagged debug; a bootloader update
signed with the wrong key; an application writing to the bootloader and
settings pages; a debugger after a power cycle, with the chip's protection
status read rather than assumed. A refused debugger alone is not proof.

**Keys.** The release key is generated on an offline machine or a hardware
token, never with tools on a networked computer. Two sealed copies. A written
plan for a lost key and for a leaked key, before F4. The signing step refuses
any image whose build type is not "release".

**Updates and stored data.** Before anyone is told an update keeps their
logins: fill the stick's storage, update with the largest image, interrupt it
once, and compare storage byte for byte.

**Proposed for the pilot:** the Nordic secure bootloader with our keys,
because the application address, package format and web flasher stay as they
are. MCUboot is the maintained path and the choice if the firmware moves to a
newer NCS first. The review judged the recommendation defensible only with
the list above; it remains a proposal.

## 6. What signing means for the person holding the stick

Closing the device has two edges, and both need stating in the product.

- **A full erase is always possible.** Anyone with the debug pads can run a
  chip recover, which erases the microcontroller completely, keys included,
  and reopens it. So a signed bootloader stops quiet replacement of the
  firmware; it does not stop someone wiping the stick and loading their own.
- **The erase does not touch the secure element.** After a wipe, firmware of
  the attacker's choosing can talk to the element. Two protections in the
  element decide what it gets (`STICK-A-FIRMWARE-PLAN.md` section 4.1):
  - *Forced encrypted output* covers key agreement and derivation. The key
    that decrypts the output was in the flash that the wipe destroyed, so the
    attacker gets nothing usable. This holds without any PIN.
  - *Authorization with an attempt ceiling* covers any slot configured to
    demand it, signing slots included.
  - A **signing slot with neither** signs for whoever holds the stick.
  Neither protection is proven on these chips yet (milestone F2b). **Until
  then, say only that keys in the element cannot be copied by reading the
  microcontroller, not that a thief cannot use them.** A laboratory attack on
  the element itself is outside what either protection covers.
- **Wiping the stick ends its credentials permanently.** The product must
  say so.
- **Open source and locked devices.** The firmware is public. A buyer who
  wants to run their own build can, by erasing the stick: they lose the keys
  in the microcontroller and their build will not be recognised by the phone
  as ours. Whether to offer an official "developer unlock" is the owner's
  decision.

## 7. Secure element provisioning

Separate from loading firmware, and done once per chip.

| Order | Step | Reversible |
|---|---|---|
| 0 | Read serial, revision, configuration, lock state (every board, at bring-up) | yes |
| 1 | Write the reviewed configuration; read it back; show all 128 bytes and a diff against the committed file | yes, until locked |
| 2 | **Lock configuration** | **no** |
| 3 | Write the secrets | per slot rules |
| 4 | **Lock data zone** | **no** |
| 5 | Generate the private keys inside, after the data lock, so a key written from outside cannot pass as one made inside | no |
| 6 | Lock each key slot | no |
| 7 | Have the element sign statements about its slots; read the full configuration back; sign the record | n/a |
| 8 | Record public keys, serial, configuration hash and the date of each lock in the ledger | n/a |

Rules:

- **No Stick A element is locked** until milestone F2b is complete: every open
  question answered and shown on ATECC608B breakouts, and the configuration
  bytes committed, explained and reviewed.
- The bring-up and dev builds contain no lock command. Provisioning is its
  own tool, run on purpose, one board at a time.
- The provisioning firmware is built, hashed and reviewed like a release.
- Secrets that must be written from outside exist, briefly, in the
  microcontroller's RAM and on the I2C lines of the board being provisioned.
  So provisioning is done on a bench with nothing else attached to the bus,
  and never through a computer that holds the secret.
- The element's random numbers are a fixed pattern before the configuration
  lock, and are always mixed with the nRF52840's generator.

## 8. The unit ledger

One row per board, kept in `hid-hop-hardware/stick-a/units/ledger.csv`:

`unit, board, chip_revision, debug_port, factory_image_saved, element_part,
element_config, element_lock_state, element_keys, bootloader, firmware,
signing_key, role, holder, last_seen, bringup_result, notes`

Public values only. No private key or secret is ever written to it, and no
per-device identifier either: the chip ID (which is also the USB serial
number), the secure element's serial number and lot, and the
configuration-zone hash (computed over that serial) are kept by the bench
outside Git, keyed by unit number.

Proposed roles for the ten:

| Units | Role |
|---|---|
| 01-02 | Bench units: debug open, any firmware, element left unlocked |
| 03-04 | First to have the element locked, after F2b |
| 05-06 | First fully closed units (stage 2), for attack attempts |
| 07 | Open review unit: test keys only, marked, never paired with a phone that holds a real vault |
| 08 | Reserved for a compliance test lab |
| 09-10 | Untouched spares |

No real credential or vault goes on any unit that has not passed stage 2.
Roles for boards below chip revision 3 stop at "bench".

## 9. Loading ten boards

A script, `scripts/stick-a-load.sh` (to be written), that for one board:

1. reads the chip ID and revision, and stops if the ID is already recorded
   for a unit with a closed role;
2. saves the factory image if not yet saved;
3. writes the chosen image set (stage 0: application only; stage 1 and 2:
   MBR, bootloader, bootloader settings, application);
4. verifies and resets;
5. waits for the stick to appear on USB and reads its version line;
6. appends the ledger row.

Closing debug access is a separate command with its own confirmation, never
part of the default run. It writes the protection word to "enabled", power
cycles the board, and reads the protection status back.

## 10. Later: updates for people who own one

The web flasher at `hidhop.dftz.org` already speaks Nordic's update protocol
over Web Serial. With the secure bootloader it needs no protocol change: it
serves a signed package and the stick refuses anything else. It should show
the version on the stick, the version offered and what changed, and say that
an update never erases logins or keys (to be proven before it is said).

## 11. To buy or find

| Item | For |
|---|---|
| J-Link or nRF52840 DK | every first load |
| Tag-Connect TC2030-CTX-NL | reaching the pads |
| Tag-Connect clip board (optional) | hands-free loading |
| USB-A extension lead | powering the stick with the bottom exposed |
| Fine marker or labels | numbering the boards |
| ATECC608**B** breakouts, six or more (check the part is B, not A) | milestone F2b and practising provisioning |

## 12. Gates

- No lock command to any Stick A secure element before milestone F2b is done
  and reviewed.
- No unit whose chip is below revision 3 is closed, handed to anyone, or
  accepted by the phone for a vault. If the ten are older, the modules are
  replaced before F4.
- No unit leaves the bench with open debug access, unsigned or dev-signed
  updates, the default Bluetooth PIN, or Nordic's USB vendor ID.
- No real credential or vault on a unit that has not passed stage 2.
- No claim that a thief cannot use the keys in the element until section 6's
  protections are shown on these chips.
