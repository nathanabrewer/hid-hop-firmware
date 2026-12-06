# Stick A: signed firmware and updates over USB

Written 2026-11-30, brought up to date 2026-12-03. Words used as in
`GOALS.md`: **verified** (seen working on a board), **built** (written and
checked in software, not yet seen on hardware), **designed** (not built).
What has been seen on board 01 is marked as such; everything else has not.

## 0. State

| Part | State |
|---|---|
| Bootloader (MCUboot) in front of the application, one application slot | built |
| The bootloader checks an ECDSA P-256 signature at every start and starts nothing else | built |
| Fixed flash layout; stored data above the slot | built |
| Development signing key outside the repository; one source for the version | built |
| Signed boot on board 01 (signed image checked and started at every power-up) | **verified** 2026-11-30 |
| Test images, build check script | built |
| **USB update mode in the bootloader** | **verified** on board 01 on 2026-11-30: entry by the button at plug-in, the bootloader answering over USB, a signed 1.1.1 image sent and started with no debug probe. Section 6 |
| Refusing an image that is unsigned, signed by another key, cut off or altered | built; **not yet run** on a board. Test matrix: section 9 |
| Refusing an older signed version | **not available** in this bootloader mode. Section 7 |
| Host tool for sending an image over USB | built and used on board 01: `scripts/usb-update.sh` (section 8) |

Build:

```sh
west build -p always -b hidhop_stick_a -d build-stick-a-usbdfu . -- \
  -DBOARD_ROOT="$PWD" -DHIDHOP_FIDO2_LAB=ON -DHIDHOP_USB_UPDATE=ON \
  -DHIDHOP_SIGNING_KEY=$HOME/.hidhop-keys/stick-a-dev-ecdsa-p256.pem \
  -DWEST_PYTHON=$T/bin/python3
scripts/check_usb_update.sh            # checks the outputs, no hardware
scripts/make_usb_update_test_images.sh # test images, two more builds
```

Without `-DHIDHOP_USB_UPDATE=ON` the build is the no-bootloader image it was
before, at address 0.

## 1. Layout

1 MB of internal flash, fixed in `usb-update/pm_static_hidhop_stick_a.yml`.

| Address | Size | Partition | Holds |
|---|---|---|---|
| `0x00000`-`0x10000` | 64 KB | `mcuboot` | The bootloader. 23 KB as built today; the space allows for the update mode and a release bootloader |
| `0x10000`-`0xEC000` | 880 KB | `mcuboot_primary` | The one application slot |
| `0x10000`-`0x10200` | 512 B | `mcuboot_pad` | Image header (version, sizes) |
| `0x10200`-`0xEC000` | 879.5 KB | `app` | The application as linked. The signature follows the code |
| `0xEC000`-`0xED000` | 4 KB | `config_partition` | Device configuration record (raw, CRC-checked) |
| `0xED000`-`0x100000` | 76 KB | `settings_storage` | Settings/NVS: Bluetooth bonds, FIDO2 records, activity log. The settings backend uses 12 pages of it (48 KB, to `0xF9000`), as before; the rest is spare |

There is no second slot. The signed application is 569 KB today (mesh,
FIDO2, secure element driver and status light all included), which leaves
311 KB of the slot free.

How the application finds its data: the code asks for partitions by name
(`config_partition` in `src/config.c`, `storage_partition` in the settings
backend). With the Partition Manager those names resolve to the rows above.
Three things make sure of it: build-time assertions in `src/config.c` that
tie each name to its partition and each partition to its address;
`usb-update/app.overlay`, which leaves out the devicetree settings-partition
choice that would otherwise make the settings backend use a devicetree
partition number in a table numbered by the Partition Manager; and
`scripts/check_usb_update.sh`, which reads the built `partitions.yml`,
`pm_config.h` and both map files.

Compared with the no-bootloader layout, the application moves from `0x0` to
`0x10200`, the configuration record from `0xE0000` to `0xEC000`, and settings
from `0xE1000` to `0xED000`. **Stored pairings, the FIDO2 credentials and the
settings do not carry over.** Acceptable on bench units; it is the reason
this layout must not change again once units hold anything that matters.

## 2. What trusts what

1. The bootloader is written once, over the debug pads. It contains the
   **public** half of the signing key and nothing secret.
2. At every start the bootloader computes the SHA-256 of the image in the
   slot and checks the ECDSA P-256 signature over it with that public key
   (`CONFIG_BOOT_VALIDATE_SLOT0=y`: with that option, which the check
   script requires, the single-slot loader runs the check before it fills in
   where to jump). If the check fails it does not start the image. Nothing
   at run time, no button and no command, skips the check, and the
   "validate once and remember" option is off.
3. Before it jumps to the application, the bootloader write-protects its own
   pages (`CONFIG_FPROTECT=y`, the chip's ACL) until the next reset, so the
   application cannot rewrite the bootloader or the public key.
4. The application contains no update code: no MCUmgr, no DFU class, no
   shell. It does contain the flash driver, and the slot is not
   write-protected while it runs, so a fault in the application could
   damage the image in the slot. The result would be an image that fails
   the check at the next start, not different code running.

So the only firmware that runs is firmware signed with the key whose public
half is in the bootloader, as long as the bootloader itself is intact. What
that does not cover is in section 10.

## 3. Keys

- **Development key:** `~/.hidhop-keys/stick-a-dev-ecdsa-p256.pem`
  (directory mode 700, file mode 600), generated with `imgtool keygen` on this
  computer. It signs bench builds only. SHA-256 of its public key (DER),
  which is also the key-hash record in every image it signs:
  `cca6bd98...94cbbc86`.
- The build takes the key from `-DHIDHOP_SIGNING_KEY=` or the
  `HIDHOP_SIGNING_KEY` environment variable. It stops with a message if
  neither is given, if the file is missing, or if the file is inside the
  source tree. `.gitignore` also ignores `*.pem`.
- The build refuses to produce a bootloader by any route other than
  `-DHIDHOP_USB_UPDATE=ON`, and refuses a command line that replaces or
  overrides the bootloader's configuration (`mcuboot_CONF_FILE`,
  `mcuboot_CONFIG_*`). It does not itself recognise the SDK's public sample
  keys if one is named as the signing key; `scripts/check_usb_update.sh`
  does, by comparing the key inside the built bootloader with each of them.
- A bootloader built with the development key accepts anything signed with
  it, and that key was made on a networked computer. **A unit with a
  development-key bootloader never leaves the bench.**
- **There is no release key.** It is generated offline or on a hardware
  token in a separate, written procedure (review finding H7). A release
  bootloader is a second bootloader build that differs in: the public key it
  embeds (release only, never both); its USB identity; no RTT log; and it is
  only put on revision 3 chips, with debug access closed. The signing step
  for release must also refuse an image whose build type is not "release";
  that check does not exist yet.
- MCUboot holds one key and cannot revoke it. A lost release key ends
  updates; a leaked one cannot be withdrawn from units already made.

## 4. Version

One source: `usb-update/IMAGE_VERSION` (`major.minor.revision`), or
`-DHIDHOP_IMAGE_VERSION=` for a one-off build. It becomes the version in the
signed image header (`CONFIG_MCUBOOT_IMGTOOL_SIGN_VERSION`) and the
`version` field of the serial `info`/`version` reply. The Bluetooth info
response carries the protocol version only (1.1 from the pairing-gate
firmware on, `docs/PAIRING.md`), not this image version.

To inspect an image file:

```sh
scripts/usb_update_image_info.py build-stick-a-usbdfu/zephyr/app_update.bin
$T/bin/python3 ~/ncs/bootloader/mcuboot/scripts/imgtool.py verify \
  -k ~/.hidhop-keys/stick-a-dev-ecdsa-p256.pem build-stick-a-usbdfu/zephyr/app_update.bin
```

(The imgtool in this SDK has `verify` but no `dumpinfo`; the first script
prints the header and records instead.)

## 5. First installation, over the debug pads

Files, from `build-stick-a-usbdfu/zephyr/`:

- **`merged.hex`**: bootloader and signed application together. This is the
  file for a first installation.
- `app_signed.hex`: the signed application alone, at the slot. For replacing
  the application later without touching the bootloader.
- `app_update.bin`: the signed application as a plain file; what an update
  over USB would send.
- **Do not load `app_moved_test_update.hex` or `app_test_update.hex`.** The
  SDK produces them for a two-slot layout. With one slot the first is
  addressed from `0x0` and would overwrite the bootloader.

```sh
# Once, when moving a board from the no-bootloader layout: clear the old
# configuration page and the old and new storage areas.
nrfjprog -f nrf52 --erasepage 0xE0000-0x100000

nrfjprog -f nrf52 --program build-stick-a-usbdfu/zephyr/merged.hex --sectorerase --verify --reset
```

- `--sectorerase` erases only the pages the file covers: the first 24 KB
  (the bootloader as built) and the slot up to the end of the image. The
  rest of the bootloader partition (`0x6000`-`0x10000`) keeps bytes of the
  old application; they are never executed, but a read-back of the whole
  partition will not equal the bootloader file beyond its length. It also
  leaves the old
  configuration page at `0xE0000` and the old settings at `0xE1000`-`0xED000`
  in place. The old settings area ends where the new one begins, so the new
  one is probably blank already, but the new configuration page (`0xEC000`)
  was the last page of the old settings area and may hold old data. The
  firmware would reject it by its checksum; the one-time erase above makes
  the start clean instead of relying on that.
- Do not use `--recover` or `--chiperase` unless everything on the chip is
  meant to go: they also erase the UICR.
- After this, pairings and FIDO2 credentials start fresh on that unit.

Debug access stays open. These ten boards carry nRF52840 revision 2 (build
code AAD0), where it cannot be closed in a way that holds, and bench units
need the probe. Nothing here writes `UICR.APPROTECT`.

## 6. USB update mode

> **Enabled 2026-11-30.** The lines below are now in
> `child_image/mcuboot.conf`, and the mode has been seen working on board 01:
> button entry, the bootloader answering over USB, a signed 1.1.1 image sent
> and started. Send images with `scripts/usb-update.sh` (which uses
> `scripts/usb_update_send.py`); general-purpose SMP clients do not work,
> because this SDK's bootloader rejects the extra fields they put in an
> upload request. The refusal cases in the test matrix have not yet been run
> on the board. Text further down that says "has not been run" or "would do"
> predates this note.


The intended update mode is MCUboot's serial recovery over the chip's own
USB (CDC ACM). It is not in the bootloader as built. Turning it on is these
lines in `child_image/mcuboot.conf`, plus `CONFIG_PM_PARTITION_SIZE_MCUBOOT`
staying at `0x10000`:

```
CONFIG_MCUBOOT_SERIAL=y
CONFIG_BOOT_SERIAL_CDC_ACM=y
CONFIG_BOOT_SERIAL_ENTRANCE_GPIO=y
CONFIG_BOOT_SERIAL_DETECT_DELAY=500
CONFIG_BOOT_SERIAL_NO_APPLICATION=y
CONFIG_BOOT_SERIAL_WAIT_FOR_DFU=n
CONFIG_BOOT_SERIAL_PIN_RESET=n
CONFIG_BOOT_MGMT_ECHO=n
CONFIG_ENABLE_MGMT_PERUSER=n
CONFIG_BOOT_USB_DFU_NO=y
CONFIG_MCUBOOT_INDICATION_LED=y
CONFIG_USB_DEVICE_STACK=y
CONFIG_USB_DEVICE_MANUFACTURER="HID-HOP"
CONFIG_USB_DEVICE_PRODUCT="HID-HOP Pro update mode"
CONFIG_USB_DEVICE_REMOTE_WAKEUP=n
CONFIG_UART_LINE_CTRL=y
CONFIG_MULTITHREADING=y
```

`child_image/mcuboot.overlay` already names the button (`mcuboot-button0`,
P1.09) and the white LED (`mcuboot-led0`, P0.06). `scripts/check_usb_update.sh`
already knows both states: with the lines absent it reports "no update mode";
with them present it requires exactly this shape (USB serial, button entry
with a hold time, no entry by timeout, reset pin or request from the
application, no extra commands, no DFU class, the product string).

What follows is read from the MCUboot source in `~/ncs/bootloader/mcuboot`
(`boot/zephyr/main.c`, `boot/zephyr/single_loader.c`,
`boot/boot_serial/src/boot_serial.c`). It is what that configuration would
do. It has not been run.

**Entering.** Two ways only. The button held when power is applied: the pin
is read once at start and, if pressed, must still read pressed 500 ms later.
On a normal plug-in the first read is "released" and the firmware starts at
once; there is no waiting period. Or automatically when the slot holds no
valid image. On Nordic chips MCUboot honours the button only after a
power-on or pin reset, not after a software reset, so the reset that follows
an upload starts the new firmware even if a finger is still on the button.
The application has no way to request update mode. (An application that
destroyed its own image would end up there at the next power-up, by the
"no valid image" rule.)

**Light.** MCUboot's indication support drives one LED: the white LED, on
steadily at full brightness. The application never shows that (its steady
white is dim, and its bright white either blinks or, with motion reduced,
is lit together with red; see `STATUS-LIGHT.md`). The status light settings
do not reach this light: it is on in update mode whatever they say. Lighting both LEDs would need a
small addition to the bootloader and was not made.

**USB identity.** Product string "HID-HOP Pro update mode", manufacturer
"HID-HOP". Vendor and product ID are the SDK's defaults (`0x2FE3:0x0100`,
the Zephyr project's). **Open item:** IDs of our own before anything leaves
the bench.

**Commands.** Image list (read), image upload, reset. Nothing else:
image-state writes answer "not supported", echo gets no answer, and storage
erase and the vendor command group are compiled out.

**Where an upload can go.** Only the application slot. The upload handler
opens the flash area for "slot 0 of image N", and in single-slot mode that is
the application slot for every N; choosing another image or slot
(`MCUBOOT_SERIAL_DIRECT_IMAGE_UPLOAD`) cannot be enabled in single-slot mode.
Writes go through that flash area, which bounds them to `0x10000`-`0xEC000`,
and a stated length larger than the slot is refused. The bootloader, the
configuration record and the settings are not reachable.

**When the check happens.** Not during the upload. The bytes are written as
they arrive; the signature is checked at the next start, like every start.
So an image that will be refused still replaces what was in the slot.

| Sent | In the slot afterwards | At the next power-up |
|---|---|---|
| Correctly signed, newer | The new image | Starts |
| Correctly signed, **older** | The older image | **Starts.** Nothing compares versions (section 7) |
| Signed with another key | That image | Refused; update mode (no valid image) |
| No signature, or no image header | Those bytes | Refused; update mode |
| Truncated upload | Start of the new image, then erased pages or old bytes | Refused; update mode |
| Unplugged mid-upload | The same | Refused; update mode |

In every row the old application is gone from the first block onwards: the
slot is erased page by page as data arrives, starting with the page that
holds the old header. That is the cost of one slot: an interrupted or
refused update leaves a stick that does nothing but wait in update mode
until a good image is sent. It is recoverable, with no probe needed, but the
stick is not usable in between. At no point does unchecked code run: the
only jump to the slot comes after the check has passed.

## 7. Downgrade: older signed versions are accepted

Stated plainly because the earlier plan required the opposite: **in this
bootloader mode, an older image signed with our key is accepted**, both by
the bootloader as built and by the USB update mode of section 6.

- MCUboot's version check (`CONFIG_MCUBOOT_DOWNGRADE_PREVENTION`) lives in
  the two-slot loader, where it compares the incoming image with the running
  one. The single-slot build compiles a different loader
  (`single_loader.c`), which has no such comparison.
- The serial upload handler reads no version and erases the old image as it
  goes, so there is nothing left to compare with.
- The hardware counter variant (`CONFIG_MCUBOOT_HARDWARE_DOWNGRADE_PREVENTION`)
  is offered by this SDK for the nRF5340 and nRF91 only, and its counter is
  advanced by the two-slot loader.

What that means: someone holding the stick who also has an old, genuinely
signed image with a known flaw could put it back. They cannot run anything
we did not sign.

The smallest sound fix, **proposed and not built, and needing review before
it is**: a version floor kept by the bootloader. One flash page of its own
between the bootloader and the slot, inside the range the bootloader already
write-protects before starting the application; a counter in it that only
moves up (bits cleared one at a time, so no erase and no window in which
power loss loses it); the image carries its number in a signed record
(imgtool's security counter); the bootloader refuses an image below the
floor and raises the floor after an image at or above it has passed the
signature check. MCUboot has the comparing code (inside the image check the
single-slot loader also runs, under `CONFIG_MCUBOOT_HW_DOWNGRADE_PREVENTION`),
but it needs a counter store supplied to it, and the storing and raising
would be ours. To settle first: how many times one flash word of this chip
may be written between erases, which limits how such a counter is encoded. On these revision 2 boards the open debug port can erase the floor like
everything else, so it only becomes meaningful on closed units.

## 8. Sending an image from a Mac

`scripts/usb-update.sh <image.bin>` sends a signed image to a stick in update
mode, and `scripts/usb-update.sh --list` shows what the stick reports. It
finds the stick by its exact USB product string ("HID-HOP Pro update
mode"), never by a port number, so it cannot talk to another serial device.
It prints what the image file says about itself, the stick's image list
before the upload, sends the file, restarts the stick and says whether the
stick came back in update mode (the image was not accepted) or left it.

The protocol work is in `scripts/usb_update_send.py` (serial framing, image
list, upload, reset). It needs `pyserial` and `cbor2`; the first run puts
them in a private virtual environment (default `/tmp/hidhop-smp`), never
system-wide. General-purpose SMP clients (`mcumgr`, `smpmgr`) do not work
with this bootloader: it rejects the extra fields they put in an upload
request.

The web flasher speaks Nordic's DFU protocol over Web Serial, which this
bootloader does not. Updating a HID-HOP Pro from the web page would need the
same three commands over Web Serial and the signed `app_update.bin` instead
of a DFU package. Not built.

## 9. Test matrix

Over USB, with the stick in update mode, using the images that
`scripts/make_usb_update_test_images.sh` writes to
`<build>/usb-update-test-images/`. Their names say the version inside:
`BASE` is the version of the build they were made from, `NEWER` one patch
above it and `OLDER` one patch below; the README beside them says how to
send each one. After every image that starts, unplug and replug, so the
result is what a person would see.

| # | Test | Expected | Result |
|---|---|---|---|
| 1 | Entry: hold the button while plugging in | Update mode: bright steady white, USB device "HID-HOP Pro update mode" | Seen 2026-11-30 (board 01) |
| 2 | No entry: a normal plug-in; a brief brush of the button at plug-in; a software reset with the button held | The application starts | |
| 3 | Time from plug-in to the first start-up blink | Longer than without the bootloader by the signature check (expected well under a second; measure) | |
| 4 | `01-valid-BASE` | Starts; `info` says BASE; USB name "HID-HOP Pro (dev)"; keyboard, FIDO2, Bluetooth pairing work as before | |
| 5 | `02-valid-newer-NEWER` | Starts; `info` says NEWER | |
| 6 | A pairing and a FIDO2 credential made under BASE still work under NEWER | Yes: the slot is replaced, the storage above it is not touched | |
| 7 | `03-valid-older-OLDER` | **Starts** (section 7) | |
| 8 | `04-wrong-key-NEWER` | Refused: back in update mode | |
| 9 | `05-unsigned-raw` | Refused: back in update mode | |
| 10 | `06-truncated-NEWER` | Refused: back in update mode | |
| 11 | `07-no-signature-NEWER` | Refused: back in update mode | |
| 12 | `08-tampered-NEWER` | Refused: back in update mode | |
| 13 | Unplug half way through sending `02` | Back in update mode at the next plug-in; sending `02` again works | |
| 14 | A valid image again after each refusal | Starts | |
| 15 | With the application running, read back the bootloader (the length of `mcuboot/zephyr/zephyr.bin`, from `0x0`) and compare with that file; try to write and erase a bootloader page from the application, and a full erase through the flash controller | Unchanged; the attempts fail | |
| 16 | Storage survives: fill settings, send the largest image, compare `0xEC000`-`0x100000` byte for byte (review finding M9) | Identical | |

Still to add: a stated length larger than the slot, and an upload naming
another image number (both need a modified sender; the source says both are
refused).

## 10. What is not protected

- **The debug port is open** on these boards. Anyone with a probe can read
  the flash, including the keys held in it, and write anything, including a
  different bootloader. Signed boot stops quiet replacement of the firmware
  by other routes; it does not protect a revision 2 unit from someone with a
  probe.
- **The key is a development key**, made on a networked computer.
- **Older signed firmware is accepted** (section 7).
- **No automatic return to a previous version.** There is one slot. With
  the bootloader as built, a refused image leaves a stick that does not
  start until a probe writes a good one. With the update mode, it would wait
  in update mode instead.
- **The bootloader cannot be updated** except with the probe, and its key
  cannot be revoked.
- **No hardening against fault injection** in the bootloader
  (`CONFIG_BOOT_FIH_PROFILE_OFF`), and none would hold on a revision 2 chip.
- With the update mode: **anyone holding the stick can enter it** by holding
  the button while plugging in. They can then erase the application (the
  stick stops working until a good image is sent) and install any image
  signed with our key, including an older one. They cannot install anything
  else, and the stored pairings and credentials are not reachable from
  update mode.

## 11. What a release needs

- The release key, generated offline, with its custody, loss and leak plan
  written first; a release bootloader that embeds only that key.
- A signing step that refuses any image not built as "release".
- A decision on the version floor of section 7, reviewed, before any unit
  that matters is made: the layout would gain a page, and the layout cannot
  change afterwards without a probe.
- USB vendor and product IDs of our own, for the application and for the
  update mode.
- Revision 3 chips, with debug access closed and shown closed.
- The stage 2 list in `STICK-A-FLASHING.md`, each line shown by a failed
  attempt.
