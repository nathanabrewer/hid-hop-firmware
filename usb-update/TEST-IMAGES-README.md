# Test images for the signed Stick A build

Made by `scripts/make_usb_update_test_images.sh` from a signed build of
version {BASE}. Every file name gives the version inside it. Each image is here
twice: `NN-name.bin` is the image file itself, sent over USB, and
`NN-name.slot.hex` is the same bytes placed at the application slot
(`0x10000`), for the debug probe if update mode itself ever needs bypassing.
`INSPECTION.txt` holds what each file says about itself and whether it
verifies against the development key and against the throwaway key.
`dev-key.pub.pem` and `throwaway-key.pub.pem` are public keys only; the
throwaway private key was deleted when the script finished.

"Expected" below is what the bootloader's source and configuration say it
will do (`docs/USB-UPDATES.md` sections 6 and 7). Record what is actually
seen in the result column of the test matrix there (section 9).

| File | What it is | Expected after it is sent and the stick restarts |
|---|---|---|
| `01-valid-{BASE}` | The normal build, signed with the development key | Starts. The `info` reply says {BASE} |
| `02-valid-newer-{NEWER}` | Same source, version {NEWER}, development key | Starts. The `info` reply says {NEWER} |
| `03-valid-older-{OLDER}` | Same source, version {OLDER}, development key | **Starts.** The bootloader has no version check in single-slot mode: an older image that is correctly signed is accepted. See "Downgrade" in the document |
| `04-wrong-key-{NEWER}` | Correctly formed and signed, but with a key the bootloader does not hold | Refused: the stick comes back in update mode |
| `05-unsigned-raw` | The application as linked, with no image header at all | Refused: back in update mode |
| `06-truncated-{NEWER}` | The first half of `02` | Refused: back in update mode |
| `07-no-signature-{NEWER}` | Proper header and hash, no signature record | Refused: back in update mode |
| `08-tampered-{NEWER}` | `02` with one bit changed in the code | Refused: back in update mode |

"Back in update mode" is what a refusal looks like over USB: the bootloader
finds no image in the slot that passes its signature check, so it stays in
update mode (bright steady white light, USB device "HID-HOP Pro update
mode") and `scripts/usb-update.sh` reports that the image was not accepted.
With the probe attached, its RTT log says why. Send a valid image to recover.

## Sending a test image

Put the stick in update mode: hold its button while plugging it in. Then:

```sh
scripts/usb-update.sh 02-valid-newer-{NEWER}.bin
```

The script prints what the file says about itself and what the stick
reports before the upload, sends it, restarts the stick and says whether it
came back in update mode. After an image that starts, unplug the stick and
plug it in again, so the result is what a person would see, and ask it for
its version (`info` on the serial console).

## Loading a test image with the probe (only if update mode is broken)

Erase the whole slot first. A sector erase only clears the pages the new
file covers, and a short file (the truncated image is the important case)
would otherwise be completed by what the previous image left behind:

```sh
nrfjprog -f nrf52 --erasepage 0x10000-0xEC000
nrfjprog -f nrf52 --program 02-valid-newer-{NEWER}.slot.hex --verify
```

Never load `zephyr/app_moved_test_update.hex` or `zephyr/app_test_update.hex`
from the build directory. The SDK generates them for a two-slot layout that
this build does not have; the first one is addressed from `0x0` and would
overwrite the bootloader.
