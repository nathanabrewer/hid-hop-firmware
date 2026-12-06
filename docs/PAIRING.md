# Pairing a phone, and the Bluetooth rules

This is how a phone becomes trusted by a HID-HOP stick, what the stick does
with every other Bluetooth device, and how published firmware is kept free of
the bench-only Bluetooth mesh. The code is `src/ble_hid_service.c`, the
button handling is in `src/main.c`.

## Pairing a new phone

1. Open the pairing window:
   - **Raytac dongle, Stick A:** hold the button for 2 seconds and let go.
   - **XIAO nRF52840:** press the reset button **once**. (Twice starts the
     board's UF2 loader instead.) The XIAO has no other button. *Not yet
     verified on hardware.*
   In builds with the security key, a press that goes down while a
   security-key or phone request waits for a press, or within 3 seconds
   after a key slot change stopped waiting (`FIDO2.md`), belongs to that
   request: it opens no window and, held on, forgets nothing.
2. Within 30 seconds, connect from the phone. The stick types a six-digit
   code on the computer it is plugged into; enter that code on the phone.

One phone per window. The first device that asks to pair takes the window;
any other is refused until it closes. The window closes as soon as that one
pairing ends, whether it worked or not, so each attempt needs the button (or
the reset press) again. A pairing still running when the 30 seconds are up is
ended.

If six digits appear on the computer when you did not ask to pair, another
device in range tried to pair during your window. It did not get in: it
would have needed the code. Open the window again and pair your phone.

## Everything else that connects

- Outside the pairing window, a device that is not a paired phone is
  disconnected at once.
- A paired phone has to complete encryption with its stored keys within 10
  seconds of connecting; a new phone has until its window closes. A link that
  has not done so is dropped.
- Every characteristic of the stick's service needs a link encrypted with a
  key made by passkey pairing under LE Secure Connections (security level
  4). Weaker links are dropped.
- Two phones may be connected at once. Replies go to the phone whose command
  they answer; messages the computer relays to the phone go to every paired,
  connected phone that subscribed.
- A line on the USB serial port that stops partway is dropped, with an
  error line to the computer, when the next byte comes more than 250 ms
  later. A line that follows sooner is still joined to it, and the pause is
  timed when the stick reads the bytes, not when they are sent, so a stick
  that was not reading during the pause can still join the two. This guards
  against accidents (a program whose write timed out, or that was stopped),
  not against a hostile program on the computer, which can already write to
  the port.
- Firmware that follows the rule above reports USB device release
  (bcdDevice) **0x1001** or higher; the SDK default would be the Zephyr
  version. The release only goes up, and every higher release keeps every
  rule of the lower ones. Earlier firmware sent relayed lines to whichever
  device connected last, paired or not, and has the same USB IDs, so a
  program on the computer should relay only through a stick that reports
  0x1001 or higher. The value is read from the USB descriptor without
  opening the device (macOS shows it as the device's version, 10.01). The
  serial `info` reply also says `"phone_relay":"authenticated"`. On the
  phone's side, the Bluetooth info response reports protocol version 1.1 or
  higher (earlier firmware: 1.0), so the app can word its screens for the
  stick in hand. These tell firmware versions apart; they are not
  authentication.

## Forgetting phones

- **Raytac dongle, Stick A:** hold the button. At 10 seconds the light
  changes (Stick A: red, flashing fast, or white and red together with
  motion reduced, `STATUS-LIGHT.md`; Raytac: the LED stops blinking and
  stays on). Let go then, and every stored phone is deleted and every link
  dropped. Letting go before the light changes does not forget anything.
- **XIAO** (no button): on the USB serial port, send
  `{"cmd":"forget_phones","confirm":"forget every phone"}` while holding
  the port open. Any program on the computer can send this; it can only
  take trust away, since a new phone still needs a press of the reset button
  and the code typed on the computer. At worst it makes the owner pair again.
- Pair again as above. Each forget is counted on the stick when the stick
  can store the count, and the serial `info` reply reports it
  (`"phones_forgotten"`). The one-time wipe after an update (below) is not
  counted.

## After updating from earlier firmware

Earlier firmware accepted pairing from any device at any time. The first
start of this firmware deletes every phone stored by it, once; if power is
lost or the delete fails partway, the next start deletes them again until it
has finished. The serial `info` reply says how far it got: `"bond_wipe"`
is `"done"`, `"unfinished"` (the stick could not store that it finished, so
it deletes again at every start) or `"not_begun"` (the stick could not store
that it started, so it has deleted nothing and the older bonds are still
there). On each phone, remove the stick in the phone's Bluetooth settings,
then pair again as above.

## Bluetooth mesh is a bench-only build

Anyone who holds a mesh's network and application keys can join it from
radio range and type on the computer of every unit in it; the mesh code
(`src/mesh_hid.c`) has no other protection. Earlier firmware had one pair of
keys fixed in its public source, the same on every unit. So:

- The default build has no mesh. Mesh comes in only with
  `-DHIDHOP_MESH_BENCH=ON` (`profiles/mesh-bench.conf`), and such an image
  names itself "HID-HOP MESH BENCH" over USB and Bluetooth and makes no UF2
  file.
- A mesh bench build takes its keys from a file the bench makes for itself
  and keeps outside the repository, `-DHIDHOP_MESH_KEYS=<file>`
  (`profiles/mesh-bench-keys.example.txt` says how). The build stops
  without one, with a key file inside the source tree or any other Git
  working tree, and with the keys once published in the source. Units built with the same file share a
  mesh. Units still running a mesh image with the published keys should be
  rebuilt with the bench's own keys.
- The build stops if mesh is enabled any other way, or together with the
  FIDO2, signed-update or provisioning builds.
- Without mesh, the mesh serial commands answer "mesh is not in this build".

## Published images

The images the web flasher serves (`docs/firmware/`) are built only by
`scripts/build-release.sh`, from a clean checkout of one commit. It checks
each image with `scripts/check_release_image.py`: the build configuration
(no mesh, FIDO2 laboratory, provisioning, signed update, shells, debug keys
or debug logging; the pairing rules above, with the reset-button trigger on
the XIAO and on no other board), the symbol table (which must be there and
hold the pairing gate), the absence of the mesh keys, the absence of
build-machine paths, the commit stamp, and the UF2 file's block structure.
`build-info.json` lists every served file with its size and SHA-256, and
names every SDK project's commit, the compiler and the build tools (CMake,
Ninja, west, nrfutil, git, dtc, Python), each with its version and SHA-256.

Before any change to `docs/` is merged, run:

```sh
python3 scripts/check_release_image.py --served docs/firmware
```

It fails on any served file that is not listed in `build-info.json`, does
not match it, or does not pass the image checks, and on a missing or empty
folder (a mistyped path must not pass). While the flasher serves no images
at all, add `--allow-empty`.

The release script refuses to build with any outside configuration in the
environment (extra configuration or devicetree files, compiler or linker
flags, extra modules, west configuration files or west's build arguments,
an `APP_VERSION`: the DFU version is set in the script), and from any SDK
but the one `scripts/release-sdk.txt` pins (nRF Connect SDK v2.5.0), with no
changed, new or hidden-changed file in any of its projects. Files git
ignores count too: the SDK may hold only Python bytecode caches, and this
tree only build output folders and the secure element chip files, which
only the provisioning image reads. It needs `ZEPHYR_BASE` and
`ZEPHYR_SDK_INSTALL_DIR` set, runs every build tool with those, `PATH`,
`HOME` and fixed values only, and builds without ccache or any earlier
cache.

These checks and records describe one build; the real control is an
independent rebuild of the same commit with the same SDK and tools that
gives the same bytes. The first images published this way should be
rebuilt like that, and the result compared with `build-info.json`.
