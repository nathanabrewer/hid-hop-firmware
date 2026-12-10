# Provisioning stage A: board 01, operator procedure

> **Published copy.** Board 01's secure element serial number is shown as `xx`,
> and the SHA-256 digests of its configuration zone (which are computed over the
> serial) are shown as `<withheld>`. Since 2026-12-10 the same goes for every other
> value computed over a zone that holds the serial: the Lock CRC and the Lock frame that
> carries it, the `crc` the tools report, and the digests after each lock. With the rest
> of the zone published, any one of them narrows the serial down to a search. They are
> kept with the unit's records outside Git (its chip file holds the ones the build
> needs; `docs/secure-element/chip.example.txt` shows the format). The invented example
> chip's values are shown in full. The reviewed image is now
> `dev-config-01.template.hex`, the same 128 bytes with bytes 0-15 left as `xx`; the
> build fills them from the chip file.

Written 2026-11-30. Words as in `GOALS.md`: **verified** (seen on real
hardware), **built** (written and tested in software only).

**Status: built and host-tested. Nothing in this document has been run on the
chip.** Every "expected reply" below comes from the host test, which drives
the same code against a simulated element. The first run on the real chip is
the test of this document as much as of the firmware. Fill in the results
table at the end.

For ONE chip: the ATECC608B on Stick A board 01, serial
`01 23 xx xx xx xx xx xx EE`. The tool refuses any other chip.

Design: `DEV-CONFIG-01.md`. Binding corrections:
`../reviews/dev-config-01-review-2026-11-30.md`. The image:
`dev-config-01.template.hex` with bytes 0-15 from board 01's chip file
(byte 30 = `9F`, Lock CRC `<withheld>`, sent as `<withheld>`). Only the revised image
exists now: the build stops unless the filled image's CRC and SHA-256 equal
the values recorded in the chip file, so the unrevised image's values
(CRC `<withheld>`) cannot be built in.

## What stage A is, and is not

| Step | Command | Changes the chip? | Can be undone? |
|---|---|---|---|
| 1 | `se_prov_status` | no | - |
| 2 | `se_prov_write` | yes: bytes 16-83 and 88-127 of the configuration zone | yes, until step 3: every write can be repeated |
| 3 | `se_prov_lock_config` | **yes: locks the configuration zone** | **never** |
| 4 | `se_prov_genkey` | yes: a new private key in slot 0, replacing any key there | the old key is gone; a new one can be made again |
| 5 | `se_prov_pubkey` | no | - |
| 6 | `se_prov_sign_test` | no | - |

Not in stage A, and not in this firmware in any form: writing secrets to the
data slots, the OTP zone, the data-zone lock, slot locks, the keys in slots
1, 2, 3 and 14. That is stage B, a separate and separately reviewed change.

**What stage A leaves open.** After step 3 and until stage B locks the data
zone, the chip is in the state `DEV-CONFIG-01.md` calls its most exposed:
anything with access to the two bus pins can write any data slot and can
replace the key in slot 0 (GenKey, or PrivWrite with a key of its choosing).
The design asked for the configuration lock and the data lock "in one
sitting"; splitting them into two stages means the board stays in that state
in between. On a bench that is acceptable for a test chip. The key made in
step 4 is therefore a key "made before the data lock": it proves the signing
path and nothing about where the key came from. Stage B makes the keys that
count.

## Before starting

1. `bash scripts/check_atecc.sh` passes on the commit being built.
2. Build both images from the repository root (same environment as any
   Stick A build):

   ```
   west build -p always -b hidhop_stick_a -d build-stick-a-provision . -- -DBOARD_ROOT="$PWD" -DHIDHOP_FIDO2_LAB=ON -DHIDHOP_SE_PROVISION=ON -DHIDHOP_SE_PROV_CHIP=<board 01's chip file> -DWEST_PYTHON=$T/bin/python3
   west build -p always -b hidhop_stick_a -d build-stick-a . -- -DBOARD_ROOT="$PWD" -DHIDHOP_FIDO2_LAB=ON -DWEST_PYTHON=$T/bin/python3
   ```

3. The board owner is present. A second person has this document, board
   01's chip file and the filled image (`python3 -I scripts/gen_se_prov_image.py
   --hex-out board-01-image.hex docs/secure-element/dev-config-01.template.hex
   <chip file> /tmp/se_provision_image.h`) open, to check step 2's read-back
   before step 3.
4. Nothing else is on the bus. No logic analyser is required, but one on SDA
   and SCL costs nothing and records exactly what was sent.
5. Record the unit ledger row for board 01 as it is now.

## Load the provisioning image

```
nrfjprog -f nrf52 --program build-stick-a-provision/zephyr/zephyr.hex --sectorerase --verify --reset
```

The computer now shows a USB device named **HID-HOP PROVISIONING**. This
image does not start Bluetooth or the mesh and has no security-key interface.
It accepts `ping`, `info`, `se_info`, `se_pubkey`, `se_challenge`, `reboot`
and the six `se_prov_*` commands; everything else is refused.

Open the USB serial port with a program that asserts DTR. The console
answers only then, and a `se_prov_*` line that arrives without DTR is
ignored, not run. One command per line; one reply line per command. A reply can be up to
about 830 bytes long. Commands are parsed strictly: a field that is not
expected, a field given twice, or anything after the closing brace is a
refusal, not a guess. Send them exactly as printed here.

The RTT log records every provisioning command and the start of its reply.

Every `se_prov_*` reply has `"ok":true` or `"ok":false`. With `"ok":false` it
has either `"refused":"<reason>"` (the tool decided not to act; nothing was
sent that changes the chip) or the outcome of an exchange with the chip
(`stage`, `sent`, `status`, `error`). **`status` is the chip's own status
byte, unchanged**: `00` success, `01` miscompare, `03` parse error, `05` ECC
fault, `0f` execution error.

## Step 0: identify (changes nothing)

Send `{"cmd":"se_info"}`. Expected, as on 2026-11-30, plus the new field
`"sign_slot":"none"`:

```
"revision":"00006003" "serial":"0123xxxxxxxxxxxxee" "config_locked":false "data_locked":false
"config_sha256":"<withheld>"
"random":"test_pattern" "sign_slot":"none" "expected_blank":true
```

If anything differs from what was read on 2026-11-30, stop.

## Step 1: `{"cmd":"se_prov_status"}` (changes nothing)

Expected on this chip today:

```
{"event":"se_prov_status","ok":true,"serial":"0123xxxxxxxxxxxxee","serial_ok":true,"revision":"00006003","revision_ok":true,"lock_config":"55","lock_value":"55","slot_locked":"ffff","config_sha256":"<withheld>","crc":"<withheld>","state":"blank","target_match":false,"diff_count":50,"diff":"18:00>91,20:83>81,22:87>82,24:8f>84,26:c4>a5,27:8f>20,28:8f>bf,29:8f>44,30:8f>9f,32:9f>8f,33:8f>0f,34:af>8f,35:8f>0f,36:00>0f,37:00>0f,38:00>0f,39:00>4a,40:00>8f,41:00>8f,42:00>8f,43:00>0f,44:00>0f,45:00>0f,46:00>0f,47:00>0f,48:00>85,49:00>20,50:af>0f,69:00>86,73:00>69,74:00>76,90:00>0e,91:00>65,98:33>73,100:33>73,102:1c>f3,103:00>04,104:1c>5c,106:1c>9c,107:00>04,108:1c>7c,110:1c>3c,112:3c>1c,114:3c>1c,116:3c>5c,118:3c>1a,120:3c>30,122:3c>3e,124:3c>73,125:00>10","diff_shown":50}
```

- `diff` lists each byte that differs from the image as
  `offset:on the chip>in the image`, offsets in decimal. At most 50 are
  shown; `diff_count` is the true number.
- `crc` is the CRC-16 of the zone as read, low byte first, the order the Lock
  command carries it. `<withheld>` is the factory zone's.
- The 50 offsets are the ones the review lists (18, 20, 22, 24, 26-30, 32-50,
  69, 73, 74, 90, 91, 98, 100, 102-104, 106-108, 110, 112, 114, 116, 118,
  120, 122, 124, 125).

States:

| `state` | Meaning | Next |
|---|---|---|
| `blank` | the zone hashes to the factory value | step 2 |
| `partial` | unlocked; some writable bytes are not the image's (an interrupted step 2) | step 2 again |
| `written` | equals the image exactly; unlocked | step 3 |
| `config_locked` | byte 87 is `00`. `target_match` says whether every other byte is the image's | `target_match:true`: step 4. `false`: stop |
| `unknown` | anything else: a lock byte that is neither `55` nor `00`, a factory byte (0-15, 84, 85) that is not the image's, the data zone locked under an open configuration | stop |

| Reply | What to do |
|---|---|
| `"refused":"cannot read the element"` with `error` | Bus or chip fault. Nothing was changed. See `SECURE-ELEMENT-STATUS.md` section 5, "If it does not work" |
| `"serial_ok":false` and `"refused":"this tool is bound to serial ..."` | This is not board 01's chip. Stop. The tool will do nothing on it |
| `"revision_ok":false` | The part does not report `00006003`. Status still prints; every other command will refuse. Stop and record |
| `state` not `blank` on the first run | Stop and record the whole line. Do not write |

## Step 2: write the configuration

First the dry run, which is the default. It performs every check and prints
the thirteen frames without sending them:

```
{"cmd":"se_prov_write"}
```

Expected (the frames are the review's thirteen, in hex without spaces):

```
{"event":"se_prov_write","ok":true,"dry_run":true,"state":"blank","target_match":false,"diff_count":50,"sent":0,"frames":["030b12000400c00091008fc5","030b12000500812082207cdd","030b120006008420a5208c05","030b12000700bf449f8fe3fd","0327128008008f0f8f0f0f0f0f4a8f8f8f0f0f0f0f0f85200f8fffffffff00000000fffffffff82b","030b1200100000000000ae8f","030b1200110000860000b288","030b1200120000697600d760","030b1200130000000000628f","030b12001400000000008f0f","030b12001600ffff0e653eac","030b1200170000000000430f","032712801800330073007300f3045c009c047c003c001c001c005c001a0030003e0073101c008096"]}
```

Compare the thirteen frames with the review (section F, with write 4 and
write 5 as corrected there). Then the real thing:

```
{"cmd":"se_prov_write","dry_run":false}
```

Expected:

```
{"event":"se_prov_write","ok":true,"dry_run":false,"sent":13,"writes":"00,00,00,00,00,00,00,00,00,00,00,00,00","state":"written","target_match":true,"diff_count":0,"crc":"<withheld>"}
```

- `writes` has one entry per write sent: the chip's status byte, or `xx` if
  it gave none. The run stops at the first write that does not answer `00`.
- After the writes the tool reads all 128 bytes again. `state`, `diff_count`
  and `crc` describe **what the chip now holds**, not what was sent.
- Bytes 0-15 and 84-87 are never written. No frame can address them (the
  host test proves it for the builder and for the independent frame check).

What it changes: bytes 16-83 and 88-127 take the image's values. Nothing is
locked; the chip is still fully rewritable, and the factory values can be
written back.

| Reply | What to do |
|---|---|
| `"ok":true`, `"state":"written"`, `"crc":"<withheld>"` | Go on |
| `"ok":false` with `writes` shorter than thirteen entries, `"state":"partial"` | A write failed or was not answered. Nothing is locked. Record the line, send the command again; it is repeatable. If the same write fails twice with the same status, stop |
| `"ok":false`, `sent` 13, last entry `xx`, `"state":"written"` | The last answer was lost but the write landed. Run `se_prov_status`; if it says `written`, go on |
| `"refused":"already written: the zone equals the image"` | Nothing to do. Go on |
| `"refused":"configuration zone is locked"` | Step 3 has already happened. Run `se_prov_status` |
| `"refused":"state is unknown"` | Stop. Run `se_prov_status` and record it |
| `"reread_error":...` | The writes went out but the chip could not be read afterwards. Nothing is locked. Run `se_prov_status` |

Then `{"cmd":"se_prov_status"}` again. Expected:

```
"lock_config":"55","lock_value":"55","slot_locked":"ffff",
"config_sha256":"<withheld>",
"crc":"<withheld>","state":"written","target_match":true,"diff_count":0,"diff":"","diff_shown":0
```

**Stop and look.** The second person checks, against the review:
`config_sha256` is `<withheld>`, `crc` is `<withheld>`, `slot_locked` is
`ffff`, `diff_count` is 0. Also send `{"cmd":"se_info"}`: `random` must
still be `test_pattern` (the configuration is not locked).

## Step 3: lock the configuration zone. PERMANENT

What becomes permanent is listed in `DEV-CONFIG-01.md` section C.1: every
SlotConfig and KeyConfig, the bus address, ChipMode, ChipOptions, the counter
start values, the SlotLocked bits as written. After this the chip can never
be blank again.

Dry run first (the default; note there is no `dry_run` field):

```
{"cmd":"se_prov_lock_config","crc":"<withheld>","confirm":"LOCK CONFIG 0123xxxxxxxxxxxxEE FOREVER"}
```

Expected:

```
{"event":"se_prov_lock_config","ok":true,"dry_run":true,"state":"written","target_match":true,"diff_count":0,"crc":"<withheld>","sent":false,"frame":"<withheld>","lock_config":"55","lock_value":"55"}
```

`frame` must be `03 07 17 00 <withheld>`: Lock, mode `00` (configuration
zone, the chip checks the CRC itself), CRC `<withheld>`.

Then, with the board owner's go:

```
{"cmd":"se_prov_lock_config","crc":"<withheld>","confirm":"LOCK CONFIG 0123xxxxxxxxxxxxEE FOREVER","dry_run":false}
```

What the tool does, in this order, holding the element for itself
throughout: reads all 128 bytes; requires them to equal the image exactly;
computes their CRC and requires it to equal the compiled-in `<withheld>` **and**
the `crc` argument; requires the confirm text to match exactly; sends the
one Lock frame, once; reads the zone again.

Expected:

```
{"event":"se_prov_lock_config","ok":true,"dry_run":false,"sent":true,"status":"00","lock_config":"00","lock_value":"55","state":"config_locked","target_match":true,"diff_count":1,"config_sha256":"<withheld>"}
```

(`diff_count` 1 is byte 87 itself. The SHA-256 after the lock was computed
for this document from the image with byte 87 = `00`; the review does not
print it.)

| Reply | Meaning | What to do |
|---|---|---|
| `"ok":true`, `"lock_config":"00"`, `"target_match":true` | Locked, and the locked contents are the image | Record date, time and `config_sha256`. Go on |
| `"refused":"zone does not equal the image: run se_prov_write first"` | The zone read just now is not the image. Nothing sent | `se_prov_status`, find out why, go back to step 2 |
| `"refused":"crc argument does not match the zone as read"` | The `crc` typed is not `<withheld>` | Nothing sent. Correct the command. Do not send any other value "to see" |
| `"refused":"crc of the zone as read is not the reviewed <withheld>"` | Cannot happen while the zone equals the image; if seen, the build is wrong | Stop |
| `"refused":"confirm string does not match"` | Typing | Nothing sent. Correct the command |
| `"refused":"configuration zone is already locked"` | Already done | `se_prov_status` |
| `"ok":false,"sent":true,"status":"0f"` (or another status), no `lock_config` field | **The chip refused the lock.** The tool has done nothing else: no second try, no other form of the command, no other CRC order, not even a read | Record the line. Run `se_prov_status`. If it still says `written` with `crc` `<withheld>`, the chip's own summary differs from ours, or it wants the other byte order (review L3). **Stop here and take it to review.** This tool cannot send the byte-swapped form or the unchecked form (mode `80`), by construction |
| `"ok":false`, no `status`, `"sent":false` or `true`, an `error` such as "command not acknowledged", "no wake response" or "no response to command", followed by `lock_config` | The chip gave no answer: the bus reported a failure, or the frame went out and the answer was lost. `sent:false` is the bus controller's view and does not prove the chip did not take the frame. The tool did **not** send it again; it read the chip, and `lock_config`, `state`, `target_match` say what happened | `"lock_config":"00"` and `"target_match":true`: locked correctly, go on. `"lock_config":"55"`: not locked; start step 3 again from `se_prov_status` |
| `"lock_config":"00"` with `"target_match":false` | Locked, but the contents are not the image. The chip checks the CRC before locking, so this should be impossible | Stop. Record everything |

Then `{"cmd":"se_info"}`: `config_locked` true, `data_locked` false,
`random` **`not_test_pattern`** (the generator leaves its test mode at this
lock), `sign_slot` `"0"`, `expected_blank` false with the reason
"configuration zone is locked". All of that is correct from now on.

## Step 4: make the key in slot 0

```
{"cmd":"se_prov_genkey","slot":0,"confirm":"NEW KEY SLOT 0"}
```

There is no dry run. The frame is `03 07 40 04 00 00 83 87` (GenKey, create,
slot 0), sent once. It replaces whatever key slot 0 holds. Expected:

```
{"event":"se_prov_genkey","ok":true,"slot":0,"data_locked":false,"pubkey":"<128 hex digits: X then Y>"}
```

| Reply | What to do |
|---|---|
| `"ok":true` with `pubkey` | Record the key as "slot 0, made before the data lock" |
| `"refused":"configuration zone is not locked"` | Step 3 first |
| `"refused":"locked configuration is not the reviewed image"` | The tool does not create or use a key under rules that were not reviewed. This includes a chip whose data zone is already locked. Stop |
| `"refused":"only slot 0"`, `"confirm string does not match"` | Typing. Nothing sent |
| `"ok":false,"status":"05"` | ECC fault: the datasheet says the generated key was unacceptable and the command should be run again. Send it again |
| `"ok":false,"status":"0f"` or another status | The chip refused. Record it. Do not repeat blindly |
| `"ok":false,"sent":true,"error":"no response to command"` | The key may or may not have been made. Do **not** send genkey again yet: run step 5 and see whether a public key comes back |

## Step 5: read the public key

```
{"cmd":"se_prov_pubkey","slot":0}
```

GenKey mode `00` (`03 07 40 00 00 00 00 05`): computes the public key from
the stored private key. Changes nothing. Expected: the same 128 digits as
step 4. Run it twice; both answers must be identical. A different key means
slot 0 was regenerated in between.

If no key has been generated, the chip will refuse; **which status byte it
uses for an empty slot is not documented**, so record it (it is expected to
be `0f`).

## Step 6: try a signature

Pick any 32 bytes as the digest, for example
`97e923497d54faabc60c7ee7bf164618a1594d2c4036c74e12941fb0fa58fca9`:

```
{"cmd":"se_prov_sign_test","digest":"97e923497d54faabc60c7ee7bf164618a1594d2c4036c74e12941fb0fa58fca9"}
```

This runs the normal driver's signing sequence in one wake period: Random
(discarded), Nonce mode `43` with the 32 bytes into the Message Digest
Buffer, Sign mode `A0` on slot 0. Expected:

```
{"event":"se_prov_sign_test","ok":true,"slot":0,"data_locked":false,"r":"<64 hex>","s":"<64 hex>"}
```

**This is an experiment with an unknown answer.** The design's table for the
period between the two locks says external Sign works; no source confirms it
for a 608B with the data zone still open. Either result is a finding:

| Reply | Meaning |
|---|---|
| `"ok":true` with `r`, `s` | Sign works before the data lock. Verify it: `python3 scripts/se_verify.py digest <pubkey> <digest> <r> <s>` must print `VERIFIED`. Send the command again: `r`, `s` must differ and verify too |
| `"ok":false,"stage":"sign","status":"0f"` (or another status) | The chip refuses Sign in this state. Record `stage` and `status`. Stage A has still succeeded; the answer goes into stage B's design |
| `"stage":"nonce"` with a status | The chip refused the digest load (mode `43`). Record it; the fallback in the design (TempKey, Nonce `03` and Sign `80`) is not in this firmware and needs a review to add |
| `"attempts":2` or `3` | The sequence was repeated after an ECC fault, a generator health-test failure or a transfer error, as the datasheet prescribes. Not a fault by itself |

This is the only place a digest chosen at the console is signed, and it
exists in the provisioning image only.

## Load the normal image and check it

```
nrfjprog -f nrf52 --program build-stick-a/zephyr/zephyr.hex --sectorerase --verify --reset
```

The device is named "HID-HOP Pro (dev)" again. On the serial console:

1. `{"cmd":"se_info"}`: `config_locked` true, `data_locked` false,
   `config_sha256` `<withheld>`, `random` `not_test_pattern`,
   `sign_slot` `"0"`.
2. `{"cmd":"se_pubkey","slot":0}`: expected
   `{"event":"se_pubkey","status":0,"slot":0,"meaning":"ok","pubkey":"<the key from step 4>"}`.
3. `{"cmd":"se_challenge","slot":0,"challenge":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}`:
   expected
   `{"event":"se_challenge","status":0,"slot":0,"meaning":"ok","signature":"<128 hex: r then s>"}`.
   Verify:

   ```
   python3 scripts/se_verify.py challenge <pubkey> 0123xxxxxxxxxxxxee 0 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f <signature>
   ```

   It prints the digest it rebuilt and `VERIFIED`. The signature covers
   `SHA-256("HID-HOP SE challenge v1" || serial || slot || challenge)`, not
   the 32 bytes sent. Change one digit of the challenge in the verify command
   only: it must print `NOT VERIFIED`.
4. Send the challenge twice within a second: the second answers
   `"status":3` (busy; signatures are spaced at least one second apart).
5. `{"cmd":"se_challenge","slot":1,...}` and `{"cmd":"se_pubkey","slot":1}`:
   `"status":2` (not provisioned). No other slot is ever used.

| Reply from the normal image | Meaning |
|---|---|
| `"status":2` on slot 0 | The firmware does not see a locked configuration with the reviewed rules in slot 0. Compare `se_info` |
| `"status":5` | The chip or the bus failed the operation; this is also what an empty slot gives (see "Not known" below). The RTT log has the stage and the chip's status byte |
| `"status":3` | Busy: another request is running, or the last signature was under a second ago |
| `"status":1` | Nothing answered the wake pulse |

If step 6 showed that Sign is refused before the data lock, `se_challenge`
will answer `"status":5` until stage B; `se_pubkey` should still work.

## Results (fill in)

| # | Step | Date, time | Reply (whole line, or file name) | As expected? | Notes |
|---|---|---|---|---|---|
| 0 | `se_info`, provisioning image | | | | |
| 1 | `se_prov_status` (blank) | | | | |
| 2a | `se_prov_write` dry run | | | | frames compared with the review by: |
| 2b | `se_prov_write` real | | | | |
| 2c | `se_prov_status` (written) | | | | checked by second person: |
| 2d | `se_info` (random still test pattern) | | | | |
| 3a | `se_prov_lock_config` dry run | | | | |
| 3b | `se_prov_lock_config` real | | | | owner's go given by: |
| 3c | `se_prov_status` (config_locked) | | | | `config_sha256`: |
| 3d | `se_info` (random no longer the pattern) | | | | |
| 4 | `se_prov_genkey` | | | | public key: |
| 5 | `se_prov_pubkey`, twice | | | | same key both times? |
| 6a | `se_prov_sign_test` | | | | **does Sign work before the data lock?** |
| 6b | `se_verify.py digest ...` | | | | |
| 6c | `se_prov_pubkey` on a slot never generated (not possible on this chip after step 4; note what step 5 said if it was ever run before step 4) | | | | status byte for an empty slot: |
| 7 | `se_info`, normal image | | | | |
| 8 | `se_pubkey` | | | | equals step 4? |
| 9 | `se_challenge` and `se_verify.py challenge ...` | | | | |
| 10 | second challenge within 1 s | | | | |
| 11 | slot 1 requests | | | | |

Afterwards: unit ledger row 01 (`element_lock_state` "config locked, data
unlocked, slots FFFF", `element_config_hash`, lock date, "DEV-CONFIG-01, test
chip, CRC <withheld>"); the public key beside it, marked "made before the data
lock"; and update `SECURE-ELEMENT-STATUS.md` and `SECURE-ELEMENT-BLE.md`
from "built" to "verified" for exactly the lines that were seen.

## Not known until it is run

- Whether the chip accepts the Lock summary `<withheld>` in that byte order
  (review L3: confirmed by the datasheet's wording and one third-party
  example, not by Microchip code). A refusal changes nothing.
- Whether Sign works between the two locks (step 6).
- What status the chip gives GenKey mode `00` or Sign for a slot that holds
  no key. The normal firmware reports that case as status 5 (element error),
  not 2, until this is known; the Info command's KeyValid mode would answer
  it and is not in the driver's reviewed command set.
- Nonce mode `43`, Sign mode `A0` and GenKey on this part at all: taken from
  the 608A datasheet, the review and CryptoAuthLib; never sent by this
  firmware to a chip.
- Execution times are CryptoAuthLib's for the fastest clock (Write 45, Lock
  35, GenKey 115, Nonce 20, Sign 115 ms); the driver polls 100 to 200 ms
  past them. AN2237 says a Lock takes about 30% longer on a 608B.
