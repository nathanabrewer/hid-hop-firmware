# Secure element over Bluetooth: protocol (draft)

Written 2026-11-30. The contract between the Stick A firmware and the iOS app
for showing the secure element and sending it a challenge. Status of each part
is stated; nothing here is a claim about what has been seen working.

All commands travel on the existing command characteristic, inside an
authenticated session (bonded link, access PIN verified), like every other
command. Multi-byte integers are little-endian. Frames use the existing
header (`type`, `length`).

> **Changed 2026-11-30 while implementing the firmware. Both sides must use
> this version.**
>
> 1. **A successful `CMD_SE_CHALLENGE_RESP` or `CMD_SE_PUBKEY_RESP` is two
>    frames, not one.** The first draft put 64 bytes after `status` and
>    `slot`: a 68-byte frame. The firmware fixes the ATT MTU at 65
>    (`CONFIG_BT_L2CAP_TX_MTU=65` in both the Stick A and the Raytac build), so
>    a notification carries at most 62 bytes and that frame could never be
>    sent. See "Successful answers" below. Answers with any other status are
>    unchanged (one frame: `status`, `slot`).
> 2. `CMD_SE_INFO_RESP` with a status other than OK: all fields are zero
>    **except `challenge_slot`, which is `0xFF`** (the draft said both "zero"
>    and "`0xFF` unless bit4 is set").
> 3. Clarified below: exact request lengths, what a refusal echoes as `slot`,
>    when `0x03` and `0x05` are used, that the answer is asynchronous, and
>    the exact bytes of the "no secure element" reply.

## How the app knows a stick has a secure element

The app sends `CMD_SE_INFO` once a session is up. Firmware without the driver
answers with the existing error reply; the app then treats the dongle as
having no secure element and shows nothing. There is no separate capability
flag to get out of step with the truth.

What "the existing error reply" is, read from the code (`src/main.c`
`ble_command_handler`, `src/protocol.c` `protocol_process_command`): a
`CMD_STATUS` frame, `E0 02 <code> <request type>`, on the response
characteristic. For `CMD_SE_INFO` sent as `E8 00` inside a session that is
`E0 02 01 E8` (`01` = unknown command). The same path exists on the Raytac
build and on firmware from before this protocol, so they answer the same way.
Other codes the app can see in that frame: `03` (no session: verify the PIN
first; this is also what Stick A firmware answers outside a session) and `02`
(the header length did not match the bytes sent). The app should treat
`E0 02 01 E8`, or no `E9` frame within a timeout of a few seconds, as "no
secure element", and should not treat `03` as that.

The answer is asynchronous. The stick reads the element on a thread of its
own (about 0.1 s; about 0.5 s if the bus is faulty) and then notifies the
connection that asked. Other responses can arrive in between. If the session
ends or the phone disconnects before the answer is ready, no answer is sent.

## Commands

| Type | Name | Direction | Payload |
|---|---|---|---|
| `0xE8` | `CMD_SE_INFO` | app to stick | none |
| `0xE9` | `CMD_SE_INFO_RESP` | stick to app | below |
| `0xEA` | `CMD_SE_CHALLENGE` | app to stick | `slot` u8, `challenge` 32 bytes |
| `0xEB` | `CMD_SE_CHALLENGE_RESP` | stick to app | below |
| `0xEC` | `CMD_SE_PUBKEY` | app to stick | `slot` u8 |
| `0xED` | `CMD_SE_PUBKEY_RESP` | stick to app | below |

Request payload lengths are exact: 0, 33 and 1 bytes, with the header's
`length` equal to the bytes that follow. `slot` is 0 to 15. Anything else is
answered with status `0x06` in the matching response frame. One request is
handled at a time: a request that arrives while another is being answered
gets status `0x03` and should be sent again.

### `CMD_SE_INFO_RESP`

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `status` (table below) |
| 1 | 1 | `flags`: bit0 present, bit1 configuration locked, bit2 data zone locked, bit3 matches a blank ATECC608B, bit4 a challenge key is provisioned, bit5 random output is the test pattern |
| 2 | 4 | revision (as returned by Info, e.g. `00 00 60 03`) |
| 6 | 9 | serial number |
| 15 | 32 | SHA-256 of the 128-byte configuration zone |
| 47 | 1 | `challenge_slot` (meaningful only when bit4 is set; otherwise `0xFF`) |

The payload is always 48 bytes (a 50-byte frame). Everything in it is public.
When `status` is not OK the remaining fields are zero, except
`challenge_slot`, which is `0xFF`. Bit3 is the bring-up tripwire of
`SECURE-ELEMENT-STATUS.md` section 4: it says the part looks like the blank
part the board should carry, not that the part is genuine.

### `CMD_SE_CHALLENGE_RESP` and `CMD_SE_PUBKEY_RESP`

Same layout for both; only the frame type differs.

When `status` is not OK: one frame, 2-byte payload.

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `status` (never `0x00` in this form) |
| 1 | 1 | `slot` as sent; `0xFF` if the request was too short to carry one |

#### Successful answers

When `status` is OK: **two frames**, each with a 35-byte payload (37-byte
frame), sent in order, part 0 then part 1.

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `status` = `0x00` |
| 1 | 1 | `slot` |
| 2 | 1 | `part`: `0` or `1` |
| 3 | 32 | part 0: signature `r` (public key `X`); part 1: signature `s` (public key `Y`); big-endian |

The app tells the two forms apart by `status` (equivalently, by payload
length 2 or 35). It joins part 0 and part 1 of the same frame type and slot;
a part 1 with no part 0 before it is discarded, and a part 0 followed by
anything other than its part 1 within a few seconds is a failed request. The
stick sends part 1 only if part 0 was sent. Only one request is in flight at
a time, so parts of different answers do not interleave.

Why two frames: the link's ATT MTU is fixed at 65 by the firmware, so one
notification holds 62 bytes, and 2 (header) + 2 + 64 = 68 does not fit. The
largest frame in this protocol is the 50-byte info response.

### Status values

| Value | Meaning |
|---|---|
| `0x00` | OK |
| `0x01` | no secure element on this board, or it did not answer the wake pulse |
| `0x02` | not provisioned: the element holds no challenge key |
| `0x03` | busy: an earlier secure element request is still being answered, or (challenge only) the previous signature was less than one second ago; retry |
| `0x04` | declined (the required button press did not come) |
| `0x05` | element or bus error: the bus is not ready or a line is stuck, or the element woke and an exchange with it then failed or was refused |
| `0x06` | bad request (length, slot) |

For `CMD_SE_CHALLENGE` and `CMD_SE_PUBKEY` the order of checks is: request
shape (`0x06`), busy (`0x03`), the element (`0x01`, `0x05`), then the key
(`0x02`).

## What is signed

The element never signs bytes chosen freely by the caller. The stick computes

    digest = SHA-256( "HID-HOP SE challenge v1" || serial[9] || slot[1] || challenge[32] )

and the element signs `digest` with the P-256 private key in `slot`. The fixed
prefix keeps a challenge signature from being mistaken for, or replayed as,
any other kind of signature the same key might one day make. The app verifies
with the public key from `CMD_SE_PUBKEY_RESP`, recomputing the digest itself.

The prefix is the 23 ASCII bytes with no terminator; `serial` is bytes 6 to
14 of the info payload; the message is always 65 bytes.

### Test vectors

Both sides must reproduce these. They are checked by the firmware's host test
(`tests/atecc608/se_ble_test.c`) and were computed independently with
Python's `hashlib`. The serial number is made up.

```
serial     0123a1b2c3d4e5f6ee
slot       00
challenge  000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
message    4849442d484f50205345206368616c6c656e67652076310123a1b2c3d4e5f6ee
           00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
digest     97e923497d54faabc60c7ee7bf164618a1594d2c4036c74e12941fb0fa58fca9

serial     0123a1b2c3d4e5f6ee
slot       0f
challenge  ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
digest     04c82bbd4f5e762c7062a96a8a8f743b3f91a9668a3aa60b4dbdab6a54a218c4
```

## Status today

Words as in `GOALS.md`: **built** means written and tested in software only.

**Built and host-tested on 2026-11-30. Not yet seen working over Bluetooth:
no phone has sent these commands to a stick. The signing path has not been
run on a chip, and board 01's chip is still blank, so today every challenge
and public-key request answers `0x02`.** The firmware builds for
`hidhop_stick_a` with the commands in it, and for `raytac_mdbt50q_cx_40`
without them.

- `CMD_SE_INFO`: built on top of the identification pass, which is verified
  on board 01 (2026-11-30). Each request runs one fresh pass (nothing is
  cached). **Bit4 and `challenge_slot` now reflect the element's state:**
  they are set (slot `0x00`) only if the configuration zone is locked, slot
  0 carries the reviewed SlotConfig `0x2081` and KeyConfig `0x0033`, and the
  element returns slot 0's public key when asked during the same request.
  Otherwise bit4 is 0 and `challenge_slot` is `0xFF`. On a provisioned stick
  the answer takes about 0.15 s longer because of that question.
- `CMD_SE_PUBKEY`: built. For slot 0 under the conditions above, the element
  computes the public key from the stored private key (GenKey in public-key
  mode; nothing is created) and the answer is the two-frame form. Any other
  slot, or a stick whose slot 0 does not carry the reviewed rules, answers
  `0x02`.
- `CMD_SE_CHALLENGE`: built. Same slot rule. The stick computes the digest
  above and the element signs it (Nonce to its Message Digest Buffer, then
  Sign) with the key in slot 0. The element is never given the caller's 32
  bytes as the thing to sign.
- **Status `0x03` has a second cause.** Signatures are spaced at least one
  second apart; a challenge that arrives sooner is answered `0x03` and
  should be sent again. This check comes after the element and key checks,
  not before them as the first cause does.
- **Status `0x05` also covers an empty slot, for now.** A stick whose
  configuration is locked with the reviewed rules but whose key has not been
  generated cannot occur with bit4 set (see `CMD_SE_INFO`), but a direct
  `CMD_SE_PUBKEY` or `CMD_SE_CHALLENGE` to slot 0 on such a stick answers
  `0x05`, not `0x02`: what the element returns for an empty slot is not
  documented, and the firmware does not guess. The app should offer the
  challenge only when bit4 is set.
- Which key: slot 0 of the DEV-CONFIG-01 test configuration
  (`secure-element/DEV-CONFIG-01.md`). It is an open signing key on a test
  chip: no authorization, regenerable until the slot is locked. A valid
  signature shows that this chip answered. It does not show genuine firmware.
- Whether a challenge needs a button press is still open. None is required
  today. The status value for a declined press exists so the app need not
  change when the answer is yes.
- The driver's command set is now six fixed commands (Info, Read of the
  configuration zone, Random, Nonce `0x43`, Sign `0xA0` on slot 0, GenKey
  `0x00` on slot 0) and `scripts/check_atecc.sh` enforces exactly that set.
  Nothing in the normal firmware can write to or lock the element or create
  a key. Making the key is done by a separate provisioning image
  (`secure-element/PROVISIONING-STAGE-A.md`).
- Bench forms without a phone, on the USB serial console (built, not yet run
  on a board). No session is involved; the console is a development
  interface:
  `{"cmd":"se_challenge","slot":0,"challenge":"<64 hex digits>"}` answers
  `{"event":"se_challenge","status":0,"slot":0,"meaning":"ok","signature":"<128 hex digits>"}`,
  or on today's chip
  `{"event":"se_challenge","status":2,"slot":0,"meaning":"not provisioned"}`;
  `{"cmd":"se_pubkey","slot":0}` answers
  `{"event":"se_pubkey","status":0,"slot":0,"meaning":"ok","pubkey":"<128 hex digits>"}`.
  `scripts/se_verify.py` checks such a signature on the host.

Files: `inc/se_ble_proto.h`, `src/se_ble_proto.c` (layouts and digest, no
hardware dependency), `inc/se_service.h`, `src/se_service.c` (request
handling, the signing backends and their work queue),
`tests/atecc608/se_ble_test.c`, `scripts/se_verify.py`.
