# DEV-CONFIG-01: development configuration for the secure element on board 01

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

> **Revised 2026-11-30 after independent review**
> (`../reviews/dev-config-01-review-2026-11-30.md`, verdict: lock only with
> these changes). The image to lock is `dev-config-01.template.hex` (bytes 0-15 from the chip file), which differs
> from the tables below in one byte: **byte 30 is `9F`, not `90`** (slot 5
> ReadKey = 15, so a CheckMac on slot 4 no longer copies slot 5's secret into
> TempKey; experiment 4c is given up). The Lock(config) CRC for the revised
> image is **<withheld>, wire order `<withheld>`**; `<withheld>` below is for the unrevised
> image. Three independent computations agree on both values. The review also
> corrects the procedure: write 5 in step 2 is printed with four surplus
> bytes; slot 9 must be confirmed by CheckMac before the data lock; slots 11
> and 13 should start with half-byte `A`; and mode `81` is the approved
> fallback for the data-zone lock if the CRC form is refused. Where this note
> and the text below differ, this note and the review govern.

Written 2026-11-30. Status: **proposed, not written to any chip, not reviewed.**

This is the configuration for ONE chip: the ATECC608B on Stick A board 01
(serial `01 23 xx xx xx xx xx xx EE`). That board can never be sold, so its
element becomes the project's permanent test chip. This is **not** the product
configuration. Several settings here are deliberately weaker than a product
would use, so that a weakness can be shown and then closed.

Locking is permanent. Nothing in this document has been run on hardware.
Every claim about chip behaviour comes from a document or from Microchip's
library, and section G lists what could not be confirmed.

The same bytes are in `dev-config-01.template.hex` next to this file, with bytes 0-15 left for the chip file to fill (`scripts/gen_se_prov_image.py`).

## Sources

| Tag | What | Where |
|---|---|---|
| DS-A | ATECC608A datasheet, 2017 preliminary, complete text. Section and table numbers below refer to it | <https://news.bit2me.com/wp-content/uploads/2020/08/ATECC608A-chip-ColdCard.pdf> |
| DS-B | ATECC608B summary datasheet DS40002239B (the full 608B datasheet is not public) | <https://ww1.microchip.com/downloads/aemDocuments/documents/SCBU/ProductDocuments/DataSheets/ATECC608B-CryptoAuthentication-Device-Summary-Data-Sheet-DS40002239B.pdf> |
| AN | AN2237 / DS40002237A, "Migrating from the ATECC608A to the ATECC608B" | <https://ww1.microchip.com/downloads/en/Appnotes/Migrating-from-the-ATECC608A-to-the-ATECC608B-DS40002237A.pdf> |
| TFLX | ATECC608A-TFLXTLS datasheet DS40002138A. Public, and it prints Microchip's own reference configuration byte by byte | <https://ww1.microchip.com/downloads/en/DeviceDoc/ATECC608A-TFLXTLS-CryptoAuthentication-Data-Sheet-DS40002138A.pdf> |
| CAL | Microchip CryptoAuthLib, commit `d0b9a77` (2026-11-05) | <https://github.com/MicrochipTech/cryptoauthlib> |
| MBED | ARM's ATECC608A example (not Microchip; used for one point only, the byte order of the lock CRC) | <https://github.com/ARMmbed/mbed-os-example-atecc608a/blob/master/atecc608a/atecc608a_utils.c> |

CryptoAuthLib files used:

| File | Used for |
|---|---|
| `lib/calib/calib_device.h` | `atecc608_config_t` (offsets), every bit mask for SlotConfig, KeyConfig, ChipOptions, SecureBoot, UseLock, VolatileKeyPermission |
| `lib/calib/calib_command.h` | opcodes, mode constants, ChipMode masks, `COUNTER_MAX_VALUE`, `LOCK_ZONE_*` |
| `lib/calib/calib_execution.c` | `device_execution_time_608_m0` (the waits) |
| `lib/calib/calib_write.c` | `calib_write_config_zone`, `calib_write_bytes_zone` (which words are written how), `calib_write_enc`, `calib_write_config_counter` (counter byte encoding) |
| `lib/calib/calib_lock.c`, `calib_sign.c`, `calib_genkey.c`, `calib_nonce.c`, `calib_ecdh.c`, `calib_kdf.c`, `calib_checkmac.c`, `calib_counter.c`, `calib_gendig.c`, `calib_info.c` | command parameters |
| `lib/host/atca_host.c` | `atcah_check_mac`, `atcah_gen_dig`, `atcah_write_auth_mac`, `atcah_io_decrypt`, `atcah_sign_internal_msg`, `atcah_encode_counter_match` (the exact hashes) |
| `test/api_calib/test_calib_config.c` | `test_ecc608_configdata`, the configuration Microchip's own tests write to real parts |
| `test/api_atcab/atca_tests_counter.c`, `atca_tests_aes.c`, `atca_tests_kdf.c`, `atca_tests_sign.c` | counter-match, persistent-latch, KDF and internal-sign flows as actually run |

Not obtained: the full ATECC608B datasheet (NDA), the ATECC608B-TFLXTLS
datasheet (the download returned a web page, not the PDF), the Trust Platform
Design Suite repositories, and Microchip's application note on ECDH/KDF.
AN says: "The ATECC608B does not introduce any new configuration bits ... All
commands and command modes are still supported." That sentence is what lets
the 608A tables be used for a 608B.

Where documents disagree with the library, this document follows the library,
because the library is what runs on real 608B parts. Each case is marked
**[differs]**.

## The chip as it is today

The blank zone was hashed on 2026-11-30:
`<withheld>`.

That hash is reproduced exactly by these 128 bytes, so they are the chip's
contents and nothing in bytes 0 to 15 is a guess:

```
01 23 xx xx 00 00 60 03 xx xx xx xx EE 61 55 00
C0 00 00 00 83 20 87 20 8F 20 C4 8F 8F 8F 8F 8F
9F 8F AF 8F 00 00 00 00 00 00 00 00 00 00 00 00
00 00 AF 8F FF FF FF FF 00 00 00 00 FF FF FF FF
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 55 55 FF FF 00 00 00 00 00 00
33 00 33 00 33 00 1C 00 1C 00 1C 00 1C 00 1C 00
3C 00 3C 00 3C 00 3C 00 3C 00 3C 00 3C 00 1C 00
```

How it was found: the serial and revision were known, the rest was taken from
the widely seen blank-608 layout, and bytes 13 and 14 were searched (65,536
tries) until the SHA-256 matched. A SHA-256 match cannot happen by accident.

What it tells us:

| Byte | Value | Meaning |
|---|---|---|
| 4-7 | `00 00 60 03` | RevNum |
| 13 | `61` | AES_Enable, bit 0 = 1: **AES is enabled in this part** |
| 14 | `55` | I2C_Enable, bit 0 = 1: I2C mode |
| 15 | `00` | reserved |
| 52-59, 60-67 | `FF FF FF FF 00 00 00 00` each | both counters at zero |
| 84, 85 | `00 00` | UserExtra, UserExtraAdd never written |
| 86, 87 | `55 55` | both zones unlocked |
| 88-89 | `FF FF` | no slot locked |

---

## A. Slot plan

### A.1 Summary

| Slot | Size | Holds | SlotConfig (hex, as a 16-bit value) | KeyConfig | In short |
|---|---|---|---|---|---|
| 0 | 36 | P-256 private | `2081` | `0033` | Open signing key. External Sign only. No authorization. Regenerable until slot-locked |
| 1 | 36 | P-256 private | `2082` | `0073` | Attestation key. Internal Sign only. Cannot sign a digest the caller chooses |
| 2 | 36 | P-256 private | `2084` | `0073` | Open key-agreement key. ECDH only |
| 3 | 36 | P-256 private | `20A5` | `04F3` | Gated key. Sign and ECDH. Needs authorization by slot 4. Counts against Counter0 |
| 4 | 36 | 32-byte secret | `44BF` | `005C` | Authorization secret (stands in for the PIN-derived value). Counts against Counter0. Cannot be used by MAC. Changed only by a write encrypted under its current value |
| 5 | 36 | 32-byte secret | `8F90` | `049C` | Gated derivation secret ("way B", user-verified). Needs authorization by slot 4. Never writable after the data lock |
| 6 | 36 | 32-byte secret | `0F8F` | `007C` | IO protection key. Also the key that enables slot 14. Writable in clear until slot-locked |
| 7 | 36 | 32-byte secret | `0F8F` | `003C` | Open derivation secret ("way B", touch-only). Writable in clear until slot-locked |
| 8 | 416 | data | `0F0F` | `001C` | General data and certificates. Clear read, clear write, never lockable |
| 9 | 72 | 8 bytes used | `4A0F` | `001C` | Attempt ceiling for Counter0 (counter-match value). Clear read. Written only encrypted under slot 10 |
| 10 | 72 | 32-byte secret | `8F8F` | `005C` | Ceiling key. The only way to move the ceiling. Fixed at the data lock |
| 11 | 72 | AES keys | `0F8F` | `001A` | Up to four AES-128 keys. Secret, clear write. ECDH and KDF may store results here |
| 12 | 72 | P-256 public | `0F0F` | `0030` | Public key slot for experiments. Clear read and write, lockable |
| 13 | 72 | data | `0F0F` | `003E` | **Deliberate hole.** Clear read, and KDF/ECDH may write into it. Shows what "forced encrypted" does not cover. Closed by slot-locking it |
| 14 | 72 | P-256 private | `2085` | `1073` | Host-bound key. Sign and ECDH, but only while the persistent latch is set, which needs proof of the IO key |
| 15 | 72 | nothing | `8F0F` | `001C` | Control. Never written, never used, cannot be written after the data lock. Clear read |

Rules used for every slot, with the source:

- A slot that is not a private key has ReadKey = `F`, never `0`. DS-A table 2-5:
  "Do not use zero as a default. Do not set this field to zero unless the
  CheckMac copy operation is explicitly desired." Slot 5 is the one deliberate
  exception (experiment 4c).
- A private key slot uses the four ReadKey bits as permissions (DS-A table 2-5:
  bit 0 external signatures, bit 1 internal signatures, bit 2 ECDH, bit 3
  write the ECDH result into slot N|1). Bit 3 is never set here.
- No key both signs caller-chosen digests and signs internal statements. If it
  did, the external Sign could forge any "internal" statement.
- Private keys have SlotConfig bit 13 set (GenKey may create a key after the
  data lock, DS-A table 2-9) and bit 14 clear (PrivWrite forbidden after the
  data lock, DS-A table 2-10).
- Where it can, a slot reuses a pattern Microchip uses. Exact matches in the
  TrustFLEX configuration (TFLX section 2.2.4): slot 6 `0F8F/007C`, slot 10
  `8F8F/005C`, slot 11 `0F8F/001A`, slot 12 `0F0F/0030`, slot 15 `8F0F/001C`.
  Exact match in CAL's test configuration: slot 7 `0F8F/003C`. Near matches:
  slots 0, 1, 2 and 14 are TFLX's `2085/0073` with different ReadKey
  permission bits (and, for 14, the latch bit TFLX uses in `1053`); slot 8 is
  TFLX's `0F0F/003C` without Lockable; slot 13 is the same with PubInfo set.
- Four slots have **no Microchip precedent** and rest on the bit tables
  alone: slot 3 (`20A5/04F3`, authorization plus limited use), slot 4
  (`44BF/005C`), slot 5 (`8F90/049C`) and slot 9 (`4A0F`). They are the
  subject of G3, G4, G6 and G8.

### A.2 Experiments

Opcode and mode values are in sections D and E. "Auth" below always means the
sequence in experiment 4.

**1. Plain external Sign (the first demo). Slot 0.**

Sequence: `Random` (discard), `Nonce` pass-through of the 32-byte digest into
the Message Digest Buffer, `Sign` external on slot 0. Public key: `GenKey`
mode `00` on slot 0. Full detail in section E.

Decisions:

- *Lockable: yes* (KeyConfig bit 5). It costs nothing and lets the key be
  frozen later with one command.
- *GenKey stays re-runnable: yes* (SlotConfig bit 13), until the slot is
  locked. On a test chip this is useful: the key can be rotated, and the
  "regenerate destroys the key" risk in review M5 can be shown.
- What that means for an attacker: anyone who can reach the two bus pins can
  replace the key with a new random one (they cannot choose its value and
  cannot read it), and anyone can also send the slot lock. So until the slot
  is locked, a signature from slot 0 says only "this chip signed", never "the
  same key as last time". **That is acceptable only on a test chip.** A
  product key slot must be locked straight after it is generated.
- Among the private keys, only this slot has ReqRandom = 0, so an attestation of slot 0 can be made
  with a fixed nonce (the simplest case for experiment 7).

**2. ECDH, clear and forced encrypted (review H6, H2). Slots 2, 6, 13.**

This is the one place where the brief cannot be met as written, and the
reason is itself the answer to a question:

- Output protection is **not per slot.** It is one field for the whole chip:
  ChipOptions bits 8-9 for ECDH and bits 10-11 for KDF (DS-A 2.2.8). `00`:
  the caller chooses with a mode bit. `01`: always encrypted, "the state of
  the encryption bit in the mode parameter will be ignored". `10`: the result
  may not leave at all.
- So one chip cannot have both a clear ECDH output and a forced-encrypted
  one. With `00`, hostile firmware simply asks for clear output and H6 cannot
  be shown. With `01`, clear output on the bus does not exist.
- **Chosen: `01` for both ECDH and KDF**, because H6 and review questions 5
  and 6 need the forced setting, and no project question needs clear output.
  Nothing is lost for testing: we know the IO key on this chip, so every
  result can be decrypted and compared with a software calculation.
- "Clear" is still explored, in the ways that matter: the three routes by
  which a result might escape encryption (below).
- The IO protection feature itself is also global (ChipOptions bit 1). When
  it is on, it affects only: ECDH output, KDF output, the optional MAC on
  Verify, and SecureBoot. It does not affect Sign, GenKey, Random, Counter,
  CheckMac or any input (review M5). Turning it on has no effect on slots 0,
  1 or 3's signing.

Sequences:

| Test | Commands | Expected |
|---|---|---|
| 2a. Works | `ECDH` mode `0C`, key 2, host public key. Decrypt: pad = SHA-256(IO key, first 16 bytes of the returned nonce); secret = ciphertext XOR pad (CAL `atcah_io_decrypt`) | 64 bytes back (32 ciphertext, 32 nonce). Decrypted value equals the host's own ECDH with slot 2's public key |
| 2b. Forced | The same command with mode `0C` ("clear if permitted") and with `0E` | Both come back encrypted. A clear answer here means ChipOptions is not doing what DS-A says |
| 2c. H6 | The same, by firmware that does not hold the IO key | Ciphertext only. This is the claim "a wiped microcontroller gets nothing" |
| 2d. H6 negative control | While slot 6 is not yet locked: write a new IO key in clear, repeat 2a | The attacker can now decrypt. Shows the IO key slot must be locked. Then restore the key |
| 2e. H2 | Flip one bit of the ciphertext on the way back | The decrypted secret differs by exactly that bit and nothing reports it |
| 2f. Escape by TempKey | `ECDH` mode `08` (result to TempKey), then `KDF` from TempKey to the output | Encrypted, because KDF is forced too. (With KDF left at `00` this would leak a function of the secret) |
| 2g. Escape by slot | `GenKey` into TempKey, `ECDH` mode `05` into slot 13, `Read` slot 13 | Unknown. If it works, a result can be read in clear whenever a readable, writable slot exists |
| 2h. M4 construction | `ECDH` mode `08` with slot 2 and a fixed public point, then `KDF` HKDF from TempKey with the credential input, output encrypted | A derivation root that nobody ever saw |

**3. KDF from a secret slot ("way B"). Slots 7, 5, 4, 6, 13.**

| Test | Commands | Expected |
|---|---|---|
| 3a. HKDF, encrypted | `KDF` mode `56`, KeyID `0007`, details `02 00 00 LL`, message | 32 bytes encrypted plus nonce. Decrypted value equals HMAC-SHA256(slot 7 secret, message). TFLX 5.3.4.3: "always computes a single iteration of HMACSHA256" |
| 3b. HKDF, clear asked | The same with mode `52` | Encrypted anyway, or an error. Not clear |
| 3c. PRF | `KDF` mode `16`, details `01 00 00 LL` | As 3a with the TLS 1.2 PRF |
| 3d. Clear output, the documented escape | `KDF` mode `52`, details `03 00 00 LL`, message starting with the two bytes `69 76` ("iv") | **Clear** output. This is the special IV function of DS-A 2.2.7, left enabled on purpose (KdfIvLoc = `00`). It is the positive control for 3e |
| 3e. The escape is narrow | The same with a message that does not start with `69 76` | Not clear |
| 3f. PRF second-half leak | `KDF` PRF into TempKey with details `01 03 00 LL` | TFLX table 5-100: "Second 32 remaining bytes go to the output buffer, never encrypted". 32 bytes of key material in clear despite the forced setting |
| 3g. Escape by slot | `KDF` mode `4A`, KeyID `0D07` (from slot 7 into slot 13), then `Read` slot 13 | Unknown. If it works, the forced setting is defeated by the existence of slot 13. Then slot-lock slot 13 and show it stops |
| 3h. Other clear oracles on a derivation secret (review M5) | `MAC` on slot 7; `SHA` in HMAC mode with slot 7; the same on slot 5 (NoMac set, authorization required) | Slot 7: works, and that is the hole. Slot 5: must fail |

Plain output is therefore available only through 3d. That is by design.

**4. Authorization before use (review H3). Slots 3, 4, 5.**

The authorization sequence (CAL `atca_tests_aes.c` runs exactly this on real
parts, against the IO key; the same form is used here against slot 4):

1. `Nonce` random, mode `00`, 20 bytes of host input. Returns 32 random bytes.
   TempKey = SHA-256(RandOut, NumIn, `16`, `00`, `00`).
2. `CheckMac` mode `01`, KeyID `0004`, data = 32 ignored bytes, 32-byte
   response, 13 bytes OtherData. Response = SHA-256(slot 4 secret, TempKey,
   OtherData[0:4], 8 zero bytes, OtherData[4:7], `EE`, OtherData[7:11],
   `01 23`, OtherData[11:13]). Returns `00` for a match, `01` for a mismatch.
3. Optionally `Info` mode `02`: byte 1 bit 2 is AuthValid, bits 3-6 the key.
4. The gated command, in the same wake period. One success allows one use
   (DS-A 2.2.11: cleared "when any command is executed that uses a key
   requiring prior authorization", and on sleep).

**[differs]** DS-A says in 2.2.11 that CheckMac must have "mode:1 set to one"
and in 11.2 "mode[1] set to zero". The library uses mode `01` (bit 1 clear).
Follow the library.

| Test | Commands | Expected if the chip gates the command |
|---|---|---|
| 4a. Sign | `Sign` on slot 3 with no auth; then auth and Sign | Fails; then works |
| 4a. ECDH | `ECDH` on slot 3 with no auth; then auth and ECDH | Fails; then works. DS-A's list of gated commands omits ECDH. **This is the open question** |
| 4a. KDF | `KDF` from slot 5 with no auth; then auth and KDF | Fails; then works. KDF is also missing from the list |
| 4a. GenKey | `GenKey` mode `00` and mode `04` on slot 3 with no auth | Both fail (DS-A 11.7) |
| 4a. GenDig, MAC | `GenDig` and `MAC` on slot 5 with no auth | Both fail |
| 4b. One use only | Auth, Sign on slot 3, Sign again | Second Sign fails |
| 4b. Sleep | Auth, sleep, wake, Sign | Fails (review M5: the driver's sleep handling is part of the security) |
| 4b. Replay | Replay a recorded Nonce/CheckMac exchange | Fails, because slot 4 has ReqRandom |
| 4c. Password releases a secret | After a successful `CheckMac` mode `01` on slot 4, the chip copies slot 5 into TempKey (DS-A 4.4.6; slot 5 has ReadKey = 0). Then `KDF` from TempKey | Works only after a correct CheckMac. This is Microchip's own "password" pattern and a second route to a PIN-gated derivation |
| 4d. Offline guessing | Record one good exchange from the bus. Try PINs on a computer | Works if slot 4 is derived from the PIN alone. Must fail in practice once a microcontroller secret is mixed in (review H3 item 4) |

Slot 3 has both ReqAuth and LimitedUse. They can still be told apart: the
result code shows whether authorization was demanded, and reading Counter0
before and after shows whether the use was counted. Slot 5 has ReqAuth only.
Slot 4 has LimitedUse only, and can itself be used as a KDF source to test
"does KDF count uses" without any authorization in the way.

**5. Attempt ceiling (review H3, question 3). Slots 4, 9, 10, Counter0.**

How it is built:

- Slot 4 is LimitedUse. DS-A 4.4.5: "any use of the key will cause the
  counter to increment automatically prior to the operation". So every
  CheckMac on slot 4, right or wrong, should add one to Counter0.
- CountMatch (byte 18 = `91`) makes slot 9 hold the ceiling. CAL's
  `counter_match` test shows the behaviour on real parts: when Counter0 equals
  the ceiling, the next use returns an execution error and the counter does
  not move.
- The ceiling is a 32-bit little-endian number, a multiple of 32, written
  twice: bytes 0-3 and 4-7 of slot 9 (CAL `atcah_encode_counter_match`;
  DS-A 2.2.3: "The least significant 5 bits ... is ignored").
- Slot 9 can be written only encrypted and with a MAC under slot 10
  (WriteConfig = `0100`, WriteKey = 10). DS-A 2.2.3 allows this: "The
  CounterMatchKey slot must not have the IsSecret bit set. It is still fine
  to require both encryption and MACs on the write command for this slot."
- At provisioning the ceiling is set to 2,097,120 (`E0 FF 1F 00`, the highest
  legal value, the one CAL's test restores). The ceiling is therefore
  **off** until an experiment lowers it.

| Test | Commands | Expected |
|---|---|---|
| 5a. Counting | `Counter` read 0; CheckMac on slot 4 (wrong); read; CheckMac (right); read | +1 each time |
| 5b. Ceiling | Encrypted write of slot 9 = next multiple of 32 above the count. Use slot 4 until the counter reaches it. Then a **correct** CheckMac | Fails with an execution error. Counter does not move |
| 5c. No raise without the key | Clear `Write` to slot 9. Encrypted write with a wrong key | Both fail |
| 5d. Raise with the key | Encrypted write of slot 9 under slot 10, higher value | Works. Slot 4 works again |
| 5e. What else counts | `GenDig` on slot 4, `KDF` from slot 4, gated Sign/ECDH on slot 3, each with a counter read | Tells us which commands honour LimitedUse |
| 5f. Ceiling below the count | Set the ceiling below the current count | Unknown. Do this last |

What this mechanism can and cannot do. This is the main finding to confirm:

1. **There is no "N wrong tries, reset on success".** The counter only goes
   up. A correct PIN costs a count too.
2. **Granularity is 32.** A thief gets between 32 and 63 tries, not 8, unless
   the firmware keeps the ceiling exactly at the next multiple of 32, in which
   case the honest user has between 1 and 32 tries after each unlock.
3. **The ceiling cannot be "raised by the PIN" without a way round the PIN.**
   To raise it by PIN, the write key of slot 9 would have to be the
   PIN-derived secret. If that secret is LimitedUse, the `GenDig` needed for
   the write is refused at the ceiling, so at the ceiling even the right PIN
   cannot raise it: the slot is dead for ever. If it is not LimitedUse, it is
   an unlimited PIN-guessing oracle. So a working design must raise the
   ceiling *before* it is reached (after each good PIN), and needs a separate
   high-entropy recovery key or accepts permanent lock-out. Test 5e says which
   branch is real.
4. This chip uses a separate, ungated, high-entropy ceiling key (slot 10) so
   that **no experiment can lock the chip out by design.** Reaching the
   ceiling is always recoverable with slot 10.
5. Life is 2,097,151 counts in total, ever, shared by every LimitedUse slot.

Counter limits. Maximum 2,097,151 (CAL `COUNTER_MAX_VALUE`). At the maximum an
increment returns an error and the value stays readable (DS-A 11.3). If
Counter0 ever reached its true maximum, slots 3 and 4 would stop for ever, and
slot 5 with them. So: never run Counter0 to its maximum. Find out what
"maximum" does on Counter1 (experiment 6). Never lose the slot 10 key.

**6. Signature counter. Counter1.**

`Counter` mode `01`, KeyID `0001` increments and returns the new value;
mode `00` reads. Nothing is attached to Counter1 (DS-A 11.3: "CounterMatch is
not supported for Counter[1]"). Tests: monotonic over power loss during an
increment (DS-A: "may increment by a value of more than one"); time per
increment; what happens at 2,097,151. Reaching the maximum takes about two
million increments (roughly 12 to 15 hours at the library's 25 ms) and ends
the counter's useful life, so it is the last test done on it.

**7. What an attestation covers (review H1). Slots 1 and any other.**

Needs the data zone locked (DS-A 11.20: before that "internal signatures will
always generate an error").

Sequence: `Nonce` (random for slots with ReqRandom; pass-through to TempKey is
allowed for slot 0); `GenKey` mode `08` on the slot to be attested (returns
its public key and puts a digest in TempKey); `Sign` mode `00` or `40` (`40`
includes the whole serial number) on slot 1. The signed 55 bytes are in
DS-A 11.20 and CAL `atcah_sign_internal_msg`: the digest, the Sign opcode,
mode and key, the attested slot's SlotConfig and KeyConfig, the TempKey flags,
the serial number, the attested slot's SlotLocked bit.

| Test | Shows |
|---|---|
| 7a. Attest slot 0, verify with slot 1's public key | The flow works; what a verifier must rebuild |
| 7b. Attest slot 3, 5 or 14 | The statement names ReqAuth, AuthKey, LimitedUse, PersistentDisable of that slot. It does **not** name ChipOptions, the configuration of slot 4, slot 9 or the counter-match byte |
| 7c. Attest a slot before and after it is slot-locked | The SlotLocked byte changes. Before the lock the statement is worth little: the key can still be replaced |
| 7d. Try to forge | Slot 1 cannot sign a caller's digest (Sign external on slot 1 must fail). Slot 0 can sign anything, including a made-up 55-byte statement: that is why the attestation key must be internal-only |
| 7e. Widen the cover | `Nonce`, `GenDig` zone `00` over configuration blocks 0 to 3, `GenDig` zone `04` over a counter, then `GenKey` mode `08`, then Sign. The digest then depends on the whole configuration zone. Whether Sign accepts this chain is unknown |
| 7f. Made inside or written? | Not testable by any command: an attestation of a key written with PrivWrite before the data lock is byte-for-byte the same as one for a key made inside. Only the provisioning record tells them apart. Optional demonstration in D, step 6 |

**8. Data slots. Slots 8, 12, 13, 15.**

- Slot 8: 416 bytes, 13 blocks, clear read and write, 4-byte and 32-byte
  access, not lockable, so it cannot be frozen by accident.
- Slot 12: P-256 public key slot (72 bytes: 4 pad, X, 4 pad, Y; DS-A 5.1.1),
  usable by `Verify` in stored mode. Lockable, to test freezing a key.
- Slot 13: see experiments 2g and 3g. Until it is used for those it is a plain
  72-byte data slot.
- Slot 15: the control. It is not written before the data lock and cannot be
  written after it. It shows for ever what an untouched slot reads as.
- Only two general 72-byte slots stay freely writable (12 and 13). Slots 9,
  10, 11 and 14 are taken by experiments 5, 9 and 10. That is the price of
  those experiments.

**9. AES. Slot 11.**

The part has AES (byte 13 bit 0 = 1), so it costs no configuration risk. It
costs one slot, and ChipOptions bit 2 to allow the AES mode of KDF.

- `AES` (opcode `51`) does one 16-byte block, ECB, with a key at slot 11
  (four 16-byte keys in the first 64 bytes; mode bits 6-7 choose one). GCM is
  built by the host from ECB and the chip's field-multiply helper.
- Worth having for: link encryption with integrity (which the IO protection
  XOR does not give, review H2), using a key that ECDH or KDF stored in slot
  11 and that never crossed the bus. Sequence: `ECDH` or `KDF` with target
  slot 11, then `AES` with key 11.
- Not worth more than one slot: every block is a bus round trip of 27 ms
  maximum, the microcontroller has its own AES, and a key written in clear
  has crossed the bus.

**10. Binding a signing key to the microcontroller (review H6 item 2). Slots
14 and 6.** Added because H6 says forced encryption "does not cover signing".

The chip has a second mechanism for that (DS-A 2.2.5). A key marked
PersistentDisable is unusable until a volatile latch is set, and the latch can
be set only after a CheckMac with the key named in byte 69: here the IO key.
A wiped microcontroller has no IO key, so it cannot set the latch.

Sequence (CAL `atca_tests_aes.c`): `Nonce` random; `CheckMac` mode `01` on
slot 6; `Info` mode `04` with Param2 `0003` (set); then Sign or ECDH on slot
14. The latch survives sleep and is lost only when power falls (DS-A 3.5).

Tests: Sign on slot 14 with the latch clear must fail; with the latch set it
works; `Info` mode `04` Param2 `0003` without the CheckMac must not set it;
`GenKey` still works with the latch clear (DS-A table 2-11), which means a
wiped stick can still destroy the key unless the slot is locked.

### A.3 What a wiped microcontroller is expected to get (review question 6)

Predictions, each to be shown by a failed attempt. "Wiped" means attacker
firmware with the bus but without the IO key or the slot 4 secret.

| Slot | Expected after a wipe |
|---|---|
| 0 | Signs freely. Key can be replaced or frozen |
| 1 | Signs true statements about slots freely. Cannot sign anything else |
| 2 | ECDH runs, output is ciphertext it cannot open. Fails if 2g works, or while slot 6 is still writable (2d) |
| 3 | Nothing without the slot 4 secret, if ECDH is gated (4a). As many guesses as the ceiling leaves |
| 4 | A yes/no answer per guess, counted |
| 5 | Nothing, if KDF is gated |
| 6 | Can be overwritten until locked. Never read |
| 7 | KDF output is ciphertext. But `MAC`/HMAC answers in clear (3h), the "iv" message answers in clear (3d), and slot 13 may leak (3g) |
| 8, 12, 13, 15 | Read freely. 8, 12, 13 written freely until locked |
| 9 | Read freely. Not writable |
| 10 | Nothing useful |
| 11 | Can be overwritten. Can be used as an AES key |
| 14 | Nothing, if the latch works. Can still regenerate the key until locked |

### A.4 Isolation between experiments

| If this goes wrong | What is lost | What is untouched |
|---|---|---|
| Slot 4's value is lost or wrong | Experiments 4 and 5 (slots 3, 4, 5) | 0, 1, 2, 6, 7, 8-15, both counters |
| Slot 10's value is lost | The ceiling can never move again. It stays where it is (2,097,120 unless lowered) | Everything, as long as the ceiling was left high |
| Slot 6's value is lost | Before slot 6 is locked: write a new one. After: ECDH/KDF outputs are unreadable (2, 3) and slot 14 is dead | Sign on 0, 1, 3; counters; data |
| Counter0 reaches the ceiling | Slots 3, 4, 5 until the ceiling is raised with slot 10 | The rest |
| A slot is locked by mistake | That slot's contents are frozen. Slots 4, 5, 8, 9, 10, 11, 15 cannot be locked at all | The rest |
| Slot 13 turns out to leak | Recorded as a finding. Lock slot 13 to close it | The rest |
| Private keys in a 72-byte slot misbehave | Experiment 10 | The rest |

All secrets on this chip are derived from one 32-byte seed (D, step 5), so
"lost" means that one seed was lost.

---

## B. The 128 bytes

### B.1 Table

"Src" is where the bit layout comes from. All offsets agree with CAL
`atecc608_config_t`.

| Offset | Name | Value | Rationale | Src |
|---|---|---|---|---|
| 0-3 | SN[0:3] | `01 23 xx xx` | Factory. Not writable. **Tool reads it from the chip** | DS-A table 2-4 |
| 4-7 | RevNum | `00 00 60 03` | Factory. Not writable. Confirmed by the hash match. **From the chip** | DS-A 2.2.3 |
| 8-12 | SN[4:8] | `xx xx xx xx EE` | Factory. **From the chip** | DS-A table 2-4 |
| 13 | AES_Enable | `61` | Factory. Bit 0 = 1, AES on. Bits 1-7 "will vary". Confirmed by the hash match. **From the chip** | DS-A table 2-4 |
| 14 | I2C_Enable | `55` | Factory. Bit 0 = 1, I2C. Confirmed by the hash match. **From the chip** | DS-A table 2-4 |
| 15 | Reserved | `00` | Factory. **From the chip** | DS-A table 2-4 |
| 16 | I2C_Address | `C0` | Unchanged. 7-bit address 0x60 | DS-A 2.2.1 |
| 17 | Reserved | `00` | "Must be zero" | DS-A table 2-4 |
| 18 | CountMatch | `91` | Bit 0 = 1 enable. Bits 1-3 = 0. Bits 4-7 = 9: slot 9 holds the ceiling. CAL's test configuration uses `A1` (slot 10) | DS-A table 2-4, 2.2.3 |
| 19 | ChipMode | `00` | Bit 0 = 0: address comes from byte 16 only, so a stray UpdateExtra on byte 85 cannot move the chip. Bit 1 = 0: fixed input reference, as the chip runs today. Bit 2 = 0: 1.3 s watchdog, "for the best security". Bits 3-7 = 0: fastest clock. Same as the factory value | DS-A table 2-4; CAL `ATCA_CHIPMODE_*` |
| 20-21 | SlotConfig[0] | `81 20` | ReadKey=1 external Sign only; IsSecret; WriteConfig bit 13: GenKey allowed | DS-A tables 2-5, 2-9 |
| 22-23 | SlotConfig[1] | `82 20` | ReadKey=2 internal Sign only; IsSecret; GenKey allowed | same |
| 24-25 | SlotConfig[2] | `84 20` | ReadKey=4 ECDH only; IsSecret; GenKey allowed | same |
| 26-27 | SlotConfig[3] | `A5 20` | ReadKey=5 external Sign and ECDH; LimitedUse; IsSecret; GenKey allowed | same |
| 28-29 | SlotConfig[4] | `BF 44` | ReadKey=F; NoMac; LimitedUse; IsSecret; WriteKey=4; WriteConfig=`0100` encrypted write under its own current value (DS-A 2.2.10.3, last paragraph) | DS-A tables 2-5, 2-7 |
| 30-31 | SlotConfig[5] | `90 8F` | ReadKey=0: target of the CheckMac copy from slot 4 (experiment 4c); NoMac; IsSecret; WriteConfig=`1000` never | DS-A table 2-5, 4.4.6, 11.2 |
| 32-33 | SlotConfig[6] | `8F 0F` | ReadKey=F; NoMac=0 as the IO key requires ("SlotConfig.NoMac must be set to 0 for this key"); IsSecret; clear write. TFLX slot 6 | DS-A 2.2.8; TFLX table 2-8 |
| 34-35 | SlotConfig[7] | `8F 0F` | Secret, clear write | TFLX |
| 36-37 | SlotConfig[8] | `0F 0F` | Clear read, clear write. TFLX slot 8 | TFLX table 2-10 |
| 38-39 | SlotConfig[9] | `0F 4A` | IsSecret=0 as the counter-match slot requires; WriteKey=A (slot 10); WriteConfig=`0100` encrypted write | DS-A 2.2.3, table 2-8 note |
| 40-41 | SlotConfig[10] | `8F 8F` | Secret, never writable. TFLX "permanent" pattern | TFLX table 2-8 option 2 |
| 42-43 | SlotConfig[11] | `8F 0F` | Secret, clear write. TFLX slot 9 | TFLX table 2-11 |
| 44-45 | SlotConfig[12] | `0F 0F` | Clear read and write | TFLX table 2-15 |
| 46-47 | SlotConfig[13] | `0F 0F` | Clear read and write | same |
| 48-49 | SlotConfig[14] | `85 20` | ReadKey=5 external Sign and ECDH; IsSecret; GenKey allowed. TFLX slots 2-4 | TFLX table 2-6 |
| 50-51 | SlotConfig[15] | `0F 8F` | Clear read, never writable. TFLX "permanent data" pattern | TFLX table 2-12 |
| 52-59 | Counter[0] | `FF FF FF FF 00 00 00 00` | Factory encoding of zero. Written back unchanged. **Tool checks the chip has exactly this before writing.** Any other value starts the counter above zero (CAL `calib_write_config_counter`) | DS-A table 2-4; TFLX table 2-3 |
| 60-67 | Counter[1] | `FF FF FF FF 00 00 00 00` | Same | same |
| 68 | UseLock | `00` | Transport lock off. `xA` in the low nibble would leave only Read, Nonce and CheckMac working | DS-A 2.2.4 |
| 69 | VolatileKeyPermission | `86` | Bit 7 = 1 enable; bits 4-6 = 0; bits 0-3 = 6: the latch is set after a CheckMac on slot 6. CAL's test configuration uses `84` the same way | DS-A 2.2.5; CAL `ATCA_VOL_KEY_PERM_*` |
| 70-71 | SecureBoot | `00 00` | Off | DS-A 2.2.6 |
| 72 | KdfIvLoc | `00` | The special IV function looks for KdfIvStr at index 0 of the message. Left **enabled** on purpose (experiment 3d). A product uses `F0` | DS-A 2.2.7 |
| 73-74 | KdfIvStr | `69 76` | "iv". Microchip's value in TFLX and in CAL's test configuration | TFLX table 2-3 |
| 75-83 | Reserved | nine `00` | "Must be zero" | DS-A table 2-4 |
| 84 | UserExtra | `00` | **Not written.** Factory zero. Only UpdateExtra can write it, once | DS-A table 2-4, 11.21 |
| 85 | UserExtraAdd | `00` | **Not written.** Same. With ChipMode bit 0 = 0 it is not an address | same |
| 86 | LockValue | `55` | **Not written.** Only Lock(data) changes it, to `00` | DS-A 2.4 |
| 87 | LockConfig | `55` | **Not written.** Only Lock(config) changes it, to `00` | DS-A 2.4 |
| 88-89 | SlotLocked | `FF FF` | One bit per slot, 1 = not locked. **A zero bit written here locks that slot for ever once the configuration is locked.** Must be `FF FF` | DS-A table 2-4, 2.4.3 |
| 90 | ChipOptions low | `0E` | Bit 0 = 0 no self-test on wake. Bit 1 = 1 IO protection on. Bit 2 = 1 AES mode of KDF on. Bit 3 = 1 clear a health-test failure after the failing command **[differs]**: DS-A says bits 3-7 "must be zero"; TFLX table 2-3 defines bit 3 and sets it, and so does CAL's test configuration | DS-A table 2-4; TFLX table 2-3 |
| 91 | ChipOptions high | `65` | Bits 8-9 = `01` ECDH output always encrypted. Bits 10-11 = `01` KDF output always encrypted. Bits 12-15 = 6: IO key is slot 6 | DS-A 2.2.8 |
| 92-95 | X509format | `00 00 00 00` | Unused. "Unused bytes within this array must be zero" | DS-A 2.2.9 |
| 96-97 | KeyConfig[0] | `33 00` | Private; public key can be computed; P-256; Lockable. Factory value | DS-A table 2-11 |
| 98-99 | KeyConfig[1] | `73 00` | As slot 0 plus ReqRandom. TFLX `0073` | TFLX table 2-6 |
| 100-101 | KeyConfig[2] | `73 00` | Same | same |
| 102-103 | KeyConfig[3] | `F3 04` | Same plus ReqAuth, AuthKey = 4 | DS-A table 2-11 |
| 104-105 | KeyConfig[4] | `5C 00` | KeyType 7 (data); ReqRandom; not lockable | DS-A table 2-11 |
| 106-107 | KeyConfig[5] | `9C 04` | KeyType 7; ReqAuth, AuthKey = 4; not lockable; PubInfo = 0 so KDF cannot write into it | same |
| 108-109 | KeyConfig[6] | `7C 00` | KeyType 7; Lockable; ReqRandom ("best practice" for the latch key, DS-A 2.2.5). TFLX slot 6 | TFLX table 2-8 |
| 110-111 | KeyConfig[7] | `3C 00` | KeyType 7; Lockable | TFLX |
| 112-113 | KeyConfig[8] | `1C 00` | KeyType 7; not lockable | TFLX table 2-10 option 2 |
| 114-115 | KeyConfig[9] | `1C 00` | KeyType 7; not lockable | same |
| 116-117 | KeyConfig[10] | `5C 00` | KeyType 7; ReqRandom, so a recorded ceiling write cannot be replayed; not lockable | TFLX table 2-8 option 2 |
| 118-119 | KeyConfig[11] | `1A 00` | KeyType 6 (AES); PubInfo = 1 so KDF may write into it. TFLX slot 9 | TFLX table 2-11 |
| 120-121 | KeyConfig[12] | `30 00` | Not private; P-256; Lockable. TFLX slot 13 | TFLX table 2-15 |
| 122-123 | KeyConfig[13] | `3E 00` | KeyType 7; PubInfo = 1 so KDF may write into it; Lockable | DS-A table 2-11, 11.9 |
| 124-125 | KeyConfig[14] | `73 10` | As slot 1 plus PersistentDisable (bit 12). TFLX slot 0 option 2 is `1053` | TFLX table 2-4 |
| 126-127 | KeyConfig[15] | `1C 00` | KeyType 7; not lockable | TFLX |

Bit layouts quoted, so they can be checked against the source:

- SlotConfig (DS-A table 2-5; CAL `ATCA_SLOT_CONFIG_*`): bits 0-3 ReadKey,
  4 NoMac, 5 LimitedUse, 6 EncryptRead, 7 IsSecret, 8-11 WriteKey,
  12-15 WriteConfig. Stored low byte first.
- KeyConfig (DS-A table 2-11; CAL `ATCA_KEY_CONFIG_*`): bit 0 Private,
  1 PubInfo, 2-4 KeyType (4 = P-256, 6 = AES, 7 = other data), 5 Lockable,
  6 ReqRandom, 7 ReqAuth, 8-11 AuthKey, 12 PersistentDisable, 13 must be
  zero, 14-15 X509id. Stored low byte first.
- ChipOptions (DS-A table 2-4, 2.2.8; CAL `ATCA_CHIP_OPT_*`): bit 0 power-on
  self test, 1 IO protection enable, 2 KDF AES enable, 3 see above, 4-7 zero,
  8-9 ECDH protection, 10-11 KDF protection, 12-15 IO protection key slot.
- CAL has two masks that do not match DS-A: `ATCA_SLOT_CONFIG_GEN_KEY_SHIFT`
  is 8 and `ATCA_SLOT_CONFIG_PRIV_WRITE_SHIFT` is 9, where DS-A tables 2-9
  and 2-10 put GenKey at bit 13 and PrivWrite at bit 14. **[differs]** Here
  the datasheet is followed, because Microchip's own configurations
  (`2085` in TFLX, `AF 2F` in CAL's test configuration) set bit 13 for
  "GenKey allowed" and the masks are not used by the library's commands.

### B.2 Which bytes are written how

| Bytes | Written by | The tool must |
|---|---|---|
| 0-15 | Nothing, ever | Read them, compare with this document, stop if different |
| 16-83 | `Write` to the configuration zone, while it is unlocked | Write them |
| 84 UserExtra, 85 UserExtraAdd | `UpdateExtra` only, each once, only while zero | **Leave alone.** Never send UpdateExtra. Note that the library's `atcab_write_config_zone` does send it; do not copy that |
| 86 LockValue | `Lock` (data) only | Leave alone |
| 87 LockConfig | `Lock` (config) only | Leave alone |
| 88-89 SlotLocked | `Write` while the configuration is unlocked; afterwards only `Lock` (slot), which clears one bit | Write `FF FF` |
| 90-127 | `Write` while unlocked | Write them |

DS-A table 10-10: "Addresses below 16 ... can never be written. Addresses
from 84-87 cannot be written using the Write command." A write that touches a
forbidden byte fails as a whole (DS-A 11.23), which is why bytes 16-31 and
64-95 go as 4-byte words.

### B.3 C array

```c
/* DEV-CONFIG-01. Test chip only. SN2..SN7 are that chip's serial number bytes.
 * Bytes 0-15 and 84-87 are what the chip must already hold; they are compared, never written. */
static const uint8_t dev_config_01[128] = {
    0x01, 0x23, SN2,  SN3,  0x00, 0x00, 0x60, 0x03,  /*   0 */
    SN4,  SN5,  SN6,  SN7,  0xEE, 0x61, 0x55, 0x00,  /*   8 */
    0xC0, 0x00, 0x91, 0x00, 0x81, 0x20, 0x82, 0x20,  /*  16 */
    0x84, 0x20, 0xA5, 0x20, 0xBF, 0x44, 0x90, 0x8F,  /*  24 */
    0x8F, 0x0F, 0x8F, 0x0F, 0x0F, 0x0F, 0x0F, 0x4A,  /*  32 */
    0x8F, 0x8F, 0x8F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F,  /*  40 */
    0x85, 0x20, 0x0F, 0x8F, 0xFF, 0xFF, 0xFF, 0xFF,  /*  48 */
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,  /*  56 */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x86, 0x00, 0x00,  /*  64 */
    0x00, 0x69, 0x76, 0x00, 0x00, 0x00, 0x00, 0x00,  /*  72 */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x55, 0x55,  /*  80 */
    0xFF, 0xFF, 0x0E, 0x65, 0x00, 0x00, 0x00, 0x00,  /*  88 */
    0x33, 0x00, 0x73, 0x00, 0x73, 0x00, 0xF3, 0x04,  /*  96 */
    0x5C, 0x00, 0x9C, 0x04, 0x7C, 0x00, 0x3C, 0x00,  /* 104 */
    0x1C, 0x00, 0x1C, 0x00, 0x5C, 0x00, 0x1A, 0x00,  /* 112 */
    0x30, 0x00, 0x3E, 0x00, 0x73, 0x10, 0x1C, 0x00,  /* 120 */
};
```

### B.4 The 112 writable bytes (offsets 16 to 127) as one string

```
C0009100812082208420A520BF44908F8F0F8F0F0F0F0F4A8F8F8F0F0F0F0F0F85200F8FFFFFFFFF00000000FFFFFFFF000000000086000000697600000000000000000000005555FFFF0E6500000000330073007300F3045C009C047C003C001C001C005C001A0030003E0073101C00
```

The four bytes `00 00 55 55` at offsets 84-87 are in the string to keep the
offsets right. They are compared, not written.

### B.5 Lock CRC

| Item | Value |
|---|---|
| CRC-16 over the 128 bytes of B.3 | `<withheld>` |
| As sent in the Lock command (Param2, low byte first) | `<withheld>` |
| SHA-256 of the 128 bytes before the lock | `<withheld>` |
| SHA-256 after the configuration lock (byte 87 = `00`) | `<withheld>` |
| SHA-256 after the data lock (bytes 86, 87 = `00`) | `<withheld>` |

**Is the CRC final?** For this chip, yes: no input byte is assumed. Bytes 0-15
and 84-87 are proven by the hash match of 2026-11-30. It stays final only
while the chip still reads that way, so the tool must not trust the number:
it recomputes the CRC from the bytes it has just read back and refuses to
lock unless its result is `<withheld>`. The SHA-256 values change with no notice
if any slot is locked later (bytes 88-89).

Method. The CRC covers all 128 bytes as they read back before the lock, with
byte 86 = `55` and byte 87 = `55` (DS-A 11.10: "calculated over all 128 bytes
within the Configuration zone using the current value of the LockConfig at
address 87"). It is the algorithm already in `src/atecc608_proto.c`
(`atecc608_crc16`): polynomial `0x8005`, start at zero, each byte fed least
significant bit first, no final inversion.

```python
def crc16(data):
    crc = 0
    for byte in data:
        for i in range(8):
            data_bit = (byte >> i) & 1
            crc_bit = (crc >> 15) & 1
            crc = (crc << 1) & 0xFFFF
            if data_bit != crc_bit:
                crc ^= 0x8005
    return crc

zone = bytes.fromhex("".join(
    line for line in open("board-01-image.hex") if not line.startswith("#")))
assert len(zone) == 128
crc = crc16(zone)
print(hex(crc), "wire: %02X %02X" % (crc & 0xFF, crc >> 8))   # <withheld>, wire: <withheld>
```

Self-check for any implementation: the Info frame body `07 30 00 00 00` gives
`03 5D` on the wire, and `04 11` gives `33 43`. Both are in
`SECURE-ELEMENT-STATUS.md`.

---

## C. What becomes permanent, and when

### C.1 At the configuration lock

- All of bytes 16-83 and 90-127: every SlotConfig and KeyConfig, CountMatch,
  ChipMode, ChipOptions, VolatileKeyPermission, SecureBoot, KdfIvLoc and
  KdfIvStr, UseLock, X509format, the bus address.
- So, in words: which slots are private keys; what each key may do; which
  slots need authorization and by which slot; which count against Counter0;
  that slot 9 is the ceiling and slot 10 its key; that ECDH and KDF output is
  always encrypted, under slot 6; that the "iv" escape exists; which slots
  can be slot-locked at all.
- The starting value of both counters (zero).
- Any slot whose SlotLocked bit was written as zero is locked for ever. None
  is.
- The random generator leaves its fixed test pattern for good.
- Not fixed by this lock: bytes 84 and 85 (still writable once each by
  UpdateExtra), byte 86, bytes 88-89 (by slot lock), the counters' values.

### C.2 At the data-zone lock

- The OTP zone (64 bytes): written once before the lock, read-only after.
- Slot 10 (ceiling key), slot 5 (gated derivation secret) and slot 15
  (control): their contents can never change again.
- Slot 4: from now on it changes only through a write encrypted under its
  current value.
- Slot 9: from now on it changes only through a write encrypted under slot 10.
- Reading becomes possible for slots 8, 9, 12, 13, 15 and never for the
  rest.
- Clear writes with no check stop for every slot except 6, 7, 8, 11, 12, 13.
- PrivWrite stops for every private slot. From here a private key can only
  be made inside.
- Every rule in SlotConfig and KeyConfig starts to be enforced:
  authorization, limited use, the latch.
- Internal Sign (attestation) starts to work.

### C.3 Per slot, by slot lock (possible only where Lockable = 1)

| Slot | What the slot lock freezes | When to do it |
|---|---|---|
| 0 | The signing key. No more GenKey | When rotation is no longer wanted. Not at provisioning |
| 1 | The attestation key | After experiment 7c has attested another slot both ways; before any attestation is relied on |
| 2 | The key-agreement key | Before a result from it is treated as stable |
| 3 | The gated key | Same |
| 6 | The IO key. After this, losing the key means ECDH/KDF results are unreadable for ever and slot 14 is dead | After experiment 2d, and only with the seed backed up twice |
| 7 | The open derivation secret | After the known-answer tests |
| 12 | The public key or data in it | As an experiment needs |
| 13 | Closes the hole: KDF and ECDH can no longer write it (DS-A table 2-15) | After experiments 2g and 3g |
| 14 | The host-bound key | After experiment 10 |

Slots 4, 5, 8, 9, 10, 11 and 15 cannot be slot-locked.

Also permanent, at any time: the first non-zero value written to byte 84 or
85 by UpdateExtra; every counter increment.

---

## D. Provisioning procedure

Rules that hold throughout:

- This is a separate tool, run on purpose, on a bench, with nothing else on
  the bus. The bring-up and dev builds cannot send these commands.
- Every command is sent in its own wake period and followed by sleep, unless
  a step says otherwise. The watchdog can cut a wake period after 0.7 s.
- The tool stops at the first unexpected answer. It never "tries again with
  something else" around a lock command, except where step 9 says so.
- A frame below is what goes after the address byte `C0`: word address `03`,
  count, opcode, Param1, Param2 (low byte first), data, CRC (low byte first).
- "Wait" is the library's figure for the 608 at the fastest clock (CAL
  `device_execution_time_608_m0`). The driver polls from a few milliseconds
  on and gives up only well past that figure. DS-A table 10-5 gives typical
  times and says timeouts must be at least 50 ms longer. AN: on the 608B a
  Lock takes about 30% longer than on the 608A.

| Command | Opcode | DS-A typical (ms) | Library wait (ms) |
|---|---|---|---|
| Read | `02` | 0.8 (1.2 on the 608B, AN) | 5 |
| Write | `12` | 8 | 45 |
| Lock | `17` | 15 (about 20 on the 608B) | 35 |
| Random | `1B` | 15 | 23 |
| Nonce | `16` | 11 to 17 | 20 |
| GenKey | `40` | 59 (long example 90) | 115 |
| Sign | `41` | 60 to 64 (long example 75) | 115 |
| CheckMac | `28` | 8 | 40 |
| GenDig | `15` | 11 | 25 |
| Counter | `24` | 0.5 for a read | 25 |
| ECDH | `43` | 28 | 75 |
| KDF | `56` | 99 | 165 |
| Info | `30` | 0.5 | 5 |
| PrivWrite | `46` | 29 | 50 |
| AES | `51` | 1 | 27 |

### Step 1. Read and save

| Frame | Meaning | Wait |
|---|---|---|
| `03 07 30 00 00 00 03 5D` | Info, revision | 5 |
| `03 07 02 80 00 00 09 AD` | Read config block 0 (bytes 0-31) | 5 |
| `03 07 02 80 08 00 0A 4D` | Read config block 1 | 5 |
| `03 07 02 80 10 00 0A 1D` | Read config block 2 | 5 |
| `03 07 02 80 18 00 09 FD` | Read config block 3 | 5 |
| `03 07 1B 00 00 00 24 CD` | Random | 23 |
| `03 07 24 00 00 00 0C FD` | Counter 0, read | 25 |
| `03 07 24 00 01 00 05 7D` | Counter 1, read | 25 |

Checks, all required: revision `00 00 60 03`; SHA-256 of the 128 bytes is
`<withheld>`; Random returns `FF FF 00 00` repeated. Save the 128 bytes
to a file. If the counter reads answer, both must be `00 00 00 00`; an error
on a counter read at this stage is recorded, not fatal.

*Interrupted here:* nothing has changed.

### Step 2. Write the configuration

Thirteen writes. This is the order the library uses (`calib_write_bytes_zone`).
Param1 `00` is a 4-byte write to the configuration zone, `80` a 32-byte write.
Param2 is the word address: block number times 8, plus the word.

| # | Bytes | Kind | Frame |
|---|---|---|---|
| 1 | 16-19 | 4-byte | `03 0B 12 00 04 00 C0 00 91 00 8F C5` |
| 2 | 20-23 | 4-byte | `03 0B 12 00 05 00 81 20 82 20 7C DD` |
| 3 | 24-27 | 4-byte | `03 0B 12 00 06 00 84 20 A5 20 8C 05` |
| 4 | 28-31 | 4-byte | `03 0B 12 00 07 00 BF 44 90 8F EC 5D` |
| 5 | 32-63 | 32-byte | `03 27 12 80 08 00 8F 0F 8F 0F 0F 0F 0F 4A 8F 8F 8F 0F 0F 0F 0F 0F 85 20 0F 8F FF FF FF FF 00 00 00 00 FF FF FF FF F8 2B` |
| 6 | 64-67 | 4-byte | `03 0B 12 00 10 00 00 00 00 00 AE 8F` |
| 7 | 68-71 | 4-byte | `03 0B 12 00 11 00 00 86 00 00 B2 88` |
| 8 | 72-75 | 4-byte | `03 0B 12 00 12 00 00 69 76 00 D7 60` |
| 9 | 76-79 | 4-byte | `03 0B 12 00 13 00 00 00 00 00 62 8F` |
| 10 | 80-83 | 4-byte | `03 0B 12 00 14 00 00 00 00 00 8F 0F` |
| - | 84-87 | **skipped** | word address `15` is never sent |
| 11 | 88-91 | 4-byte | `03 0B 12 00 16 00 FF FF 0E 65 3E AC` |
| 12 | 92-95 | 4-byte | `03 0B 12 00 17 00 00 00 00 00 43 0F` |
| 13 | 96-127 | 32-byte | `03 27 12 80 18 00 33 00 73 00 73 00 F3 04 5C 00 9C 04 7C 00 3C 00 1C 00 1C 00 5C 00 1A 00 30 00 3E 00 73 10 1C 00 80 96` |

Each answers `04 00 03 40` (success). Wait 45 ms each.

- Block 0 (bytes 0-31) cannot go as one 32-byte write: bytes 0-15 are not
  writable and the whole write would fail.
- Block 2 (bytes 64-95) cannot go as one 32-byte write: it contains 84-87.
- Blocks 1 and 3 go as 32-byte writes.
- Write 5 carries the counters. Its bytes 52-67 must be exactly
  `FF FF FF FF 00 00 00 00 FF FF FF FF 00 00 00 00`.
- Write 11 carries SlotLocked. Its first two bytes must be `FF FF`.

*Interrupted here:* the zone is a mixture of old and new. Nothing is locked.
Start step 2 again from write 1; every write can be repeated. No command that
depends on the new configuration is trusted until step 3 passes.

### Step 3. Read back and compare

Sleep the chip, wake it, read the four blocks again (frames of step 1). Then:

1. Build the expected image: bytes 0-15 from the step 1 read, bytes 16-83
   and 88-127 from this document, bytes 84-87 = `00 00 55 55`.
2. Compare all 128 bytes with what was read. Any difference: stop.
3. Compare with B.3 as well. Any difference means this is not the chip the
   document was written for: stop.
4. Compute the CRC of the bytes read. It must be `<withheld>`.
5. Read both counters. Both must be zero.
6. Show the operator all 128 bytes and the list of bytes that differ from the
   step 1 file. That list must be exactly the 50 offsets: 18, 20, 22, 24,
   26-30, 32-50, 69, 73, 74, 90, 91, 98, 100, 102-104, 106-108, 110, 112,
   114, 116, 118, 120, 122, 124, 125.
7. A second person checks the display against this document.

*Interrupted here:* nothing is locked. Go back to step 2.

### Step 4. Lock the configuration. PERMANENT

| Frame | Meaning | Wait |
|---|---|---|
| `03 07 17 00 <withheld>` | Lock, mode `00` (configuration, CRC checked), summary `<withheld>` | 35, poll to 100 |

**Use the CRC-checked form, never mode `80`.** With the CRC the chip itself
compares its contents with what we believe they are, in the same command that
locks. If one bit differs from this document, the chip answers with an error
and stays unlocked. Mode `80` locks whatever is there. DS-A table 11-27:
"Microchip does not recommend using this mode." The library's
`atcab_lock_config_zone()` uses mode `80`; do not copy that.

Expected answer `04 00 03 40`. Then read block 2: byte 87 must be `00`, byte
86 still `55`. Then `Random`: it must **not** be the test pattern any more.
Record the date and the SHA-256 (`<withheld>`).

*Interrupted during this command:* read byte 87. `55`: not locked, repeat the
step from step 3. Anything else: locked; read all 128 bytes and compare with
B.3 (with byte 87 as read). The command is defined to check the CRC first
and lock only "if the compare succeeds" (DS-A 11.10), so a locked chip should
hold the intended configuration; the read-back confirms it.

*An error answer:* the configuration is not what was read a moment ago, or
the summary bytes are in the wrong order (G7). Do not send mode `80`. Go back
to step 3.

After this step, and before the data lock:

| Command | Behaviour (DS-A) |
|---|---|
| Random, Nonce | Real random numbers (the test pattern is only "prior to the Configuration zone being locked"). Still never used alone for a secret |
| Write to data and OTP | Allowed for everything, in clear, 32 bytes at a time. 4-byte writes are not allowed yet (11.23) |
| Read of data and OTP | Always an error (2.4.2). **Nothing written can be read back** |
| GenKey, PrivWrite | Work on private slots without regard to the slot rules |
| Sign external, ECDH | Work |
| Sign internal | Always an error |
| Slot rules (authorization, limited use, write rules) | "generally do not apply" |

### Step 5. Make and write the secrets

**Where the secret bytes come from.** One 32-byte seed from the nRF52840's
own generator (the CryptoCell-backed CSPRNG that Zephyr exposes as
`sys_csrand_get`). Not from the element: before step 4 its Random is the
fixed pattern, after step 4 it crosses the bus in clear, and review M3 rules
it out as a sole source in any case. Each slot value is
HMAC-SHA256(seed, label):

| Slot | Label | Bytes used |
|---|---|---|
| 4 | `DEV-CONFIG-01 slot4 auth` | 32 |
| 5 | `DEV-CONFIG-01 slot5 kdf gated` | 32 |
| 6 | `DEV-CONFIG-01 slot6 io` | 32 |
| 7 | `DEV-CONFIG-01 slot7 kdf open` | 32 |
| 10 | `DEV-CONFIG-01 slot10 ceiling` | 32 |
| 11 | `DEV-CONFIG-01 slot11 aes a`, `... aes b` | 32 + 32 (four AES keys) |

**Where those bytes exist (review M4), said plainly.** In the
microcontroller's RAM. On the two bus lines, in clear, once per write: anyone
with probes on SDA and SCL during this step has them. On a board whose debug
port is open. And, for this chip only, on the USB console and in a file,
because the tool prints the seed once so that it can be kept. A product must
not do that last part. This chip must: board 01's microcontroller is an old
revision whose flash protection can be bypassed and which will be erased many
times, and every experiment that compares the chip's answer with a software
calculation needs the values. Losing the seed ends experiments 2 to 5 and 10
for ever. These are test values. They protect nothing.

Keep the seed in two places that are not the public ledger (the ledger takes
public values only). The tool shows SHA-256(seed) and the operator confirms it
against both copies **before step 9**.

**The writes.** Param1 `82` = data zone, 32 bytes, clear. Param2 = block
number in the high byte, slot number times 8 in the low byte (DS-A table
10-11). Frame: `03 27 12 82 <addr lo> <addr hi> <32 bytes> <crc>`. Wait 45 ms.

| Slot | Block 0 | Block 1 | Block 2 | Content |
|---|---|---|---|---|
| 4 | `0020` | `0120` | | secret; block 1 = zeros (only 4 bytes exist) |
| 5 | `0028` | `0128` | | secret; zeros |
| 6 | `0030` | `0130` | | secret; zeros |
| 7 | `0038` | `0138` | | secret; zeros |
| 8 | `0040` | `0140` | `0240` ... `0C40` | 13 blocks of zeros |
| 9 | `0048` | `0148` | `0248` | block 0 = `E0 FF 1F 00 E0 FF 1F 00` then 24 zeros; then zeros |
| 10 | `0050` | `0150` | `0250` | secret; zeros; zeros |
| 11 | `0058` | `0158` | `0258` | AES keys a; AES keys b; zeros |
| 12 | `0060` | `0160` | `0260` | zeros |
| 13 | `0068` | `0168` | `0268` | zeros |
| 15 | not written | | | the control |
| 0, 1, 2, 3, 14 | not written with Write | | | private keys, step 6 |

OTP zone, Param1 `81`, addresses `0000` and `0008`. This is the chip's
permanent label, readable by anyone, so that no tool can mistake it for a
product chip:

| Block | 32 bytes |
|---|---|
| 0 | ASCII `HID-HOP DEV-CONFIG-01 TEST CHIP` then one `00` |
| 1 | ASCII `NOT FOR SALE. NO REAL SECRETS.` then two `00` |

That is 38 data writes and 2 OTP writes.

Every byte of every non-private slot except slot 15 is written, so that the
tool knows the whole data zone and can use the CRC-checked data lock.

*Interrupted here:* the configuration is locked, the data zone is not. Nothing
can be read back, so do not try to work out how far it got. Start step 5
again from the first write, with the same seed if it was saved, or a new seed
if not. Every write can be repeated.

### Step 6. Make the private keys

| Frame | Meaning | Wait |
|---|---|---|
| `03 07 40 04 00 00 83 87` | GenKey, create, slot 0 | 115 |
| `03 07 40 04 01 00 8A 07` | slot 1 | 115 |
| `03 07 40 04 02 00 85 07` | slot 2 | 115 |
| `03 07 40 04 03 00 8C 87` | slot 3 | 115 |
| `03 07 40 04 0E 00 85 A7` | slot 14 | 115 |

Each returns the 64-byte public key (count `43`). An answer of `04 05 ...`
(ECC fault) means "try again" (DS-A 11.7).

**Before or after the data lock, and why it matters.** Review H1 is right
that the order is the only thing separating "made inside" from "written from
outside": before the data lock, PrivWrite can put any key in any private
slot, and no later statement by the chip shows the difference. So for a
product the keys are made **after** the data lock, when PrivWrite is
impossible.

This chip does both, for one reason. Slot 3 needs a working authorization to
run GenKey after the data lock. If that flow has a fault we cannot yet see,
slot 3 would never hold a key. So:

1. Here, before the data lock, make all five keys. This guarantees every slot
   holds a valid key. Record the public keys as "made before the data lock".
2. In step 10, after the data lock, make them again: slots 0, 1, 2, 14
   directly, slot 3 after an authorization. Record those public keys as "made
   after the data lock". Those are the keys that count.
3. If a second generation fails, the first key is still there and the failure
   is a finding.

Optional, for experiment 7f: before step 9, write a known private key into
slot 2 with PrivWrite (opcode `46`, Param1 `00`, 36 bytes: four zeros and the
key, then 32 ignored bytes), attest it in step 10, and only then regenerate
slot 2. The attestation will look like any other. Skip it if in doubt; it adds
nothing the chip needs.

*Interrupted here:* repeat the step. A key that was generated twice is simply
the newer key.

### Step 7. Check what can be checked before the data lock

None of these change the chip. An error from any of them is recorded and is
not by itself a reason to stop: the data-lock CRC in step 9 is the real check.

- For slots 6, 7, 10 and 4: `Nonce` random, then `CheckMac` mode `01` with the
  response computed from the value the tool believes is in the slot.
  Expected `00`.
- `GenKey` mode `00` on each private slot: the public key must equal the one
  from step 6.
- `Sign` external on slot 0 with a known digest; verify on the host.
- `ECDH` on slot 2; decrypt with the slot 6 value; compare with the host.
  This proves the IO key in the chip is the one in the seed file.

### Step 8. Stop and look

Operator confirms: the seed is saved twice and its hash matches; step 3's
display was checked by a second person; the five public keys are saved.

### Step 9. Lock the data zone. PERMANENT

**Use the CRC-checked form.** Before this lock nothing in the data zone can be
read back. The CRC is the only way to have the chip confirm that the secrets
it holds are the ones in the seed file, before slots 5 and 10 become
unchangeable.

The summary (DS-A 11.10): the same CRC-16, over the slots in order, **leaving
out the slots configured as private keys** (0, 1, 2, 3, 14), followed by the
64 OTP bytes. For this configuration:

```
slot 4 (36) | slot 5 (36) | slot 6 (36) | slot 7 (36) | slot 8 (416) |
slot 9 (72) | slot 10 (72) | slot 11 (72) | slot 12 (72) | slot 13 (72) |
slot 15 (72) | OTP (64)                                  = 1,056 bytes
```

Slot 15 was never written, so its 72 bytes are whatever the factory left.
That is not documented. So:

| Try | Slot 15 assumed | Frame |
|---|---|---|
| 1 | 72 x `FF` | `03 07 17 01 <crc lo> <crc hi> <crc>` |
| 2 | 72 x `00` | same form |

A wrong summary is safe: the chip answers with an error and does not lock.
These two tries are the only place in this procedure where a second attempt
with a different value is allowed, and only because the difference is a
stated unknown that touches no secret. If both fail, stop. Do not send mode
`81`. The likely causes are a slot that does not hold what the tool thinks,
or a wrong idea of how the summary is built (G7). The fallback, to be decided
by a person and not by the tool: write 72 zeros to slot 15 (it then becomes
"written once, never used"), and lock with the CRC over a zone that is now
known in full.

Expected answer `04 00 03 40`. Wait 35 ms, poll to 100. Then read block 2 of
the configuration: byte 86 must be `00`. Record the date, which try
succeeded, and the SHA-256 (`<withheld>`).

*Interrupted during this command:* read byte 86. `55`: not locked; go back to
step 5 and write everything again, because nothing can be read back. Anything
else: locked; continue with step 10.

### Step 10. After the data lock

In this order.

1. Read slots 8, 9, 12, 13, 15 and both OTP blocks (Read, Param1 `82` for
   data, `81` for OTP). They must hold what was written. Record what slot 15
   holds: that is the factory content of an untouched slot.
2. Regenerate the private keys (step 6, point 2). Record the public keys.
3. Run step 7 again. Then, one line per secret, the checks that only work
   now: authorization against slot 4; `KDF` from slot 7 compared with
   HMAC-SHA256; `KDF` from slot 5 after authorization; an encrypted write of
   slot 9 under slot 10 that writes the same value (`E0 FF 1F 00` twice)
   back.
4. Take one attestation of each private slot with slot 1 (experiment 7).
5. Read both counters. Record them: they are no longer zero if the gated
   slots were used.
6. Read all 128 configuration bytes. Bytes 0-85 and 88-127 must equal B.3.
   Bytes 86, 87 must be `00 00`. Record the SHA-256.

**No slot is locked at provisioning.** Slot locks are experiments (C.3).
For a product, by contrast, each key slot is locked straight after step 10.2
and before 10.4, so that the attestation shows SlotLocked = locked.

*Interrupted here:* every action can be repeated. Regenerating a key again
just makes a newer key.

### Step 11. Record in the unit ledger

Public values only, in `hid-hop-hardware/stick-a/units/ledger.csv`, row 01
(the SHA-256 of the 128 bytes after both locks is computed over the serial,
so it is kept with the unit's identifiers, outside Git):

| Field | Value |
|---|---|
| element_lock_state | config locked, data locked, slots `FFFF` |
| lock_dates | configuration lock date; data lock date |
| notes | "DEV-CONFIG-01, test chip"; the configuration CRC `<withheld>`; which data-lock try succeeded; what slot 15 reads as |

And in a file beside the ledger: the five public keys, each with "made before
the data lock" or "made after"; the attestations; both counter values; the
OTP text; the SHA-256 of the seed (not the seed).

### State of the chip at each point

| Stopped after | Configuration | Data | Can go on? | Chip still blank? |
|---|---|---|---|---|
| Step 1 | unlocked, factory | unlocked | yes | yes |
| Step 2, partly | unlocked, mixed | unlocked | yes, redo step 2 | no, but nothing is fixed; the factory bytes of step 1 can be written back |
| Step 3 | unlocked, new | unlocked | yes | same |
| Step 4 | **locked** | unlocked | yes | no, for ever |
| Step 5 or 6, partly | locked | unlocked, unknown content | yes, redo step 5 from the start | no |
| Step 9 | locked | **locked** | yes | no |
| Step 10, partly | locked | locked | yes | no |

A chip left for a long time between step 4 and step 9 is in its most exposed
state: anyone on the bus can write any slot and any private key. Do steps 4
to 9 in one sitting.

---

## E. First use after provisioning: sign a 32-byte digest with slot 0

All in one wake period. No sleep between the commands; idle is allowed.

| # | Command | Frame | Wait (ms) | Answer |
|---|---|---|---|---|
| 1 | Random | `03 07 1B 00 00 00 24 CD` | 23 | 32 bytes, discarded |
| 2 | Nonce, pass-through, to the Message Digest Buffer | `03 27 16 43 00 00 <32-byte digest> <crc>` | 20 | `04 00 03 40` |
| 3 | Sign, external, from the Message Digest Buffer, slot 0 | `03 07 41 A0 00 00 7B 85` | 115 | count `43`, 64 bytes, CRC |

**Step 1** is what the library does first in `calib_sign` ("Make sure RNG has
updated its seed"). Its output is not used.

**Step 2.** Opcode `16`. Mode `43` = `03` (pass-through: the input is stored
unchanged) + `40` (target: Message Digest Buffer) + bit 5 clear (32 bytes).
Param2 `0000`. Data: the 32 bytes.

Which buffer: **the Message Digest Buffer, not TempKey.** The library does
this for every ATECC608 (`calib_sign`: "Use the Message Digest Buffer for the
ATECC608"). DS-A 3.2 says what it is for: to carry the digest to Sign "when
the TempKey register is needed to retain different information". It also
keeps a caller-chosen value out of TempKey, which the authorization and
attestation flows use. The TempKey form also exists (Nonce mode `03`, Sign
mode `80`, frame `03 07 41 80 00 00 28 05`) and is the fallback if the chip
refuses the first form.

The buffer is emptied by the next command that is not Nonce or SHA, so step 3
follows at once.

**Step 3.** Opcode `41`. Mode `A0` = `80` (external message) + `20` (message
is in the Message Digest Buffer). Bits 0-4 must be zero. Param2 = slot,
`0000`. No data. DS-A typical 60 to 64 ms, long example 75 ms. Answer: `r`
then `s`, 32 bytes each, big-endian. An answer `04 05 ...` (ECC fault) means
send steps 2 and 3 again (DS-A 11.20).

The signature is different every time for the same digest. That is normal.

**Public key.**

| Command | Frame | Wait | Answer |
|---|---|---|---|
| GenKey, public key of slot 0 | `03 07 40 00 00 00 00 05` | 115 | count `43`, X then Y, 32 bytes each, big-endian |

GenKey mode bits (DS-A table 11-15): bit 2 = 1 means "a random private key is
generated and stored in the slot". So:

- **`03 07 40 04 00 00 83 87` must never be sent in normal use. It replaces
  the key in slot 0.** Likewise mode `0C`, and any mode with bit 2 set and
  bit 4 clear, on any private slot.
- The driver that serves `CMD_SE_PUBKEY` builds exactly one GenKey frame
  shape: mode `00`. It has no parameter through which a mode can arrive.
  Mode `08` (digest, for attestation) and mode `04` belong to other tools.
- Until slot 0 is locked this rule is all that protects the key.

**What is signed** is fixed by `SECURE-ELEMENT-BLE.md`:

    digest = SHA-256("HID-HOP SE challenge v1" || serial[9] || slot[1] || challenge[32])

**Checking it with any P-256 library.** No fixed test vector can exist: the
key is made inside and the signature is random. So the test is a procedure:

1. Read the public key once (GenKey mode `00`). Record it.
2. Choose a challenge. Compute the digest above on the host.
3. Get the signature from the chip.
4. Verify with the public key over the digest **as a pre-hashed value**. Do
   not let the library hash it again.
5. Change one bit of the challenge and verify again: it must fail.
6. Ask for a second signature of the same digest: it must differ and also
   verify.

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

def verify(pub_xy: bytes, digest: bytes, sig_rs: bytes) -> None:
    pub = ec.EllipticCurvePublicNumbers(
        int.from_bytes(pub_xy[:32], "big"), int.from_bytes(pub_xy[32:], "big"),
        ec.SECP256R1()).public_key()
    der = utils.encode_dss_signature(
        int.from_bytes(sig_rs[:32], "big"), int.from_bytes(sig_rs[32:], "big"))
    pub.verify(der, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))  # raises if wrong
```

The chip does not promise a "low s" value. A verifier that insists on one
will reject about half the signatures.

Anyone holding the stick can get such a signature. It proves this chip
answered. It does not prove genuine firmware (review H6 item 2).

---

## F. What can go wrong

| # | Mistake | How we would notice | Is the chip still useful? |
|---|---|---|---|
| 1 | A byte in this document is wrong, and it is written and locked | Step 3 cannot catch it (it compares with the document). Only review before step 4 can. Afterwards: a command behaves differently from section A | Depends on the byte. Slot 0's four bytes are the simplest and most used pattern; the first demo almost certainly survives |
| 2 | A write in step 2 lands wrong | Step 3 compare; then the CRC inside the Lock command | Yes. Nothing locks |
| 3 | A zero bit in SlotLocked | Step 3 compare (bytes 88-89 must be `FF FF`) | That slot would be frozen empty |
| 4 | Counter bytes written wrongly | Step 3: counters must read zero | A counter would start high. Experiments 5 or 6 shortened |
| 5 | The private keys in 72-byte slots do not work | GenKey on slot 14 fails in step 6 | Yes. Experiment 10 only |
| 6 | The IO protection key in the chip is not the one on file | Step 7: the ECDH comparison fails | Before the data lock: write it again. After, while slot 6 is unlocked: write it again. After slot 6 is locked: experiments 2 and 3 can no longer be checked, 10 is dead |
| 7 | Slot 10 is not what is on file | Step 7 CheckMac; step 9 CRC | If it gets past both: the ceiling stays at 2,097,120 for ever. Experiment 5 lost, nothing else |
| 8 | Slot 4 is not what is on file | Step 7; step 9 | If it gets past both: slots 3, 4, 5 dead. The rest works |
| 9 | Forcing encrypted output was the wrong call | A wish for clear ECDH or KDF output on the bus | Yes. Everything can be decrypted with the slot 6 value. Only the "iv" escape gives clear output |
| 10 | The special IV escape (KdfIvLoc = `00`) makes H6 look unproven | Experiment 3d succeeds, as designed | Yes. H6 is shown with messages that do not start with "iv", and stated as such. A product uses `F0`; that exact value is not tested here |
| 11 | Slot 13 lets derived keys be read in clear | Experiment 3g or 2g succeeds | Yes. It is a finding. Lock slot 13 |
| 12 | Encrypted writes to slot 9 never work (IsSecret = 0 with an encrypted write is unusual) | Step 10.3 | Yes. The ceiling stays high. Experiment 5 is limited to "counting" |
| 13 | ReqAuth is not enforced for ECDH or KDF | Experiment 4a succeeds without authorization | Yes. That is the answer to review question 2, and experiment 4c is the fallback design |
| 14 | The CheckMac copy into TempKey (slot 5, ReadKey = 0) has a side effect we did not foresee | A command after an authorization behaves oddly | Probably. Slots 3 and 5 at risk; the rest not |
| 15 | NoMac on slots 4 and 5 blocks something needed (for example the GenDig in a PIN change) | The encrypted write of slot 4 fails | Yes. Slot 4 keeps its first value for ever |
| 16 | Counter0 is run to the ceiling and the seed is lost | Slot 4 answers with an execution error | Slots 3, 4, 5 dead. The rest works |
| 17 | Someone locks a lockable slot by accident | Bytes 88-89 change; the configuration hash changes | Yes. The slot keeps its current contents |
| 18 | Someone regenerates slot 0 by accident (GenKey mode `04`) | The public key changes | Yes, with a new key. Old signatures no longer verify against it |
| 19 | Someone writes byte 84 or 85 with UpdateExtra | The configuration hash changes | Yes. ChipMode bit 0 = 0, so the address does not move |
| 20 | The data-lock CRC cannot be made to match | Step 9, both tries fail | Yes. The chip stays as after step 4 until a person decides |
| 21 | Power fails during a lock | Read the lock byte | Yes. See steps 4 and 9 |
| 22 | The watchdog (0.7 s minimum) cuts a long sequence | Status `EE`, or a wake answer in the middle | Yes. Split the sequence with idle |
| 23 | One chip is not enough: a question needs the opposite setting (clear ECDH, KdfIvLoc = `F0`, a ceiling key behind the PIN) | The experiment cannot be set up | Yes for the rest. The opposite setting needs a breakout, which the plan already asks for (six ATECC608B) |
| 24 | The project comes to rely on this chip as if it were a product | Someone quotes a result from it as a security property of Stick A | The OTP text says what it is. Results here are about the chip's behaviour, not about a product configuration |

---

## G. Open points

Strict list. Each of G1 to G6 affects a byte. G7 to G10 affect a command or
the procedure.

| # | What is not confirmed | Bytes | Recommended | Alternative |
|---|---|---|---|---|
| G1 | **ChipOptions bit 3.** DS-A says bits 3-7 must be zero. TFLX defines bit 3 (clear a health-test failure after the failing command) and sets it; CAL's test configuration sets it. No 608B document seen | 90 | `0E` | `06` |
| G2 | **Forced encryption for both ECDH and KDF**, with the "iv" escape left open. This is a decision more than a doubt: it is the one choice that removes something the brief asked for (clear ECDH output). Not confirmed: whether a "clear" request under the forced setting returns ciphertext or an error | 91; 72-74 | `65`; `00 69 76` | `60` (caller chooses, H6 cannot be shown); `F0 00 00` (escape closed, no positive control) |
| G3 | **Slot 9 as a counter-match slot that needs an encrypted write.** Supported by one sentence in DS-A 2.2.3 and one note under table 2-8. Every Microchip configuration seen uses a clear-writable slot. Also unknown: what happens if the ceiling is set below the count | 38-39 | `0F 4A` | `0F 0F` (anyone can move the ceiling; "raise only with a key" cannot be tested) |
| G4 | **Slot 5 ReadKey = 0** (CheckMac copy). DS-A warns against zero unless the copy is wanted. How the copy interacts with ReqAuth on the same slot is not documented | 30 | `90` | `9F` (no copy; experiment 4c lost) |
| G5 | **A private key in a 72-byte slot, and the latch.** DS-A 2.1 says "all slots can be used for private or secret keys". No reference configuration does it. The latch setting itself matches CAL's test configuration | 48-49, 124-125, 69 | `85 20`, `73 10`, `86` | `0F 0F`, `3C 00`, `00` (slot 14 becomes a data slot; experiment 10 lost) |
| G6 | **NoMac on slots 4 and 5.** Its effect on KDF, on the SHA command's HMAC mode and on the PIN-change GenDig is not documented. CAL's encrypted write is written to work either way | 28, 30 | `BF`, `90` | `AF`, `80` |
| G7 | **The data-lock summary.** Its make-up comes from one paragraph of DS-A 11.10; no code that computes it was found. The factory content of an unwritten slot is not documented (`FF` assumed, then `00`). The byte order of the summary in the Lock command (low byte first, as the frame CRC) is confirmed only by MBED, not by Microchip. A wrong summary is safe: the chip refuses | none | Step 9 as written | Write slot 15 too; never mode `81` without a person deciding |
| G8 | **Whether the 608B gates ECDH, KDF and GenDig with ReqAuth, and counts KDF, GenDig and CheckMac against LimitedUse.** Not in any document. It is what this chip is for. Slot 3's key is made before the data lock so that a "no" cannot leave the slot empty | none | Experiments 4 and 5 | - |
| G9 | **Command encodings where sources disagree.** HKDF message length: datasheets say bits 25-31 of the details, CAL uses the whole top byte. PRF "second half in clear": DS-A says codes `10`/`11`, TFLX and CAL say `01`. CheckMac mode for authorization: DS-A contradicts itself, CAL uses `01`. In each case the library is followed | none | As in section A | - |
| G10 | **No 608B-specific document was read for any bit.** AN says no new configuration bits were added. The full 608B datasheet is under NDA. Everything here is 608A text, a 608A TrustFLEX datasheet and the library | all | Have the 128 bytes checked against the 608B datasheet from Microchip before step 4 (review question 13) | - |

Considered and not done, because they add risk at the one step that cannot be
repeated:

- Starting Counter1 just below its maximum, so that "what happens at the
  maximum" costs minutes instead of half a day. The library can encode it
  (`calib_write_config_counter`). The counters are left at the factory zero.
- Power-on self test (ChipOptions bit 0). It adds a wake delay (DS-B) and the
  `SelfTest` command can be run on demand.
- The 10-second watchdog (ChipMode bit 2). Microchip advises against it and
  no planned sequence needs it.
- SecureBoot. It would take two more slots and no open question asks for it.
