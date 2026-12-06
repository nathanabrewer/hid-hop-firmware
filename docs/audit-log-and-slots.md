# FIDO2 key slots and signing audit log: design

Status: design only, 2026-11-08. Nothing here is implemented. It targets the
`fido2-lab` firmware (NCS 2.5, nRF52840, Raytac MDBT50Q-CX-40) and the iOS
`SecurityKeyManager` / `KeySlotProtocol` code that already exists.

## 1. Goals and non-goals

Goals:

- Eight key slots the user can understand in the app: empty, loaded or active.
  Slot names live on the phone. The user can create, select and delete slots,
  and every change needs a press of the dongle's button.
- A durable flash log of every MakeCredential and GetAssertion. The phone can
  read it, place each entry in time and spot missing entries.
- Signing policies: logging on/off, overwrite or stop when full, require the
  phone nearby, approve on the phone. Changing a policy needs a button press.
- BLE access only from a bonded, authenticated app session.

Invariants (each has a test, see section 11):

1. No FIDO root, private scalar or credential nonce leaves the dongle on any
   transport. No log record contains key material.
2. In the default configuration, a signature leaves over USB only after its log
   record is durable in flash. If the write fails, the request fails.
3. No BLE, mesh or serial command can stand in for a physical press. A phone
   approval is an extra condition. It never replaces the press.
4. Only the FIDO worker thread touches the Rust statics (`ENDPOINT`, `KEYS`)
   and the key-store flash.

Non-goals: tamper-evident logging against an attacker who can reflash the
firmware or reach SWD. Such an attacker can rewrite the whole log, and the
roots sit in plain flash anyway (see `docs/FIDO2.md`). Proximity proof: "phone
nearby" means "within BLE range with a live session", and a relay can extend
that.

## 2. What exists today (verified in source)

- `src/fido2_usb.c` loads one root from settings key `fido/root0` and calls
  `hidhop_fido_set_keys(roots, 0x01, 0)`. Slots 1-7 are never populated. The
  worker thread owns all Rust calls. A button press sets `touch_pending`.
- `fido/ffi`: `KEYS` and `ENDPOINT` are `static mut`, and access is serialized
  only by convention. `hidhop_fido_generate_master(random, slot, out)` always
  passes `contribution = None`.
- `fido/authenticator`: the credential ID is 50 bytes:
  `[0x01 version, slot, nonce32, mac16]`. Only the active slot's root is tried.
  `parse()` skips `user.name`. `respond()` returns only a status and CBOR, with
  no structured outcome.
- `fido/core`: a request that needs a touch is parked. Timeout (30 s), CANCEL,
  INIT and `reset()` clear it silently, so nothing above can log them.
- Flash (`raytac_mdbt50q_cx_40.dts`): `config` at 0xE0000 (4 KB) and `storage`
  at 0xE1000-0x100000 (124 KB, 31 pages). The built `.config` shows
  `SETTINGS_NVS` with `SECTOR_COUNT=8`, so settings use only
  0xE1000-0xE9000. The other 23 pages are unused. BT bonds, mesh state (mesh
  stores sequence numbers often) and `fido/root0` all share that 32 KB NVS.
- BLE: `CONFIG_BT_L2CAP_TX_MTU=65` (62-byte notifications).
  `CONFIG_BT_MAX_CONN=2`, `CONFIG_BT_MAX_PAIRED=3`.

## 3. Current security weaknesses the design depends on fixing

These are in the legacy command service (F8B34000). The new FIDO service
(section 7) has its own checks and does not accept a legacy session. But it
shares the pairing and bonding layer, and the legacy service can inject
keystrokes into the host, so these fixes come first.

| # | Weakness | Where | Fix |
|---|---|---|---|
| W1 | `CMD_SET_PIN` needs no session. Length 0 clears the PIN, then `VERIFY_PIN` succeeds because "no PIN" means success. Anyone in radio range gets a full session and can type on the host. | `security.c` `auth_exempt_commands`, `protocol.c` `handle_set_pin`, `config.c` `config_verify_pin` | Remove SET_PIN from the exempt list. Changing or clearing the PIN needs a session plus a button press. "No PIN" must never create a session. |
| W2 | The command characteristic is `BT_GATT_PERM_WRITE`, with no encryption ("temporarily" for debugging). | `ble_hid_service.c` | `BT_GATT_PERM_WRITE_AUTHEN`. |
| W3 | The security level check in `security_changed_cb` is `#if 0`. Pairing is Just Works: `auth_cb` has no passkey callback, `SMP_SC_ONLY=n`, `BONDING_REQUIRED=n`. The link is not protected against MITM. | `ble_hid_service.c`, `prj.conf` | `CONFIG_BT_SMP_SC_ONLY=y`, a `passkey_display` callback and a bondable window (section 7.1). |
| W4 | One global session for two connections, so a second connection inherits the first one's session. | `security.c` | Keep sessions per `bt_conn`. |
| W5 | `CMD_REBOOT` and the GPIO, RC and mode reads are handled in `main.c` before `protocol_process_command`, so they skip the auth check. | `main.c` `ble_command_handler` | Run the auth check before the special-case switch. |
| W6 | The default PIN is 123456, stored in plaintext in the `config` partition. `security_verify_response` accepts any response (stub). | `config.c`, `security.c` | Replace with the HMAC session (7.2). Deprecate the PIN as the root of trust. |
| W7 | `CONFIG_BT_DEBUG_SMP=y` in `prj.conf`. | `prj.conf` | Turn it off outside lab builds. |

## 4. Flash layout and wear

### 4.1 Verify the map before anything else

The DTS comment says "Nordic Open DFU bootloader at 0x0-0x1000". On Nordic's
own dongle, the Open Bootloader puts the MBR at 0x0 and the bootloader itself
at 0xE0000-0xFE000, with settings at 0xFF000. If the Raytac unit uses that
loader, today's `config` and `storage` partitions overlap it. Before
allocating anything, read `UICR.NRFFW[0]` (0x10001014) and dump 0xE0000-0xFFFFF
from a real unit. The layout below assumes the check shows no bootloader above
0xE0000. If one is there, the whole map must move below 0xE0000 by shrinking
`slot0`, and the existing `config` code is already broken on deployed units.

### 4.2 Proposed Raytac partitions

| Partition | Start | Size | Use |
|---|---|---|---|
| `config` | 0xE0000 | 4 KB | unchanged |
| `storage` | 0xE1000 | 0x11000 (68 KB) | settings NVS (still 8 sectors = first 32 KB; shrinking the partition does not move data) |
| `fido_keys` | 0xF2000 | 0x2000 (2 pages) | A/B key-store pages |
| `fido_log` | 0xF4000 | 0xA000 (10 pages) | audit ring |
| reserved | 0xFE000 | 0x2000 | left erased (bootloader settings/MBR params on other loaders) |

The XIAO overlay already moves `storage` to 0xDB000-0xF4000. There, carve
storage 0xDB000/0xD000, `fido_keys` 0xE8000/0x2000 and `fido_log`
0xEA000/0xA000.

Why not keep everything in settings NVS:

1. 200 records of about 72 bytes each (record plus NVS ATE) is 14 KB of live
   data. Settings NVS has 28 KB usable (one sector is reserved for garbage
   collection), and that space is shared with BT bonds and mesh sequence writes.
   GC churn and a full NVS would break bonding.
2. Deleting from NVS is logical. The old root bytes stay in flash until GC
   erases that sector. A dedicated A/B key page gives a real erase on delete.

### 4.3 Key store (`fido_keys`)

Each page holds one complete copy. A write goes to the other page, which is
already erased. The firmware verifies it, then erases the old page.

```
off  size  field
0    4     magic "HHKS"
4    1     format = 1
5    1     occupied bitmask
6    1     active (0-7, 0xFF if none)
7    1     reserved
8    4     generation (u32 LE, +1 per write)
12   8x48  slot[i]:
             0  32  root
             32  4  tag (random u32 from the CSPRNG at creation; public, lets the phone tie a name to this key)
             36  4  created_boot
             40  1  flags (bit0: phone contribution mixed in, bit1: imported, bit2: migrated from fido/root0)
             41  7  reserved (0xFF)
396  4     crc32 over 0..395
```

On boot the firmware takes the valid copy with the highest generation. If power
is lost between the write and the erase, two valid copies remain and the newer
one wins. Migration: if `fido_keys` is empty and `fido/root0` exists, write
slot 0 (flag `migrated`), then call `settings_delete("fido/root0")`. The old
value stays physically in NVS until that sector is garbage-collected. This is
stated in the release notes, not hidden.

### 4.4 Log ring (`fido_log`): 10 pages of 32 records of 128 bytes

Slot 0 of each page is a page header, so each page holds 31 records. There are
310 record slots in all. One page is always kept erased ahead of the write
position, so a page erase never sits in a signing path. Retained history is
therefore between 248 (8 full pages) and 279 records.

Page header (128 bytes, only the first 32 used):
`"HHLG"`, format u8 = 1, reserved u8[3], `epoch` u32 (random, set when the log
is created, new on factory reset), `page_counter` u32 (monotonic),
`first_seq` u32, `erase_count` u32, reserved, crc32.

Record (128 bytes, little-endian, written once):

```
off  size  field
0    1     magic 0xA7 (0xFF = empty slot, 0x00 = invalidated after a torn write)
1    1     record version = 1
2    1     op: 0x01 MakeCredential, 0x02 GetAssertion, 0x03 GetAssertion silent (up=false),
               0x10 slot create, 0x11 slot erase, 0x12 slot select,
               0x20 policy change, 0x30 time anchor, 0x31 override used,
               0x32 suppressed summary (rate-limited events)
3    1     result: 0 approved, 1 timeout, 2 cancelled (CTAP CANCEL / INIT / USB reset),
               3 refused (phone refused or policy), 4 no credentials,
               5 approved silently (UP=0), 6 excluded (excludeList hit), 7 internal error
4    4     seq (u32, never reused within an epoch)
8    4     boot counter
12   6     uptime ms (u48 from k_uptime_get(); does not wrap like k_uptime_get_32)
18   1     slot (0-7, 0xFF)
19   1     flags: b0 RP truncated, b1 user truncated, b2 phone session present,
               b3 phone approved, b4 override, b5 button pressed, b6 log-before-response
20   1     repeat count (1-255; coalesced identical events)
21   1     original RP length (capped at 255)
22   1     RP bytes stored (0-48)
23   1     user name bytes stored (0-32)
24   8     credential fingerprint = SHA-256(credential ID)[0..8]; zero if none
32   48    RP ID, UTF-8; if longer than 48 bytes, keep the rightmost 47 bytes cut on a
               character boundary, prefixed '~' (the registrable domain is at the end)
80   32    user.name (MakeCredential only), UTF-8, leading bytes kept, cut on a
               character boundary
112  12    detail: [0] CTAP status, [1] allowList length, [2] reason
               (0 none, 1 no phone, 2 phone refused, 3 log full, 4 rate-limited,
               5 approval timeout), [3..12) per-op data (policy old/new flags,
               slot tag, active-after-erase, time-anchor unix ms + tz)
124  4     crc32 over 0..123
```

The credential ID is public: the relying party stores it. Its hash tells the
user which registration a sign-in used. It reveals nothing about the root. The
log never stores the nonce, the MAC part of the ID, the clientDataHash or the
signature.

Recovery at boot: read the 10 headers. The valid header with the highest
`page_counter` is the head page. Scan it for the first slot that is 0xFF. If a
slot is neither 0xFF nor CRC-valid, the write was torn. Zero its magic (a
second write to the word is allowed and only clears bits), skip it, and advance
`seq` by one so the app sees a gap. `next_seq` is the last valid seq + 1
(+1 per torn slot).

### 4.5 Wear and timing

Figures from the nRF52840 product specification: 10,000 erase cycles per
4 KB page, page erase up to 85 ms, about 41 us per 32-bit word write, at most
2 writes per word between erases.

- A record is 32 words, so about 1.3 ms of write time (longer while MPSL
  shares time with an active BLE link).
- Each log page is erased once per 310 records. Lifetime: 10,000 x 310 = 3.1 M
  records. At 200 per day that is 42 years.
- Abuse case: a hostile host spamming silent probes (no press needed) against
  distinct RPs. Without limits this could wear out the partition in days. The
  mitigation has two parts. (a) Identical events within 60 s are merged into one
  record (`repeat`). (b) Records that need no press go through a token bucket
  (burst 30, refill 1 per 30 s). When the bucket is empty, silent signatures
  are refused, not signed without a record, and no-credential answers are only
  counted. The counts go into one `0x32` summary record. Worst case under
  constant attack: about 2,900 records per day, which is 3 years of wear.
  Requests that need a press are limited by the human pressing (timeouts take
  30 s each).
- `erase_count` sits in every page header. The phone warns at 8,000.
- The key store is erased a few times per slot change, which does not matter.
  Settings NVS gains one boot-counter write per boot and one ack write per
  sync.
- Erase timing: page erases happen only when no request is parked, on a page
  that is already one page ahead. The hot path only ever writes one record.

## 5. Interaction with the USB FIDO worker

### 5.1 Ownership

| State | Owner | Others reach it via |
|---|---|---|
| `ENDPOINT`, `KEYS` (Rust) | FIDO worker only | never |
| `fido_keys` flash, roots in RAM | FIDO worker only | `fido_ctl` message queue |
| `fido_log` flash | log module, `k_mutex log_lock` | worker appends; BLE reader thread reads |
| Public snapshot (occupied, active, op state, pending prompt, log head/oldest/ack, policy, stats) | worker writes | `k_spinlock`-protected copy, read by GATT handlers |
| Button router | ISR/workqueue → atomics | worker polls |

GATT handlers run on the BT RX thread. They never call Rust and never wait on
flash, with one exception: COMMIT (section 7.4). They validate the frame and
session, then `k_msgq_put(&fido_ctl, msg, K_NO_WAIT)`. The worker loop gains
one step after each `k_msgq_get(&rx, 20 ms)`: drain `fido_ctl` and apply
messages, but only when `!hidhop_fido_waiting()` and no CTAPHID transaction is
being assembled. A new `hidhop_fido_idle()` FFI call exposes that. A slot change
never lands between the prompt and the press, so the press signs with the slot
the prompt showed.

### 5.2 Rust changes (all `no_std`; authenticator stays `forbid(unsafe_code)`)

- authenticator: `inspect(roots, occupied, active, input) -> Result<Audit, u8>`
  does the parse and the credential lookup, with no signing. It also reads
  `user.name` (key 3). `Audit` is a fixed struct: op, status, slot,
  allow_count, cred_fp (from the public ID), RP tail and user head buffers
  already truncated, `up_requested`. `respond()` keeps its current behavior.
- core: `Ctap::abandoned(&mut self, reason)`, default no-op. The endpoint calls
  it exactly once when a parked request ends by timeout, CANCEL, INIT or reset.
  The FFI calls `keys.abandoned(Reset)` before `ENDPOINT.reset()` if a request
  is waiting. `Endpoint::deny(ctap)` answers a parked request with
  CTAP2_ERR_OPERATION_DENIED (0x27).
- ffi `Keys::ctap(request, touched)`:
  1. `inspect()`. On error, record a no-credentials, excluded or invalid
     outcome and return it.
  2. `verdict = hidhop_fido_gate(&audit, touched)`, implemented in C, which
     applies policy, phone presence, rate limit and strict-full: `PROCEED`,
     `NEED_TOUCH` (park; C stores the prompt and notifies the phone) or
     `REFUSE(reason)` (return 0x27).
  3. Sign with `respond()`.
  4. `hidhop_fido_audit(&audit_final) -> i32`. If it is not 0 (flash failure),
     wipe `out` and return 0x7f. This is invariant 2.
- ffi: `hidhop_fido_generate_master(random, contribution, contribution_len, slot, out)`,
  matching the iOS core's `hh_fido_generate_master`. Also `hidhop_fido_deny(output)`
  and `hidhop_fido_idle()`.
- The C-ABI test in `scripts/check_fido.sh` covers the `repr(C)` Audit layout
  (96 bytes) and the hooks.

### 5.3 The press gate in the worker

The worker keeps `touch_seen`, `phone_ok` and `request_id` (8 CSPRNG bytes per
parked request). A press counts only if it happens while a request is parked,
and not within 300 ms of the request parking (so a press meant for something
else does not land on a request that has just appeared). The worker calls
`hidhop_fido_touch()` only when `touch_seen && (phone_ok || !approve_required)`.

## 6. State machines

### 6.1 FIDO request

```
IDLE --CTAP Make/Get--> inspect --> gate
  gate PROCEED (silent, up=false)   -> sign -> log(result 5) -> respond -> IDLE
  gate REFUSE(reason)               -> log(result 3, reason) -> 0x27 -> IDLE
  gate NEED_TOUCH                   -> PARKED{id, rp, slot} -> notify phone PROMPT
PARKED
  button (after 300 ms guard)       -> touch_seen
  phone APPROVE(id)                 -> phone_ok
  phone REFUSE(id)                  -> deny -> log(3, phone refused) -> IDLE
  long hold >= override_hold_s, phone absent, override allowed
                                    -> phone_ok, flag override (log 0x31 + entry)
  touch_seen && (phone_ok || !approve)  -> sign -> log(0) -> respond -> IDLE
  30 s                              -> log(1 timeout, or 3 + reason if waiting on the phone) -> IDLE
  CANCEL / INIT / USB reset         -> log(2) -> IDLE
```

`require_phone`: if no trusted session exists when the gate runs, the request
still parks, so an iPhone app in the background has 30 s to reconnect. It
completes only once a session appears and the button is pressed. Otherwise it
ends as refused, reason "no phone". `approve_on_phone` implies
`require_phone`.

Strict mode: "full" means unacknowledged records >= 248 (the guaranteed
retention). When full, every gate returns REFUSE(log full). These refusals
cannot be logged, so they are counted in RAM and shown in the extended status.
The phone clears the condition by reading and acknowledging the log. This is a
deliberate fail-closed choice: a host that triggers timeouts on purpose can
fill the log and block signing until the next sync.

Log off: no FIDO records are written. Slot and policy changes are still logged,
so the log shows when logging was turned off.

### 6.2 Slot or policy operation (one at a time, owned by one connection)

States as reported in byte 5 of the 8-byte metadata (`state`):

| Value | State | Meaning |
|---|---|---|
| 0 | IDLE | nothing pending |
| 1 | WAIT_TOUCH | BEGIN accepted; press the button within 30 s |
| 2 | ARMED | pressed; owner must send chunks/COMMIT within 10 s |
| 3 | APPLYING | worker writing flash |
| 4 | UNAVAILABLE | op owned by another connection, or the last op expired or was cancelled (sticky for 5 s or until the owner reads it) |

```
IDLE --BEGIN (session, valid slot, no FIDO request parked)--> WAIT_TOUCH
WAIT_TOUCH --button--> ARMED
WAIT_TOUCH --30 s / CANCEL / owner disconnect / FIDO request parks--> UNAVAILABLE
ARMED --CHUNK idx 0 then 1 (only if BEGIN declared material)--> ARMED
ARMED --COMMIT (all chunks present)--> APPLYING --worker ok--> IDLE (+ log record)
ARMED --10 s / CANCEL / disconnect--> UNAVAILABLE
```

If a FIDO request parks while an operation is in WAIT_TOUCH, the operation is
cancelled. The next press belongs to the sign-in the browser is showing, and
the app tells the user to retry.

Effects applied by the worker:

- generate: `sys_csrand_get(32)`, then `generate_master(random, contribution?, slot)`.
  Write the key page with a new tag, call `set_keys`, wipe the buffers, log
  `0x10` with the tag and the contribution flag.
- erase: clear the root and write the page (the old page is erased, so the root
  is physically gone). If it was the active slot, the new active slot is the
  lowest occupied one, or 0xFF if none. The iOS metadata check rejects an
  unoccupied active slot, and the record carries the new active slot.
- select: set active, write, log.
- policy: write `fido/policy` in settings and log old/new flags.

## 7. BLE protocol

### 7.1 Pairing and trust

- LE Secure Connections only, IO capability DisplayOnly. The dongle "displays"
  the passkey by typing six digits plus Enter over its USB keyboard. This is
  what the iOS app's instructions already describe.
- Bondable only during a pairing window: hold the button 2 s when idle, then
  30 s, one bond. Outside the window, pairing requests are rejected.
- Weakness: a malicious host sees the passkey it types and could pair its own
  Bluetooth radio within the window. Pair on a trusted computer. The app lists
  bonds, and a new bond is logged as a policy-class record.
- Trusted phone: during first setup, after a button-confirmed ENROLL, the phone
  writes a 32-byte `K_app` it generated (Keychain, this-device-only). The dongle
  stores it in settings `fido/app/<identity-addr>`, up to 2 phones. `K_app` is
  needed because an OS-level iOS bond can be used by any app on that phone.

### 7.2 Auto-session for a trusted bonded phone

On every connection the app runs, with no user action:
`HELLO(app_nonce16)` → notify `CHALLENGE(dongle_nonce16)` →
`PROVE(HMAC-SHA256(K_app, "HIDHOP/session/v1" ‖ dongle_nonce ‖ app_nonce ‖ peer_identity_addr)[0..16])`.
The firmware checks the HMAC in constant time, and only on an L4
(SC + MITM) link whose bond identity matches the enrolled `K_app`. The session
belongs to that `bt_conn` and ends on disconnect. "Phone present" means at
least one live session.

### 7.3 GATT service F8B34100-6E8B-4B5A-9F3E-2C1D4A8E7F00

| UUID suffix | Properties | Permission | Notes |
|---|---|---|---|
| 4101 command | write (with response) only, no read (iOS checks this) | `WRITE_AUTHEN`; handler also requires L4 + session | frames below |
| 4102 info | read | `READ_AUTHEN` (the read is what makes iOS pair); L4 bond, no session needed | exactly 8 bytes, version 2, the existing iOS layout |
| 4103 status-ext | read | `READ_AUTHEN` + session | 68 bytes, below |
| 4104 events | notify | CCC `WRITE_AUTHEN`; sent only to session connections | needs ATT MTU >= 132 |

Build changes: `CONFIG_BT_L2CAP_TX_MTU=247`, `CONFIG_BT_BUF_ACL_RX_SIZE=251`,
`CONFIG_BT_BUF_ACL_TX_SIZE=251`, data length extension on. iOS negotiates 185
or more. If the MTU is below 132, the dongle refuses HELLO with 0x87.

Info, as built (version 3, 11 bytes; docs/FIDO2.md, key slots, has the
contract): `[3, 11, occupied, active|255, backend=1, state 0-4, pending_slot|255,
storage_error, op, begin_id u16 LE]`. The earlier 8-byte version 2 layout is no
longer sent.

Status-ext, 76 bytes, little-endian (Read Blob handles it at any MTU):

```
0   ver = 1            1  slots = 8        2  occupied        3  active
4   state              5  pending_slot
6   storage flags (b0 keys err, b1 log err, b2 strict-full, b3 legacy root migrated)
7   policy flags (b0 log on, b1 strict, b2 require phone, b3 approve on phone, b4 override allowed)
8   override_hold_s    9  b0 this conn has session, b1 phone present
10  boot u32           14 uptime_ms u48    20 next_seq u32    24 oldest_seq u32
28  ack_seq u32        32 epoch u32        36 capacity u16    38 refused_full_count u16
40  suppressed_count u16                   42 max page erase_count u16
44  tag[8] u32 (0 for empty slots)
```

Command frames: `[version, op, slot, payload...]`. Versions 1 and 2 are exactly
what iOS sends now. New ops use version 3 with slot 0xFF where no slot applies.

| Op | Ver | Frame | Press | Notes |
|---|---|---|---|---|
| 0x10 LOAD | 1 | `[1,0x10,slot]` + 2 chunks | yes | rejected by default with 0x85 (section 10, Q1) |
| 0x11 CHUNK | 1/2 | `[v,0x11,slot,idx,16 bytes]` | - | idx 0 then 1, only in ARMED |
| 0x12 COMMIT | 1/2/3 | `[v,0x12,slot]` | - | ATT response held until applied (7.4) |
| 0x13 GENERATE | 2 | `[2,0x13,slot,with_contribution 0/1]` | yes | slot must be empty |
| 0x20 ERASE | 1 | `[1,0x20,slot]` | yes | slot must be occupied |
| 0x30 SELECT | 1 | `[1,0x30,slot]` | yes | slot must be occupied |
| 0x7F CANCEL | any | `[v,0x7f,slot]` | - | always accepted from the owner |
| 0x40 SET_POLICY | 3 | `[3,0x40,0xFF,flags,override_hold_s]` | yes | COMMIT `[3,0x12,0xFF]` |
| 0x41 ENROLL_APP | 3 | `[3,0x41,0xFF]`, then CHUNK x2 = K_app | yes | allowed without a session only on a link bonded in this pairing window |
| 0x50 TIME_SYNC | 3 | `[3,0x50,0xFF,unix_ms u64,tz_min i16]` | no | first per boot (or more than 24 h since the last) writes a 0x30 anchor record; notifies ANCHOR |
| 0x51 LOG_READ | 3 | `[3,0x51,0xFF,from_seq u32,max u8 (1-32)]` | no | streams LOG_ENTRY, then LOG_END |
| 0x52 LOG_ACK | 3 | `[3,0x52,0xFF,seq u32]` | no | persists `fido/log_ack`; frees strict-mode space |
| 0x60 DECIDE | 3 | `[3,0x60,slot,request_id 8,1 approve / 0 refuse]` | no | must match the current parked request |
| 0x70 HELLO / 0x71 PROVE | 3 | `[3,0x70,0xFF,nonce16]` / `[3,0x71,0xFF,mac16]` | no | 7.2 |

ATT application errors (write responses): 0x80 busy or other owner, 0x81 wrong
state, 0x82 slot invalid for the op, 0x83 no session or link too weak,
0x84 storage failure, 0x85 not supported, 0x86 malformed, 0x87 MTU too small.

Events (notifications on 4104, byte 0 = type):

- `0x01 PROMPT [id 8][op][slot][rp_len][rp ≤48][user_len][user ≤32][needs b0 press, b1 phone]`.
  The phone shows "Sign in to {rp} with {slot name}?"
- `0x02 PROMPT_DONE [id 8][result][reason]`
- `0x03 LOG_ENTRY [record 128 bytes as stored, CRC included]`
- `0x04 LOG_END [next_seq u32][oldest_seq u32][epoch u32]`
- `0x05 ANCHOR [boot u32][uptime_ms u48][seq u32]`
- `0x06 CHALLENGE [dongle_nonce 16]`
- `0x07 OP_STATE [state][pending_slot]`, so the app can stop polling. iOS
  polling keeps working.

Notifications are sent from a dedicated workqueue with `bt_gatt_notify_cb`.
Each completion releases the next record. Log reads take `log_lock`, read with
`flash_read` and check the CRC.

### 7.4 COMMIT acknowledgement

iOS treats the COMMIT write response as success. Zephyr 3.4 cannot defer an ATT
write response, so the COMMIT handler waits on a semaphore for the worker's
result, for at most 1.5 s, and blocks the BT RX thread while it waits. If the
wait runs out, the response is 0x84 and the app refreshes. The worker applies
COMMIT within one 20 ms loop unless a P-256 signature is running (tens of ms).
The alternative is to return at once and have the app confirm by reading the
info characteristic. That is cleaner, but iOS would need a change.

## 8. Timestamps on the phone

The dongle has no RTC, and LFCLK is the internal RC oscillator
(`CLOCK_CONTROL_NRF_K32SRC_RC`, roughly ±500 ppm calibrated). Uptime drifts by
up to about 1.8 s per hour.

- Same boot as an anchor: `t = anchor_unix + (uptime - anchor_uptime)` ± 0.05%
  of the gap. Show it as exact to the minute.
- Boot without an anchor, between anchored boots A < k < C: lower bound = A's
  boot start + A's last seen uptime + uptimes of any boots between + the
  entry's uptime. Upper bound = C's boot start minus the last seen uptimes of
  boots between k and C, minus (k's last uptime - entry uptime). Show it as
  "between X and Y".
- After the newest anchor: lower bound from the anchor, upper bound "now".
- Gaps: a missing seq between records the app holds means a torn write or a
  merge; the app says so. `oldest_seq > last_synced + 1` means N entries were
  overwritten before this sync. A new `epoch` means a new log, such as after a
  factory reset.
- Phone time is trusted only for display. A lying phone can only mislabel times.

## 9. Policies and override

Settings key `fido/policy`: `{ver=1, flags, override_hold_s=8}`. Defaults: log
on, overwrite, require phone off, approve off, override allowed. Every change
goes through SET_POLICY: press, then logged.

Override for "require phone": holding the button for `override_hold_s` while a
request is parked and no phone is present approves that one request. It writes
an `0x31` record and sets flag b4 on the request record. Be candid about the
limit: require-phone protects against someone using a stolen dongle without the
phone. The override weakens that to "unless they know to hold the button", so
it can be turned off, at the price of lockout if the phone is lost. Recovery
then means pairing a new phone (pairing window, a physical gesture) and
enrolling it.

Button router (one place, replacing the two handlers in `main.c` and
`fido2_usb.c`):

1. FIDO request parked → press goes to it; a long hold may override.
2. Else, an operation in WAIT_TOUCH → press goes to it.
3. Else, passkey pending → the dongle types the passkey.
4. Else, a 2 s hold → pairing window.
5. Else, a short press → disconnect BLE (current behavior).

Today a press intended for a slot operation would disconnect the phone.

## 10. Open questions

1. LOAD (exact import): the iOS UI offers it. The requirement says
   dongle-generated roots. An imported root is known to the phone and crosses
   BLE. The proposal is to reject it unless built with
   `HIDHOP_FIDO_ALLOW_IMPORT`, and to hide it in the app. Confirm.
2. Should GetAssertion accept credentials from any occupied slot (the slot byte
   is in the credential ID), leaving "active" to mean "used for new
   registrations"? That is friendlier, but it changes what "select" means, and
   the iOS copy says only the active slot signs.
3. Silent probes (`up=false`) produce real UP=0 signatures. Should they count
   against require-phone and approve-on-phone? The proposal is no (browser
   preflight would break), but log and rate-limit them.
4. Storing user names: is plaintext in flash acceptable, or should there be a
   policy bit to omit them?
5. Raytac flash map and bootloader location (4.1), and which pin the button is
   on (P0.18 is the reset pin; the DTS now declares P1.06 too).
6. Override default: allowed with an 8 s hold, or off?
7. COMMIT ack: hold it in the handler (7.4), or change iOS to confirm by reading?
8. How many trusted phones (proposed 2), and does enrolling a second phone need
   the first phone's session as well as the press?
9. Does the legacy PIN survive once the HMAC session exists, or is it removed?

## 11. Test plan

Host (no hardware):

- authenticator: `inspect` fields. RP tail truncation at UTF-8 boundaries
  (multi-byte at the cut, exactly 48, 253 bytes). `user.name` absent, long or
  non-UTF-8. `cred_fp == SHA-256(id)[..8]`. No `Audit` field can hold root
  bytes: check structurally, plus a test that fills roots with a marker pattern
  and searches the serialized audit and log record for it.
- core: `abandoned` fires exactly once for timeout, including clock wrap,
  CANCEL, INIT supersede and reset. It never fires for completed requests.
  `deny` answers 0x27 and clears the request.
- ffi: an audit hook returning an error gives `[0x7f]` and the output buffer
  holds no DER bytes. Gate verdicts PROCEED, NEED_TOUCH and REFUSE.
  `generate_master` with and without a contribution matches the iOS core's
  vectors.
- C log module on `native_posix` with the flash simulator: append, wrap,
  pre-erased spare, header recovery. Power cut at every word of a record and
  of a header, using a simulator hook. Seq is monotonic across reboots.
  Merging, token bucket, strict-full, ack persistence, epoch on reset.
- Key store: power cut between the new-page write and the old-page erase
  (newest wins). After erase, a raw scan of `fido_keys` finds no old root.
  Migration from `fido/root0`.
- Shared vectors: add slot, policy, log and session frames to
  `hidhop-core/fixtures/commands.tsv` and `responses.tsv`. Firmware C tests
  and `KeySlotProtocolTests.swift` both consume them. Swift tests: record and
  CRC parsing, status-ext parsing, time back-computation (exact, windows,
  drift).

Hardware (Raytac, then XIAO):

- python-fido2 register, sign, wrong RP (no credentials), let it time out,
  Ctrl-C (CANCEL), silent probe. A `bleak` script reads the log and checks
  each record and seq.
- Unplug and replug during a 1,000-iteration signing loop, 300 times on a
  switched USB hub. Check for no duplicate seq, gaps only where expected, and
  that no signature was received without a record.
- Bus timing: logic analyzer or a log of keepalive intervals while BLE is
  connected and pages are erasing. Keepalives must stay at 100 ms or less.
- iOS: generate (none, phone randomness, custom), select, erase the active
  slot, cancel at each stage, disconnect at each stage. A second phone sees
  state 4.
- Negative: nRF Connect without a bond → all writes 0x83. Just Works attempt →
  rejected. Bonding outside the window → rejected. Legacy SET_PIN length 0
  without a session → rejected. A FIDO request while a slot operation waits →
  the operation is cancelled and the press goes to the request.
- Policies: phone off with require-phone → refused, logged "no phone". Approve
  and refuse on the phone. Override hold. Strict mode fills and then blocks;
  LOG_ACK unblocks.
- Flash dump with `nrfjprog --memrd`: the log partition has no 32-byte window
  equal to any root, and the erased key page is all 0xFF.

## 12. Implementation phases

0. Verify the bootloader, flash map and button pin on hardware. Fix the BLE
   baseline: W1-W5 and W7, SC-only pairing, passkey typed over USB, pairing
   window, per-connection sessions, button router. Exit when the negative BLE
   tests pass.
1. Rust: `inspect`/`Audit`, `abandoned`, `deny`, gate and audit hooks,
   `generate_master` with a contribution. Host tests and the ABI test.
2. Flash: partitions, key store with migration, log ring, boot counter,
   fail-closed audit in the worker. USB only. A read-only serial dump exists
   only in lab builds, for bench checks. Run the power-cut tests.
3. GATT service F8B34100 with the existing iOS frames (LOAD disabled), the
   state machine and the COMMIT ack. iOS adds the HELLO/PROVE session, ENROLL,
   slot tags and phone-side names.
4. Log over BLE: TIME_SYNC, LOG_READ/ACK, events. iOS log view with time
   windows and gap reporting.
5. Policies: require phone, approve on phone, override, strict mode. PROMPT UI
   on iOS.
6. Review: an independent read of the gate, button router and session code,
   then a soak test.

## Appendix: iOS and firmware mismatches found

1. The firmware has no F8B34100 service. The whole slot protocol exists only on
   iOS.
2. iOS tells users to hold the button 2 s to pair and expects the dongle to type
   a passkey. The firmware has no pairing window or passkey callback, uses Just
   Works, is always bondable, and a short press disconnects BLE. A press to
   approve a slot operation would drop the phone.
3. iOS offers LOAD (exact key import). The requirement says dongle-generated
   roots.
4. The firmware's `hidhop_fido_generate_master(random, slot, out)` has no
   contribution parameter. iOS core has
   `hh_fido_generate_master(random, contribution, len, slot, out)`.
5. iOS has no app-level session. This design requires one for writes.
6. iOS has no slot names or slot tags. Names keyed only by slot index go stale
   after erase and re-create.
7. iOS has no log, policy, time sync, approve UI or event subscription.
8. iOS treats the COMMIT write response as success. The firmware must hold that
   response until flash is written, or iOS must confirm by reading.
9. The iOS metadata parser accepts only version 1 or 2 and exactly 8 bytes, so
   new fields need the new 4103 characteristic.
10. The meaning of states 0-4 is implied by iOS but defined nowhere. Section 6.2
    defines it.
11. Erasing the active slot: the metadata check forces the firmware to pick a
    new active slot. iOS does not tell the user.
12. iOS relies on reading the info characteristic to trigger pairing, so the
    characteristic must use `READ_AUTHEN`. The legacy service uses no
    encryption at all.
13. The existing `fido/root0` becomes slot 0 (shown as "Slot 1, Active").
    Nothing in iOS explains the migrated key.

## Owner decision (2026-11-08): transparency by default

The audit log defaults to ON and records the requesting site, shown by its
readable domain wherever that can be resolved. Nothing is hidden by default.

- **Resolving the name.** MakeCredential gives the plaintext `rp.id`;
  GetAssertion gives only `rpIdHash`. Store an `rpIdHash -> rp.id` map at
  registration (discoverable credentials already carry it) so later logins
  resolve to the real domain. The phone app carries a dictionary of common
  domains to resolve sites registered elsewhere; anything unresolved is shown
  as the hash, never a guess.
- **Scope.** The authenticator receives the registrable domain only, never the
  full URL or page path, and never the challenge.
- **Private/Incognito.** CTAP gives the authenticator no signal about private
  browsing, and the same `rpIdHash` is sent regardless. Logging is therefore
  identical in private mode; any suppression is a deliberate user toggle, never
  automatic.
- **Owner controls (opt-in to log less).** Logging off; stop resolving names;
  clear the log. Reduced logging is always a choice the owner makes, never the
  default.

### Owner control of the log, and stricter builds (2026-11-08)

Two copies exist and the owner controls their own:

- **Phone history (owner's copy).** The full, synced history lives on the
  owner's phone. They may delete any entry or any site at any time; it is their
  data. Deletion is a recorded action ("owner cleared N entries for <site> at
  <time>"), not a silent hole, so owner housekeeping is distinguishable from an
  attacker cutting entries out of a tamper-evident chain.
- **Dongle ring buffer.** Small and self-overwriting; cleared via the app
  (button-gated) or aged out.

Because the firmware is open, the default build is permissive to the owner
(logging can be turned off, entries can be cleared), but anyone needing a
stronger guarantee can compile a stricter variant — e.g. logging that cannot be
disabled, deletion disallowed, or approve-on-phone forced. Strictness is a build
choice and must not weaken the permissive default for everyone else.

### Integrity model: deletion is visible, and that can't be hidden

The log is tamper-evident, not tamper-proof. The owner may delete content; they
cannot make the deletion itself undetectable. This rests on a single anchor:

- The dongle keeps a **monotonic sequence counter** and a **running chain head**
  (hash/MAC over every event) in its own flash. The counter only increases and
  is never stored on the phone.
- Each entry is **MAC'd by the dongle** with its sequence number and chained to
  the previous one. The MAC key lives on the dongle.
- On re-sync, the phone history must reconcile with the dongle's counter. A
  removed entry with no recorded deletion marker is a **provable gap**; a
  dropped tail is "dongle at N, phone shows < N, no deletion" — also provable.
  A phone-side actor cannot forge a clean continuous chain because it lacks the
  dongle's key.

**Hardware dependency (stated plainly).** The property holds only while the MAC
key cannot be extracted from the device. On the current Raytac dongle the key is
in plain flash: an attacker with physical/SWD access can extract it and forge a
continuous chain, erasing the evidence. With the Stick A ATECC608B the key is
generated in-chip and non-extractable, making the chain genuinely unforgeable.
So: tamper-evident against software and a lost/stolen phone today; tamper-evident
against physical key extraction only with the secure element.

### Deletion UX and incognito metadata

- **Deleted entries render as a placeholder** ("———" / "owner deleted this")
  in the log view, keeping the sequence continuous so a deletion reads as a
  recorded action, not a silent gap.
- **Incognito/private-mode metadata is not available on the FIDO2 path.** CTAP
  passes the authenticator the domain hash, client-data hash, options and
  extensions — none of which carry a private-mode flag; WebAuthn has no such
  field and the browser does not forward private-browsing state. So a security-
  key login is never tagged incognito (we do not infer it).
- **Exception — our own extension.** For password-fill actions mediated by the
  HID-HOP browser extension, the extension can read that it is in an incognito
  context and may tag that fill entry accordingly. Caveats: the extension runs
  in incognito only if the user enabled "Allow in Incognito" (off by default),
  and this covers fills, not the browser's built-in WebAuthn. Show the tag only
  when actually known; never inferred.
