# Stick C: which signature the bootloader checks

Design note, not built. For security review before any Stick C unit is flashed.

Written 2026-12-04; revised twice the same day after security review. The
owner's decisions on its four questions, taken the same day, are in section 6.
*est.*
marks an estimate: arithmetic on the sourced numbers shown, not a
measurement. [n] refers to the Sources.

**Limits, in plain words.**

- **While a stick's debug port is open, nothing in this note protects
  anything.** Anyone with a probe can write any bootloader. It is to be kept
  closed on Pro release units (decided; section 6, question 1).
- **Even with the port closed, anyone holding the stick can erase it through
  the debug pads and load their own bootloader.** No signature scheme stops
  that. What the scheme stops is quiet replacement of the firmware over USB on
  a stick whose stored data the attacker wants to keep.
- **With fault-injection hardening off, as today, one glitch skips every
  signature check, however many there are.** Section 4 requires hardening;
  no resistance is claimed until it is tested on a chip.
- **LMS signing without an HSM rests on procedure.** A restored copy of the
  signing state can sign twice with one leaf, which gives anyone a forgery
  tool (section 3). SLH-DSA, if the bench allows it, has no such state.

## 1. What is fixed at manufacture

The bootloader is written once, over the debug pads; a USB update replaces
only the application slot (`USB-UPDATES.md` sections 2 and 6). Fixed for each
unit's life:

- **the verifier code**: which schemes it checks and the rule combining them;
- **the public keys**, and the largest signature it will read;
- **the bootloader's size**, and so the layout: where the slot starts, and any
  page the bootloader keeps for itself;
- **the debug-port lock**: the bootloader runs first after every reset, so it
  is the code that must force the port closed at each start [15, 16];
- **update mode's request parser and commands**, which run before any
  signature check and before the bootloader write-protects itself
  (`fprotect_area` is called only after update mode, `boot/zephyr/main.c`);
- **the fault-injection hardening**.

Today (Stick A bench boards): MCUboot v1.10.99-ncs1 (NCS 2.5.0), one slot,
serial recovery over USB, ECDSA P-256 through TinyCrypt, no fault hardening.
The bootloader built on 2026-12-01 is 54,584 of 65,536 bytes, leaving 10,952;
TinyCrypt is 4,636 of them (symbol sizes, same build).

**P-256's dates.** NIST IR 8547 (final, October 2026), Table 2: ECDSA at 112
bits or more is "Deprecated after 2030", "Disallowed after 2035" [1]. A Stick C
flashed in 2027 and used ten years (an assumption, not a decision) would still
check P-256 after 2035, with no way to change it.

**What a forged update gives.** For signatures the risk is "forge later": it
starts when someone can compute the release private key from its public half,
for every unit trusting that key. The case: an enrolled stick, taken briefly,
put in update mode with the button (`USB-UPDATES.md` section 6). A forged image
is accepted and reaches what our firmware reaches: the FIDO2 records and
Bluetooth bonds, the secure element (which it could ask to sign), the keyboard.
The owner gets back a stick that looks the same.

**What it does not cover.** An erase-all through the pads, allowed with the
port closed [15], then any bootloader: the stored records are lost, the
element is not touched, and nothing shows a user which bootloader a stick
runs. For a stick not yet enrolled, in transit for example, that equals a
forged update: **no signature scheme protects a stick in transit.** What
replacement firmware can do with the element is set by its configuration
(`STICK-A-FIRMWARE-PLAN.md` 4.2). A fault on the final comparison keeps the
stored records; with hardening off it needs one glitch
(`boot/zephyr/single_loader.c`).

## 2. Options

**MCUboot.** This fork compiles one signature type and starts an image when a
signature by any known key verifies. So does upstream (v2.5.0, 2026-10-22; no
post-quantum type in release notes to 2.5.2); LMS is open pull request #2707
("only simulator support"; Mbed TLS, W8/H10), ML-DSA open issue #2937 [2].
Nordic's fork has neither [3]. Requiring two signatures means patching
`image_validate.c` (section 4: how it must not fail open). wolfBoot's hybrid mode requires both, but it is another bootloader,
format and protocol, GPL-3.0 [4].

**Verifiers.**

- **Mbed TLS in this SDK** (v3.3.0-ncs2, `lms.c`, `lmots.c`): verification
  called "production-ready", signing "for testing purposes only". One set:
  LMS_SHA256_M32_H10 with LMOTS_SHA256_N32_W8 (1,024 signatures per key); no
  HSS, no SHA-256/192 (still so in TF-PSA-Crypto 1.3.0). Apache-2.0 [5].
  TF-M's first-stage loader uses it: "~3KiB" [6]. **But this version has a
  verification-bypass advisory**, CVE-2025-49600: `mbedtls_lms_verify` ignores
  two Merkle-tree hash return values, so if hashing fails the result is
  "unpredictable", and a fault against a hardware hash accelerator can bypass
  verification. Affects 3.3.0 to 3.6.3, fixed in 3.6.4 [7]; the SDK's copy has
  the unchecked calls. CVE-2025-49601, an
  out-of-bounds read on keys under 4 bytes, is not reachable with compiled-in
  keys [7]. The code also hashes through the PSA API, which this bootloader
  lacks, so an adapter is needed.
- **Oberon, NCS 3.0+**: LMS/HSS for "All SHA256 based parameter sets defined
  by NIST SP800-208"; ML-DSA and XMSS from NCS 3.1; no SLH-DSA. A binary under
  Nordic's 5-Clause licence: root-of-trust code we cannot read [3].
- **ML-DSA**: pqm4 (Apache-2.0 or CC0), PQClean (CC0, archived), mldsa-native
  (Apache-2.0, ISC or MIT; reduced-RAM verify allocates 9,120 / 10,208 /
  12,512 bytes for 44/65/87) [8].
- **SLH-DSA**: slhdsa-c (FIPS 205; Apache-2.0, ISC or MIT; its README says
  "WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION
  ENVIRONMENT"); the SPHINCS+ reference code (CC0, 0BSD or MIT-0; round
  3.1). None in this SDK. pqm4 measures SPHINCS+ 3.1: a proxy for time and
  size only, since FIPS 205 changed the verifier's inputs and FORS index
  method, and a 3.1 verifier does not accept FIPS 205 signatures [9, Appendix
  A]. The verifier that ships must be FIPS 205 code checked against NIST's
  test vectors, one mode, empty context.

**Table 1, cost.** Hash-based rows: SHA-256 blocks (section 2.1) at 53
cycles/byte, measured in software on an nRF52840 [10]: 53 µs per block at
64 MHz. pqm4 rows: cycles [8] ÷ 64 MHz (pqm4 runs at 24 MHz, no flash wait
states). All lower bounds, **probably 2 to 4 times low for LMS**: a reviewer on
#2707 measured about 1 second for LMS H10/W8 on a Cortex-M33 (clock not
stated), against "probably a quarter of a second" for TinyCrypt ECDSA [2].
Each Winternitz step is a separate hash set-up and finish, which a bulk rate
leaves out.

| Option | Verifier code / RAM | Fits 10,952 B? | Verify time | Sig. / pub. key (B) |
|---|---|---|---|---|
| ECDSA P-256 (today) | TinyCrypt 4,636 B | Yes | 15.3 ms, optimised library, nRF52840 [11]; TinyCrypt unmeasured | 64 (≤72 DER) / 65 |
| LMS H10/W8 | ~3 KiB [6] + adapter; #2707's MCUboot with LMS for TinyCrypt ECDSA: +1,960 B (37,180 against 35,220, M33) [2] | Probably; unmeasured | avg 4,488 blocks ≈ 0.24 s, worst 8,456 ≈ 0.45 s *est.*; ~1 s measured on an M33 [2] | 1,452 / 56 |
| LMS H10/W4 (Oberon) | unpublished | ? | avg 563 ≈ 30 ms, worst 1,047 ≈ 55 ms *est.* | 2,508 / 56 |
| HSS L=2, H5/W8 | not in Mbed TLS | ? | avg ≈ 0.47 s, worst ≈ 0.90 s *est.* | 2,644 / 60 |
| XMSS-SHA2_10_256 | CC0 reference, Oberon | ? | 4-6 blocks per step, LMS 1 [12]: between LMS W4 and W8 *est.* | 2,500 / 68 |
| SLH-DSA-SHA2-128s | pqm4 (SPHINCS+ 3.1, proxy): code 5,264 B, contents not stated; verify stack 1,968 B | Probably; unmeasured | avg 2,194 blocks ≈ 0.12 s, worst 3,894 ≈ 0.21 s *est.*; pqm4 117 ms; ≈ 0.5 s through an LMS-style adapter *est.* | 7,856 / 32 |
| SLH-DSA-SHA2-192s | 5,968 B; 3,700 B; also SHA-512 (FIPS 205 11.2.2) | ? | pqm4 211 ms | 16,224 / 48 |
| SLH-DSA-SHA2-128-24 (draft) | unpublished | ? | avg 299 ≈ 16 ms, worst 398 ≈ 21 ms *est.* | 3,856 / 32 |
| ML-DSA-44 | pqm4, no SHAKE: 8.2-24.8 KB; verify stack 36.3 / 8.9 / 2.7 KB (clean / m4f / m4fstack) | Doubtful | 22-51 ms | 2,420 / 1,312 |
| ML-DSA-65 | 7.7-24.1 KB; 57.7 / 9.9 / 2.7 KB | Doubtful | 38-90 ms | 3,309 / 1,952 |
| ML-DSA-87 | 8.0-24.5 KB; 92.9 / 12.1 / 2.7 KB | Doubtful | 66-155 ms | 4,627 / 2,592 |

A hybrid with ECDSA adds TinyCrypt's time, 72 bytes of signature and 65 of key.
SLH-DSA-SHA2-128s makes about half as many hash calls as LMS H10/W8 (2,194
against 4,488 on average); at #2707's cost per call it would take about
1 s × 2,194 ÷ 4,488 ≈ 0.49 s *est.* RAM is not the limit (256 KB; the
bootloader uses about 31 KB), but MCUboot holds the signature on its stack
(section 4).

**Table 2, the rest.**

| Option | Signing state | Standards | Licence | 2026-11-30 lattice result |
|---|---|---|---|---|
| ECDSA P-256 | None | FIPS 186-5; deprecated 2030, disallowed 2035 [1] | TinyCrypt, BSD 3-clause | Not lattice; none |
| LMS | Leaf index, never repeated | RFC 8554; SP 800-208, which names firmware for constrained devices as a fit [13]; CNSA 2.0 for firmware, single tree, SHA-256/192 recommended [14] | Apache-2.0 (Mbed TLS) | Hash-based; none |
| HSS | Per level | SP 800-208; not in CNSA 2.0 [14] | Oberon; wolfBoot | None |
| XMSS | As LMS | RFC 8391; SP 800-208; CNSA 2.0 | CC0; Oberon; wolfBoot | None |
| SLH-DSA | None; 2^64 signatures per key [9] | FIPS 205; in IR 8547 Table 3 [1]; not in CNSA 2.0 [14]. The 128-24 set is in SP 800-230, an initial public draft (April 2026), limited to 2^24 signatures per key [9] | slhdsa-c; SPHINCS+ reference | Hash-based; none |
| ML-DSA | None | FIPS 204. CNSA 2.0: ML-DSA-87 only, firmware included once validated [14] | as above | Theoretical; "not practical for the parameter sets of ML-KEM and ML-DSA" [17]. Reviewers: "choose the highest security level", hybrids of "different mathematical foundations" [18] |

A hybrid takes both rows, and helps only if the bootloader demands both
signatures: accepting either is no stronger than the weaker. **We claim neither
SP 800-208 conformance nor CNSA 2.0 compliance**: neither our signer nor our
verifier is validated.

### 2.1 Arithmetic

**LMS sizes** (RFC 8554 [12]; n = m = 32). Chains p / checksum shift ls, RFC
Table 1: W4 67/4, W8 34/0. LM-OTS signature = 4 + n(p+1): 2,180 / 1,124. LMS
signature = 4 + LM-OTS + 4 + 32H: H10/W8 1,452, H10/W4 2,508, H5/W8 1,292;
public key 4+4+16+32 = 56. HSS = 4 + (L−1)(LMS sig. + 56) + LMS sig.: L=2,
H5/W8, 4 + 1,348 + 1,292 = 2,644; public key 60. A key signs 2^H messages:
1,024 for H10.

**Blocks per LMS verification** of a 32-byte image hash. A Winternitz step
hashes 55 bytes: 1 block. Message hash (86 bytes) 2; leaf (54) 1; each tree
node (86) 2; one-time public key (22 + 32p bytes) ⌈(22+32p+9)/64⌉: W4 34, W8
18. A chain with digit a takes 2^W−1−a steps; the checksum bounds the sum.
Steps, worst (all message digits 0) / average (digits uniform, exact over the
checksum's distribution): W4 990/506, W8 8,415/4,447. Total = steps + 2 + key
blocks + 1 + 2H. H10: W4 1,047/563, W8 8,456/4,488. HSS L=2, H5/W8, is two H5
verifications (the upper signs the 56-byte lower key, also 2 blocks):
2 × 8,446 = 16,892 / 2 × 4,478 = 8,956.

**SLH-DSA** (FIPS 205 Table 2 and section 11.2 [9]). Signature = n(1 + k(1+a)
+ h + d·len), public key 2n; len = 2n+3 when lg_w = 4. 128s (n 16, h 63, d 7,
a 12, k 14): 16 × (1 + 182 + 63 + 245) = 7,856. 192s (n 24, k 17, a 14):
24 × (1 + 255 + 63 + 357) = 16,224. SP 800-230's 128-24 (h 22, d 1, a 24, k 6,
lg_w 2, so len 68): 16 × (1 + 150 + 22 + 68) = 3,856. With SHA-256 at n = 16,
every F and H call is one block once the padded public seed's block is
computed (once). Per layer: chains (128s: 32 digits plus 3 checksum, w = 16;
worst 510 steps, average 267), the chain-top hash (10 blocks) and h' tree
nodes. 128s: 1 + 4 (message) + 186 (FORS: 14 × 13, plus 4) + 7 × (267 + 10 +
9) = 2,194 average (267.1 steps, rounded); 3,894 worst. 128-24: 1 + 4 + 152 +
(102.5 + 18 + 22) ≈ 299 average; 398 worst.

**ML-DSA** (FIPS 204 Table 2 [19]). Public key 32 + 320k, k = 4, 6, 8: 1,312,
1,952, 2,592. Signature λ/4 + 32ℓ(1 + log2 γ1) + ω + k: 32+2,304+84 = 2,420;
48+3,200+61 = 3,309; 64+4,480+83 = 4,627.

## 3. The signing side

**LMS.** The private key is a seed plus the index q of the next unused leaf.
Two images signed with one leaf give anyone a forgery tool, for good: both
signatures ship [13, 1.2 and 9.1]. After a quantum break of ECDSA it is the
only barrier. On a hand-run computer the rules below rest on procedure, which
disk images, snapshots, a restored laptop or a medium that acknowledges an
unwritten write can defeat. An HSM that keeps the state is the mechanism;
without one, the SP 800-208 conformance gap is a real risk gap. The design,
before any release key exists:

- **Reserve, then sign.** Write q+1 durably, confirmed on the medium, before
  computing the signature; release it only after [13, 8.1]. Cisco's hash-sigs
  (BSD-style) works this way [20].
- **An append-only signing log** on a separate medium, checked before every
  signature: the signer refuses unless its state is strictly ahead of the log.
  This is what catches a restored copy.
- **Release keys sign only the final image**, never candidates.
- **Counter and policy checks.** The signer refuses a counter other than the
  last released one or that plus one (a wrong counter in one signed image
  would spend the floor on every unit that installs it), and a minimum leaf
  above its own next leaf for that key.
- **A published check** over every released image for a repeated key and leaf
  pair.
- **ECDSA and LMS keys never on the same machine or in the same place**, or the
  hybrid adds nothing against theft.
- **Three independent LMS keys**, made separately, each on its own offline
  medium in its own place, all three in the bootloader [13, 7], plus a per-key
  minimum leaf index in the policy page, so one burned leaf can be retired.
- **Budget and endings.** 1,024 signatures per key; the signer refuses at
  1,024 and names the next key. Example, not a plan: two releases a month for
  fifteen years is 360. Losing all three LMS keys, or the single ECDSA key
  (no spare, no revocation), ends updates for every unit; customers must be
  told so. A stolen ECDSA key plus one LMS key cannot be answered on units that
  do not update: revocation reaches only units that install it.
- Thales's Luna T-Series HSMs sign LMS and HSS since 7.13.0 (June 2023) [21].
  We found no small USB token that signs LMS. Mbed TLS's LMS signing must not
  sign releases [5].

**SLH-DSA and ML-DSA.** Stateless: no leaf budget or index, and the key is
backed up like the ECDSA key (FIPS 205: 2^64 signatures per key [9]); custody
as `USB-UPDATES.md` section 11 asks of the ECDSA key.

## 4. What the first Stick C image must contain

| Item | Proposal |
|---|---|
| Partition | 128 KB (`0x00000`-`0x20000`), then a 4 KB policy page at `0x20000`, inside the write-protected range. Slot `0x21000`-`0xEC000`: 812 KB, against today's 569 KB image. The bootloader's own pages and keys are write-protected at its start, before USB comes up; in update mode the policy page too, since only a normal start writes it. On a normal start it stays writable until the jump |
| Debug-port lock (decided: closed on release units) | `CONFIG_NRF_APPROTECT_LOCK=y` in the bootloader and the application; UICR.APPROTECT written to `0x00` and read back; the access port's APPROTECTSTATUS read after a power cycle, per unit; the build check refuses a Stick C bootloader without the option [15, 16]. No RTT log in the release bootloader (`child_image/mcuboot.conf` turns it on for the bench). Revision 3 chips only |
| Update mode | Finding F5 (unbounded recursion in the request parser, `reviews/pairing-gate-usb-update-review-2026-12-03.md`) closed; everything before the signature check reviewed and fuzzed on the host before the bootloader is frozen |
| Fault hardening | `CONFIG_BOOT_FIH_PROFILE_HIGH` (in this MCUboot; it pulls in Mbed TLS for random delays); the two results in separate hardened variables, compared separately and again before the jump. Size measured; no resistance claimed until tested on a chip |
| LMS verifier | Code from Mbed TLS 3.6.4 or later, or a backport naming its commits; candidate root zero-initialised; every hash return checked in the adapter; software SHA-256 for the LMS path unless the CC310 path is shown to fail closed |
| Signature room | 1,452 (LMS) and 72 (ECDSA) bytes. MCUboot holds the signature in a buffer on its 10,240-byte main stack (`image_validate.c`, `boot/zephyr/prj.conf`), so SLH-DSA's 7,856 bytes need a static buffer or verification in place from flash; stack measured either way. The TLV area length is 16-bit (65,535 bytes) |
| Keys | The ECDSA release key alone (`USB-UPDATES.md` section 3); three LMS keys (56 bytes each). Development keys on bench units only |
| Rule | Two results, both initialised to failure, both required after the loop. Exactly one ECDSA and one LMS signature record; anything else refused. Key hash exactly 32 bytes and bound to its key type (today any length up to 32 is accepted, and an empty one selects key 0). LMS key picked by its identifier, verified once, checked against revocations. Counter and policy read only from the signed (protected) records; today the counter is accepted from the unsigned area too. Build fails if either type or the rule is missing; the build check pins slot validation at every start, one slot, no validate-once, no direct upload, no encryption; `bootutil_img_validate` stays the only entry |
| Downgrade protection | A counter N is accepted if floor ≤ N ≤ 828 (map below); starting the image raises the floor to N, one word per step, each written once. The chip allows two writes per 32-bit word between erases [15], so clearing bits one by one in a shared word is out of specification (this replaces `USB-UPDATES.md` section 7's encoding). Raised only on security releases; a minimum compiled in. The bootloader does not cap the jump, so a unit that missed releases can take the latest; the signer caps it (section 3) |
| Policy page | The only integrity check is the marker, written and read back at manufacture. If it is wrong (an erased page) the bootloader starts nothing; recovery is by probe, so an erase-all. Every other region is read by its highest set word, so a torn write reads as done or not yet done, never as a dead stick; an unfinished step is finished at the next start from the same signed record. A tightening applies only if its own image passes the rule as it will be after the change, and only if a usable key (not revoked, leaves left at or above its minimum) remains. The bootloader never erases the page, so no signed image, old or new, can loosen it. Written after every check, re-read before the jump. Only from signed records, never from USB, the application or the unsigned area; conflicting records refused. Whether an application can erase the page despite the write protection is undocumented: settle it on the bench before the layout is frozen |

**Policy page map**, fixed for life: 4 KB is 1,024 words of 32 bits; a word
is set when it is not all ones.

| Words | Holds | Read as |
|---|---|---|
| 0 | Marker | must equal a fixed constant |
| 1-3 | Revocation, one word per LMS key | set: revoked |
| 4-195 | Minimum leaf, 64 words per LMS key | 16 × (position of the highest set word, 1 to 64); 1,024 retires the key |
| 196-1,023 | Floor | position of the highest set word, 1 to 828 |

Floor steps: 1,024 − 1 − 3 − 3 × 64 = 828. Minimum-leaf step: 1,024 leaves ÷
64 words = 16, so retiring a burned leaf skips at most 15 unused ones. The only
signed mistake left that can end a unit's updates early is a minimum leaf set
too high; the signer refuses one (section 3).

TLV types: 0x26 for LMS only if the payload is byte for byte what #2707
defines, otherwise a vendor-range type; the policy record is vendor-range and
signed.

**None of these can be added later.** Later we can change only the
application, the signing procedure, which embedded key signs, the floor and
revocations. A two-stage boot only moves this decision down a stage. The 128 KB
size was decided with section 6, question 4.

## 5. Recommendation

**Require ECDSA P-256 and a hash-based signature on every Stick C update, from
the first unit.** Of the three designs first compared, the security review
and this note pick **ECDSA AND LMS** (H10/W8, Mbed TLS code from 3.6.4 or
later, three LMS keys, a 128 KB bootloader with a counter and policy page),
**on condition that every row of section 4 and the signer design of section 3
are met.** Before the bootloader is frozen, bench **ECDSA AND
SLH-DSA-SHA2-128s** beside it. If its size and time
fit, take it instead: the same hash-only assumption without signer state, leaf
budget or per-key revocation. Its costs: 7,856-byte signatures, no verifier in
our SDK, and the one candidate written to FIPS 205 is not yet called
production-ready by its authors.

**Decided (2026-12-04).** ECDSA AND SLH-DSA-SHA2-128s if bench items 1 and 2
fit and the chosen verifier passes NIST's FIPS 205 known-answer vectors and the
section 6.3 refusal tests; otherwise ECDSA AND LMS, with an HSM quote before
the first release key is made (section 6, questions 2 and 3).

- Hash-based signatures rest only on SHA-256; IR 8547 finds hash functions
  "significantly less vulnerable to known quantum attacks" than public-key
  standards [1, 4.1.3]. The lattice result does not bear on them. Both of our
  signatures cover one 32-byte image hash, so they also rest on its collision
  resistance [13, 9.2]: 128 bits classically, post-quantum security category
  2 [1, Table 8].
- ECDSA guards against a flaw in the new verifier or a slip in signing, until
  ECDSA itself falls. From that day the scheme is the hash-based half alone.

**Not chosen.** ML-DSA-87 with ECDSA (alternative A): a larger, younger
verifier not in our SDK, without the hash-based leg. A dormant ML-DSA check
switched on later (alternative B): untested code in a permanent root of trust,
protecting only units that install the switch; a second family is required
from the first unit or left out. SP 800-230's SLH-DSA-SHA2-128-24
is smaller and faster but a draft: bench it, and take it only if it is final
before the freeze. Also not: ECDSA alone; LMS alone; HSS; XMSS; Oberon;
wolfBoot.

No public claim follows until the chosen design has been seen refusing on a
revision 3 unit with the debug port shown closed, and then only for the USB
update path, in the words of section 1. FIDO2, Bluetooth pairing and the
secure element stay P-256.

## 6. To measure first, then decide

On Stick A bench units (debug open, so refusals test logic, not protection),
on the build with hardening at HIGH, which changes the code paths:

1. **Size** with the fixed LMS code, adapter, AND rule, counter, hardening and
   the debug lock; software SHA-256, and the CC310 only under the conditions
   of section 4. The same with an SLH-DSA-SHA2-128s verifier.
2. **Time** to application running, over a few hundred real signatures, worst
   case built from the digit counts; peak stack.
3. **Refusals**: ECDSA only; LMS only; neither; each corrupted in each field;
   two ECDSA and no LMS; duplicate, reordered and extra records; three valid
   LMS signatures, one per key; a key hash that is empty, short, or of the
   other key type before each signature; a signature with no key hash before
   it; LMS by an unknown key, a revoked key, a key below its minimum leaf;
   leaf 1,024 and above; wrong LMS or LM-OTS type; signature one byte short or
   long, and longer than its buffer; counter below the floor or above 828;
   counter or policy in the unsigned area; two conflicting signed policy
   records; a tightening its own image would fail; the "image ok" flag set on
   an image with a bad signature; the adapter's hash forced to fail at each
   call; erased policy page; marker missing. And the floor rising: N+1
   installed, then N refused and N+1 accepted again.
4. **Policy page**: power cut during each kind of word write, many times: the
   floor never reads lower, and the unit then starts, or waits in update mode
   and accepts a good image. Write, erase and an erase-all from a test
   application after the jump, and from update-mode commands.
5. **Signer drill**: power cut between reserve and sign; a restored old state
   refused by the log; the same image twice; a run to leaf 1,023 and refusal
   at 1,024; a counter two above the last, and a minimum leaf above the next
   leaf, both refused; the duplicate-leaf scan over every output.
6. **Debug port** closed on a revision 3 unit, read after a power cycle,
   before the word "protects" is used.
7. **Update mode**: F5 closed, fuzz run recorded.

**For the owner.** Four decisions, each with its cost and a recommendation.
All four recommendations were accepted on 2026-12-04; what that settles is
listed after the questions.

1. **Keep the debug port closed on release sticks?** This is about HID-HOP
   Pro (Stick C) release sticks only. The original HID-HOP stays open
   firmware that anyone can flash, with its debug port open by design.
   A revision 3 nRF52840
   comes up with debug closed; it opens only if its UICR says so and the
   firmware opens it at each start [15]. The proposal keeps it closed and has
   the bootloader force it closed at every start. Not a brick: anyone with a
   probe can reopen it with an erase-all, which wipes flash, UICR and RAM [15],
   so the FIDO2 records and Bluetooth bonds are gone and the stick is blank
   until a bootloader is written again over the pads. Not a secure-element
   lock: the element is a separate chip and is not touched; the project still
   never locks an element. If debug stays open, nothing in this note protects
   anything. *Recommendation: yes.* Linked: publish each signed release
   bootloader and how to flash it, so someone who erased a stick can put the
   genuine one back? *Recommendation: yes; it holds no secret.*
2. **SLH-DSA instead of LMS, if the bench allows?** It removes signer state,
   the leaf budget and per-key revocation, and with them question 3. It costs
   7,856 − 1,452 = 6,404 more bytes per signature and a verifier its authors
   do not yet call production-ready; its estimated time is no worse than LMS's
   (section 2). *Recommendation: yes, if bench items 1 and 2 fit, and the chosen
   SLH-DSA verifier passes NIST's FIPS 205 known-answer vectors and the
   section 6.3 refusal tests*: it would sit in a root of trust that can never
   change. The answer
   fixes the bootloader's hash-based check for life.
3. **If LMS: an HSM, or an offline computer?** An HSM keeps the leaf index
   itself, so a restored copy cannot sign twice; its keys can be neither
   copied nor backed up [21], so three LMS keys in three places means three
   devices. We found no published price for Thales's LMS-capable Luna
   T-Series (searched 2026-12-04). An offline computer running hash-sigs
   [20] with section 3's log needs no special hardware but gives up the
   mechanism: the index is kept by procedure, and a restored backup or
   snapshot signs with a used leaf unless the log check catches it.
   *Recommendation: answer question 2 first; if LMS, get an HSM quote before
   the first release key is made.* The answer decides whether the
   signer-state limit at the top stays.
4. **Bootloader 128 KB or 96 KB?** 128 KB leaves 131,072 − 54,584 = 76,488
   bytes over today's bootloader and an 812 KB slot; 96 KB leaves 98,304 −
   54,584 = 43,720 bytes and an 844 KB slot (`0x19000`-`0xEC000`): 243 or
   275 KB above today's 569 KB application. Known additions: LMS 1,960 bytes
   [2], SLH-DSA 5,264 in pqm4 [8]; hardening's Mbed TLS and a newer
   MCUboot's USB stack, which "makes the bootloader larger" [2], are
   unmeasured. *Recommendation: 128 KB*: the bootloader can never grow, the
   application can be trimmed. The answer fixes where the slot starts, for
   life.

**Decided on 2026-12-04.**

1. The debug port stays closed on HID-HOP Pro (Stick C) release sticks, and
   the bootloader forces it closed at every start. Each signed release
   bootloader is published with instructions for flashing it, so a stick
   that was erased can be given the genuine one back.
2. SLH-DSA-SHA2-128s, with ECDSA, if bench items 1 and 2 fit and the chosen
   verifier passes NIST's FIPS 205 known-answer vectors and the section 6.3
   refusal tests. Otherwise LMS, with ECDSA.
3. If it is LMS, an HSM quote comes before the first release key is made.
4. A 128 KB bootloader: the policy page at `0x20000`, the slot from
   `0x21000`.

The measurements in this section still come first: nothing is frozen until
they are in, and the limits at the top of this note stand until the items
above are seen on a revision 3 unit.

## Sources

Read 2026-12-04. The project's post-quantum research (2026-12-03) pointed to
several; each figure above is from the source named.

1. NIST IR 8547, final, October 2026, Tables 2, 3, 8, section 4.1.3. https://csrc.nist.gov/pubs/ir/8547/final
2. MCUboot release notes, https://github.com/mcu-tools/mcuboot/blob/main/docs/release-notes.md ; PR #2707 and its review of 2026-10-23, https://github.com/mcu-tools/mcuboot/pull/2707 ; https://github.com/mcu-tools/mcuboot/issues/2937
3. https://github.com/nrfconnect/sdk-mcuboot ; https://github.com/nrfconnect/sdk-nrfxlib (`crypto/nrf_oberon`, tags v3.0.0-v3.4.3); https://github.com/nrfconnect/sdk-nrf/blob/main/LICENSE
4. wolfBoot `docs/PQ.md`, `docs/Targets.md`, `hal/nrf52.c`, `LICENSE`: https://github.com/wolfSSL/wolfBoot
5. Mbed TLS 3.3.0 ChangeLog, `lms.h`, `mbedtls_config.h`: https://github.com/Mbed-TLS/mbedtls/tree/v3.3.0 ; https://github.com/Mbed-TLS/TF-PSA-Crypto
6. TF-M BL1: https://trustedfirmware-m.readthedocs.io/en/latest/design_docs/booting/bl1.html
7. Mbed TLS advisories 2025-06-3 (CVE-2025-49600) and 2025-06-4 (CVE-2025-49601), https://github.com/Mbed-TLS/mbedtls-docs/tree/main/security-advisories ; NVD, https://nvd.nist.gov/vuln/detail/CVE-2025-49600 , https://nvd.nist.gov/vuln/detail/CVE-2025-49601
8. pqm4 `benchmarks.md`, README (commit 0dd10ee5): https://github.com/mupq/pqm4 ; https://github.com/PQClean/PQClean ; mldsa-native `mldsa/mldsa_native.h`: https://github.com/pq-code-package/mldsa-native ; slhdsa-c README: https://github.com/pq-code-package/slhdsa-c ; https://github.com/sphincs/sphincsplus
9. FIPS 205, Table 2, sections 5, 11, 11.2, Appendix A: https://csrc.nist.gov/pubs/fips/205/final ; SP 800-230 ipd, Table 1: https://csrc.nist.gov/pubs/sp/800/230/ipd
10. Mbed OS PR #6794, nRF52840-DK benchmark (2018): SHA-256 53 cycles/byte software, 3 on CC310. https://github.com/ARMmbed/mbed-os/pull/6794
11. P256-Cortex-M4 README: verify 976k cycles, 15.3 ms at 64 MHz. https://github.com/Emill/P256-Cortex-M4
12. RFC 8554, https://www.rfc-editor.org/rfc/rfc8554 ; RFC 8391, https://www.rfc-editor.org/rfc/rfc8391
13. NIST SP 800-208, October 2020, sections 1.1, 1.2, 7, 8.1, 9.1, 9.2. https://doi.org/10.6028/NIST.SP.800-208
14. NSA CNSA 2.0 advisory (2022) and FAQ v2.1 (2024). NSA's servers refused automated reads; read through https://en.wikipedia.org/wiki/Commercial_National_Security_Algorithm_Suite and https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/ . Primary: https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF
15. nRF52840 Product Specification. NVMC (n_WRITE 2): https://docs.nordicsemi.com/bundle/ps_nrf52840/page/nvmc.html . Debug and trace, "Access port protection" and "CTRL-AP" (build code Fxx: enabled by default, open only with UICR.APPROTECT HwDisabled and firmware writing APPROTECT.DISABLE; ERASEALL works with protection on and "will erase the flash, UICR, and RAM"): https://docs.nordicsemi.com/bundle/ps_nrf52840/page/dif.html
16. Nordic, "Working with the nRF52 Series' improved APPROTECT", https://devzone.nordicsemi.com/nordic/nordic-blog/b/blog/posts/working-with-the-nrf52-series-improved-approtect ; NCS 2.5.0 AP-Protect, https://nrfconnectdocs.nordicsemi.com/ncs/2.5.0/nrf/security/ap_protect.html ; `reviews/stick-a-plans-security-review-2026-11-27.md`
17. https://github.com/anthropics/formal-math/blob/main/lattices/README.md
18. CIRG statement 1, 2026-11-30, https://cirg.org/statements/1/
19. FIPS 204, https://csrc.nist.gov/pubs/fips/204/final
20. https://github.com/cisco/hash-sigs (`read.me`, `license.txt`)
21. Thales TCT white paper on code signing with HSMs (2024): https://www.thalestct.com/wp-content/uploads/2024/01/quantum-resistant-code-signing-wp-1-18-24.pdf ; Luna T-Series 7.13.0 release announcement: https://www.thalestct.com/luna-t-series-hardware-security-module-7-13-0-release-announcement/
