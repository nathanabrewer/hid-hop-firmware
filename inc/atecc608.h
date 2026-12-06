/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * ATECC608 secure element: identification, and use of one key, over I2C.
 *
 * This is the whole of the normal firmware's access to the element:
 *   - identify it: wake it, ask what it is, read its public configuration
 *     zone, check what its generator returns, put it back to sleep;
 *   - have it sign a 32-byte digest with the key in an allow-listed slot;
 *   - have it compute that key's public key.
 * Nothing here stores, replaces or exports a key, writes to the element or
 * locks anything; see docs/SECURE-ELEMENT-STATUS.md for what that does and
 * does not mean.
 *
 * There is deliberately no function that sends caller-supplied bytes, and
 * none that takes an opcode or a mode.
 */
#ifndef ATECC608_H
#define ATECC608_H

#include "atecc608_proto.h"

/* Runs one identification pass and fills `report` (always, also on failure).
 * Blocks the caller for about 0.1 s with a part present, and for at most
 * about 1 s if the bus itself is faulty. Safe from any thread; passes are
 * serialised. Returns true if the pass completed without error. */
bool atecc608_identify(struct atecc608_report *report);

/* Runs a pass and writes one log line with the result. For start-up: an
 * absent or faulty element is reported, never treated as fatal. */
void atecc608_log_status(void);

/* Signs `digest` with the private key in `slot` and writes r then s
 * (big-endian) to `signature`. `slot` must be on the driver's allow-list
 * (atecc608_key_slot_allowed). Random, Nonce and Sign run in one wake period
 * under the driver's lock; nothing else can reach the element in between.
 * Blocks for about 0.2 s. `detail` (optional) says where a failure happened
 * and carries the element's status byte if it gave one.
 *
 * The caller decides what the digest is. The normal firmware has exactly
 * one caller, which signs only the challenge digest of
 * docs/SECURE-ELEMENT-BLE.md; scripts/check_atecc.sh fails if another
 * appears. The provisioning image has a second, its console sign test,
 * which signs the 32 bytes it is given: a key that image has handled must
 * not be described as one that only ever signed challenge digests. */
enum atecc608_err atecc608_sign_digest(uint8_t slot, const uint8_t digest[ATECC608_DIGEST_LEN],
                                       uint8_t signature[ATECC608_SIGNATURE_LEN],
                                       struct atecc608_detail *detail);

/* Writes the public key (X then Y, big-endian) of the private key in `slot`.
 * Computed by the element from the stored key; nothing is changed. Blocks
 * for about 0.15 s. */
enum atecc608_err atecc608_public_key(uint8_t slot, uint8_t pubkey[ATECC608_PUBKEY_LEN],
                                      struct atecc608_detail *detail);

#endif /* ATECC608_H */
