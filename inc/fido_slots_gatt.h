/*
 * Copyright 2026 The HID-HOP authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Key slots from the phone: the Bluetooth service and its hand-over to the
 * FIDO worker. The state machine is src/fido_slots.c (fido_slots.h); this
 * module holds the one instance, its lock, the GATT service of
 * docs/audit-log-and-slots.md section 7.3 and the gates of the key-slots v2
 * design, section 2. Built only where FIDO2 is (cmake/fido2.cmake).
 */
#ifndef FIDO_SLOTS_GATT_H
#define FIDO_SLOTS_GATT_H

#include "fido_slots.h"

/*
 * For the FIDO worker only (src/fido2_usb.c). The state is shared with the
 * Bluetooth handlers: take the lock, which returns the state, make the
 * fs_* calls, release it. Nothing that writes to flash or waits may happen
 * while it is held. Lock order: this lock first, then the access-PIN
 * session's (security.c); never the other way round.
 */
struct fs *fido_slots_lock(void);
void fido_slots_unlock(void);

/* With the lock held: the gates of design section 2 for the connection
 * that owns the op (none held if no op). */
void fido_slots_owner_gates(const struct fs *s, struct fs_gates *out);

/* Once, from the worker before its loop: seeds begin_id from the random
 * source (the cycle counter if that fails). Takes the lock itself. */
void fido_slots_seed(void);

/* After fs_worker returned FS_DO_BEGIN_DECIDED, with the lock released:
 * wakes the Bluetooth handler waiting for the decision. */
void fido_slots_begin_decided(void);

/* With the lock held, after fs_worker or fs_applied: publishes
 * fs_pairing_hold_blocked for fido_slots_pairing_blocked. The Bluetooth
 * side publishes it too, as soon as it queues a BEGIN. */
void fido_slots_note_pairing(uint32_t now);

/* Any thread, no lock: a button going down now must not count towards the
 * Bluetooth pairing hold (fs_pairing_hold_blocked, as last published). */
bool fido_slots_pairing_blocked(void);

/* Any thread that does not hold the lock (this takes it): the limit or
 * the 4103 count holds something a restart would clear (fs_counts_held).
 * main.c refuses the restart a session can order meanwhile. */
bool fido_slots_counts_held(void);

#endif /* FIDO_SLOTS_GATT_H */
