// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Power-up: the key slot table, the roots, and what a power loss left
//! unfinished. The rules are docs/FIDO2.md's (key slots); the table itself
//! is [`crate::slots`].
//!
//! Every path that cannot be sure of the store fails closed: FIDO2 makes and
//! signs nothing, the phone is told the storage failed, and the way out is
//! authenticatorReset (power-up window and a press). Root 0 is created only
//! for a stick that has never held a root or a passkey.

use crate::log::{self, LogAct};
use crate::slots::{Stored, Table, FLAG_RESET_INCOMPLETE, TABLE_LEN};
use crate::status::OK;
use crate::store::{CAPACITY, PIN_KEY, RECORD_KEY, RECORD_LEN};
use crate::{generate_master_key, read_record, Authenticator, Platform, Store, LIST_NONE, SLOTS};
use zeroize::{Zeroize, Zeroizing};

/// Roots read or made during power-up or a reset, wiped when dropped.
type Roots = Zeroizing<[[u8; 32]; SLOTS]>;

/// A new root for `slot` from the platform's CSPRNG.
pub(crate) fn new_root<P: Platform>(p: &mut P, slot: u8) -> Option<Zeroizing<[u8; 32]>> {
    new_root_mixed(p, slot, None)
}

/// The same, with a contribution from the phone mixed in (it can never
/// replace the CSPRNG's bytes).
pub(crate) fn new_root_mixed<P: Platform>(
    p: &mut P,
    slot: u8,
    contribution: Option<&[u8; 32]>,
) -> Option<Zeroizing<[u8; 32]>> {
    let mut random = Zeroizing::new([0u8; 32]);
    if !p.random(random.as_mut()) {
        return None;
    }
    generate_master_key(&random, contribution, slot)
}

impl Authenticator {
    /// Loads the key slots, before FIDO2 is served and after the sign-in log
    /// is ready (a cleanup is recorded before it deletes anything). False:
    /// the stick fails closed for this power-up.
    pub fn boot<P: Platform, S: Store>(&mut self, p: &mut P, s: &mut S) -> bool {
        self.close();
        let mut roots: Roots = Zeroizing::new([[0u8; 32]; SLOTS]);
        let Some(table) = self.boot_slots(p, s, &mut roots) else {
            self.close();
            return false;
        };
        self.install(&table, &roots);
        true
    }

    /// Makes and signs nothing until authenticatorReset or the next
    /// power-up: no root stays in RAM.
    pub(crate) fn close(&mut self) {
        self.roots.zeroize();
        self.occupied = 0;
        self.active = 0;
        self.erasing = 0;
        self.closed = true;
        self.next.clear();
        self.listing.kind = LIST_NONE;
        self.index_loaded = false;
    }

    /// Takes the roots of the table's occupied slots into use.
    pub(crate) fn install(&mut self, table: &Table, roots: &Roots) {
        self.roots.zeroize();
        for slot in 0..SLOTS {
            if table.occupied & (1 << slot) != 0 {
                self.roots[slot] = roots[slot];
            }
        }
        self.occupied = table.occupied;
        self.active = table.active;
        self.erasing = table.erasing;
        self.closed = false;
        self.next.clear();
        self.listing.kind = LIST_NONE;
        self.index_loaded = false;
    }

    fn boot_slots<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        roots: &mut Roots,
    ) -> Option<Table> {
        let mut bytes = [0u8; TABLE_LEN];
        let stored = p.load_slots(&mut bytes);
        // Which roots the store holds: `present` usable, `bad` unreadable,
        // of the wrong length or all zero.
        let mut present = 0u8;
        let mut bad = 0u8;
        for slot in 0..SLOTS {
            match p.load_root(slot as u8, &mut roots[slot]) {
                Stored::Found if roots[slot] != [0; 32] => present |= 1 << slot,
                Stored::Absent => roots[slot].zeroize(),
                _ => {
                    roots[slot].zeroize();
                    bad |= 1 << slot;
                }
            }
        }
        let mut table = match stored {
            Stored::Unreadable => return None,
            Stored::Found => Table::decode(&bytes)?,
            // Firmware before key slots kept no table: only root 0.
            Stored::Absent if present == 0x01 && bad == 0 => Self::first_table(p)?,
            Stored::Absent if present == 0 && bad == 0 => {
                // A stick that has never held a root. A PIN or any passkey
                // record (readable or not) without a root is not that: fail
                // closed rather than start over.
                if !store_empty(s)? {
                    return None;
                }
                let root = new_root(p, 0)?;
                if !p.save_root(0, &root) {
                    return None;
                }
                roots[0] = *root;
                present = 0x01;
                Self::first_table(p)?
            }
            Stored::Absent => return None,
        };
        if table.flags & FLAG_RESET_INCOMPLETE != 0 {
            table = finish_reset(p, s, &table, roots)?;
            present = table.occupied;
            bad = 0;
        }
        if table.occupied & !present != 0 {
            return None;
        }
        for slot in 0..SLOTS as u8 {
            let bit = 1u8 << slot;
            if table.occupied & bit != 0 {
                continue;
            }
            let root = (present | bad) & bit != 0;
            let passkeys = count_records(s, Some(slot))?;
            if table.erasing & bit != 0 {
                // An erase that was recorded and cut short: finish it, with
                // no further record.
                if delete_slot(p, s, slot) {
                    table.erasing &= !bit;
                    if !p.save_slots(&table.encode()) {
                        table.erasing |= bit;
                    }
                }
                continue;
            }
            if !root && passkeys == 0 {
                continue;
            }
            // Left by something that wrote no record here (older firmware
            // after a downgrade): recorded before it goes, or kept.
            let act = LogAct {
                op: log::OP_SLOT_ERASE,
                result: OK,
                slot,
                flags: log::FLAG_BOOT,
                auth: log::AUTH_NONE,
                signed: 0,
                rp_id_hash: log::slot_site(table.occupied, table.active, passkeys, root),
            };
            let logged = p.log_act(&act)?;
            // Recorded: from here it is an erase like any other, marked in
            // the table so that a power cut or a failed delete is finished
            // later without a second record, and the slot cannot be created
            // again in between.
            table.erasing |= bit;
            let marked = p.save_slots(&table.encode());
            if delete_slot(p, s, slot) {
                table.erasing &= !bit;
                if marked && !p.save_slots(&table.encode()) {
                    table.erasing |= bit;
                }
            } else {
                p.log_set_result(logged.seq, crate::status::OTHER);
                if !marked {
                    table.erasing &= !bit;
                }
            }
        }
        Some(table)
    }

    /// Writes the table of a stick with only slot 0.
    fn first_table<P: Platform>(p: &mut P) -> Option<Table> {
        let table = Table::first();
        p.save_slots(&table.encode()).then_some(table)
    }
}

/// Passkeys stored for `slot` (for any slot if None). None: the store could
/// not be read.
fn count_records<S: Store>(s: &mut S, slot: Option<u8>) -> Option<u16> {
    let mut n = 0u16;
    for i in 0..CAPACITY {
        if let Some(r) = read_record(s, i).ok()? {
            if slot.is_none_or(|k| r.key_slot() == k) {
                n += 1;
            }
        }
    }
    Some(n)
}

/// True if the store holds no PIN and no passkey record of any kind
/// (readable or not); None if it could not be read.
fn store_empty<S: Store>(s: &mut S) -> Option<bool> {
    let mut buf = [0u8; RECORD_LEN];
    if s.read(PIN_KEY, &mut buf).ok()?.is_some() {
        return Some(false);
    }
    for i in 0..CAPACITY {
        if s.read(RECORD_KEY + i as u16, &mut buf).ok()?.is_some() {
            return Some(false);
        }
    }
    Some(true)
}

/// Deletes the root of `slot` first (the secret goes before anything
/// else), then its passkeys (by their slot field). True if all are gone.
pub(crate) fn delete_slot<P: Platform, S: Store>(p: &mut P, s: &mut S, slot: u8) -> bool {
    let mut ok = p.erase_root(slot);
    for i in 0..CAPACITY {
        match read_record(s, i) {
            Ok(Some(r)) if r.key_slot() == slot => {
                ok &= s.erase(RECORD_KEY + i as u16).is_ok();
            }
            Ok(_) => {}
            Err(_) => ok = false,
        }
    }
    ok
}

/// The rest of an authenticatorReset whose record is written and whose
/// table (`from`) carries `FLAG_RESET_INCOMPLETE`: a new root for every
/// occupied slot, the roots of the slots being erased deleted, the PIN and
/// every passkey erased, then the table without the flag. Each step goes on
/// after a failure, so a power-up finishes what is left; None if any failed.
pub(crate) fn finish_reset<P: Platform, S: Store>(
    p: &mut P,
    s: &mut S,
    from: &Table,
    roots: &mut Roots,
) -> Option<Table> {
    let mut failed = false;
    for slot in 0..SLOTS as u8 {
        if from.occupied & (1 << slot) == 0 {
            continue;
        }
        match new_root(p, slot) {
            Some(root) if p.save_root(slot, &root) => roots[slot as usize] = *root,
            _ => failed = true,
        }
    }
    // Every root of a slot the table does not list goes (those being erased
    // and any other), so a reset that answers OK leaves no old root behind.
    for slot in 0..SLOTS as u8 {
        if from.occupied & (1 << slot) == 0 {
            failed |= !p.erase_root(slot);
        }
    }
    failed |= s.erase(PIN_KEY).is_err();
    for i in 0..CAPACITY {
        failed |= s.erase(RECORD_KEY + i as u16).is_err();
    }
    if failed {
        return None;
    }
    let done = Table {
        occupied: from.occupied,
        active: from.active,
        flags: 0,
        erasing: 0,
    };
    p.save_slots(&done.encode()).then_some(done)
}
