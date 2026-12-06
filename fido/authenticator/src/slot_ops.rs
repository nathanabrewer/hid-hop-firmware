// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Key slot changes from the phone: create, erase, make active. The phone
//! protocol, its gates and the press live in C (src/fido_slots.c); these are
//! the effects, applied on the FIDO worker after the press, each recorded in
//! the sign-in log before it takes effect (ops 11-13,
//! docs/AUDIT-LOG-TOUCHLESS.md).
//!
//! Before any effect, everything in RAM that a request could carry from one
//! slot to another is dropped: the signing session (recorded as closed), the
//! last press, the PIN/UV token, a pending getNextAssertion, a listing and an
//! armed reset.

use crate::boot::{delete_slot, new_root_mixed};
use crate::log::{self, LogAct};
use crate::slots::Table;
use crate::status::{OK, OTHER};
use crate::store::{CAPACITY, RECORD_KEY};
use crate::{
    read_record, session, Authenticator, Platform, SessionEnd, Store, Token, LIST_NONE, SLOTS,
};
use zeroize::Zeroizing;

/// A key slot change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotOp {
    /// A new root in an empty slot, from the CSPRNG and an optional 32-byte
    /// contribution from the phone.
    Generate,
    /// The slot stops being used at once; its passkeys and root are deleted.
    Erase,
    /// The slot every credential operation uses from now on.
    Select,
}

/// What a slot change came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotResult {
    /// Done. For an erase cut short after its table write, power-up
    /// finishes it.
    Done,
    /// The slot is not in a state for this op (or the key store failed):
    /// nothing was written.
    WrongState,
    /// A FIDO request is being received or waits: nothing was written.
    Busy,
    /// The record could not be written: nothing changed.
    NotRecorded,
    /// A write failed after the record; where nothing took effect the record
    /// says so.
    Failed,
}

impl Authenticator {
    /// Whether `op` could be applied to `slot` now, as far as the slots go
    /// (checked when the phone asks, and again when it is applied).
    pub fn slot_allowed(&self, op: SlotOp, slot: u8) -> bool {
        if self.closed || slot as usize >= SLOTS {
            return false;
        }
        let bit = 1u8 << slot;
        match op {
            SlotOp::Generate => (self.occupied | self.erasing) & bit == 0,
            // The active slot (and so the last one) is never erased: the
            // person makes another active first. Wiping everything is
            // authenticatorReset's job.
            SlotOp::Erase => self.occupied & bit != 0 && slot != self.active,
            SlotOp::Select => self.occupied & bit != 0,
        }
    }

    /// Applies a slot change the owner approved with a press. `busy`: the
    /// firmware has a FIDO request in flight that the authenticator cannot
    /// see (the phone's own requests, the transport's parked one).
    pub fn slot_apply<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        op: SlotOp,
        slot: u8,
        contribution: Option<&[u8; 32]>,
        busy: bool,
    ) -> SlotResult {
        if busy || self.parked.is_some() {
            return SlotResult::Busy;
        }
        if !self.slot_allowed(op, slot) || (contribution.is_some() && op != SlotOp::Generate) {
            return SlotResult::WrongState;
        }
        let bit = 1u8 << slot;
        let after = match op {
            SlotOp::Generate => (self.occupied | bit, self.active),
            SlotOp::Erase => (self.occupied & !bit, self.active),
            SlotOp::Select => (self.occupied, slot),
        };
        let (code, passkeys, root) = match op {
            SlotOp::Generate => (log::OP_SLOT_CREATE, 0, false),
            SlotOp::Erase => match self.count_slot(s, slot) {
                Some(n) => (log::OP_SLOT_ERASE, n, true),
                None => return SlotResult::Failed,
            },
            SlotOp::Select => (log::OP_SLOT_SELECT, 0, false),
        };
        let mut flags = log::SIGNED_UP;
        if contribution.is_some() {
            flags |= log::FLAG_CONTRIBUTION;
        }
        let act = LogAct {
            op: code,
            result: OK,
            slot,
            flags,
            auth: log::AUTH_PRESS,
            signed: 0,
            rp_id_hash: log::slot_site(after.0, after.1, passkeys, root),
        };
        let Some(logged) = p.log_act(&act) else {
            return SlotResult::NotRecorded;
        };
        if logged.session_ended {
            self.session.close();
        }
        self.drop_carried_state(p);
        let done = match op {
            SlotOp::Generate => self.generate(p, s, slot, contribution),
            SlotOp::Erase => self.erase(p, s, slot),
            SlotOp::Select => self.select(p, slot),
        };
        match done {
            Ok(()) => SlotResult::Done,
            Err(took_effect) => {
                if !took_effect {
                    p.log_set_result(logged.seq, OTHER);
                }
                SlotResult::Failed
            }
        }
    }

    /// K3 of the review: nothing a request earned under one slot survives
    /// a slot change.
    pub(crate) fn drop_carried_state<P: Platform>(&mut self, p: &mut P) {
        self.end_session(p, SessionEnd::Closed);
        self.last_up = session::LastUp::none();
        self.token = Token::none();
        self.next.clear();
        self.listing.kind = LIST_NONE;
        self.reset_armed = false;
    }

    /// Passkeys stored for `slot`; None if the store could not be read.
    fn count_slot<S: Store>(&self, s: &mut S, slot: u8) -> Option<u16> {
        let mut n = 0;
        for i in 0..CAPACITY {
            if read_record(s, i)
                .ok()?
                .is_some_and(|r| r.key_slot() == slot)
            {
                n += 1;
            }
        }
        Some(n)
    }

    fn table(&self) -> Table {
        Table {
            occupied: self.occupied,
            active: self.active,
            flags: 0,
            erasing: self.erasing,
        }
    }

    /// Err(took effect): false if the slot table was not changed.
    fn generate<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        slot: u8,
        contribution: Option<&[u8; 32]>,
    ) -> Result<(), bool> {
        // The root is made in RAM first: if the CSPRNG fails nothing is
        // written.
        let root = new_root_mixed(p, slot, contribution).ok_or(false)?;
        // Anything an earlier, interrupted create left under this slot goes
        // next, so the new root starts with no passkeys.
        for i in 0..CAPACITY {
            match read_record(s, i) {
                Ok(Some(r)) if r.key_slot() == slot => {
                    s.erase(RECORD_KEY + i as u16).map_err(|_| false)?;
                }
                Ok(_) => {}
                Err(_) => return Err(false),
            }
        }
        if !p.save_root(slot, &root) {
            return Err(false);
        }
        let mut table = self.table();
        table.occupied |= 1 << slot;
        if !p.save_slots(&table.encode()) {
            // The root is written but unlisted: power-up records and
            // deletes it.
            return Err(false);
        }
        self.roots[slot as usize] = *root;
        self.occupied = table.occupied;
        self.index_loaded = false;
        Ok(())
    }

    fn erase<P: Platform, S: Store>(&mut self, p: &mut P, s: &mut S, slot: u8) -> Result<(), bool> {
        let bit = 1u8 << slot;
        let mut table = self.table();
        table.occupied &= !bit;
        table.erasing |= bit;
        if !p.save_slots(&table.encode()) {
            return Err(false);
        }
        // From here the slot is gone: its root leaves RAM at once.
        let mut roots = Zeroizing::new(self.roots);
        roots[slot as usize] = [0; 32];
        self.install(&table, &roots);
        if !delete_slot(p, s, slot) {
            return Err(true);
        }
        table.erasing &= !bit;
        if !p.save_slots(&table.encode()) {
            return Err(true);
        }
        self.erasing = table.erasing;
        Ok(())
    }

    fn select<P: Platform>(&mut self, p: &mut P, slot: u8) -> Result<(), bool> {
        let mut table = self.table();
        table.active = slot;
        if !p.save_slots(&table.encode()) {
            return Err(false);
        }
        self.active = slot;
        self.next.clear();
        self.listing.kind = LIST_NONE;
        self.index_loaded = false;
        Ok(())
    }
}
