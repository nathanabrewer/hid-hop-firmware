// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Key slots at power-up: the slot table's rules, the cleanup that is
//! recorded before it deletes, failing closed, and a reset that a power-up
//! finishes (docs/FIDO2.md, key slots).
mod common;
use common::*;
use hidhop_authenticator::slots::{Table, FLAG_RESET_INCOMPLETE};
use hidhop_authenticator::*;

fn table(occupied: u8, active: u8, flags: u8, erasing: u8) -> Vec<u8> {
    Table {
        occupied,
        active,
        flags,
        erasing,
    }
    .encode()
    .to_vec()
}

fn stored_table(sim: &Sim) -> Option<Table> {
    Table::decode(sim.platform.table.as_ref()?)
}

/// The stored passkey records: (index, slot field, length).
fn records(sim: &mut Sim) -> Vec<(usize, u8, usize)> {
    let mut out = vec![];
    for i in 0..CAPACITY {
        let mut buf = [0u8; RECORD_LEN];
        if let Some(len) = sim.store.read(RECORD_KEY + i as u16, &mut buf).unwrap() {
            out.push((i, buf[RECORD_LEN - 1], len));
        }
    }
    out
}

/// Rewrites record `i` as `slot`'s (the slot field is its last byte).
fn move_record(sim: &mut Sim, i: usize, slot: u8) {
    let mut buf = [0u8; RECORD_LEN];
    sim.store.read(RECORD_KEY + i as u16, &mut buf).unwrap();
    buf[RECORD_LEN - 1] = slot;
    sim.store.inner.write(RECORD_KEY + i as u16, &buf).unwrap();
}

/// Rewrites record `i` as firmware before key slots stored it (version 1,
/// one byte shorter: no slot field).
fn make_version_1(sim: &mut Sim, i: usize) {
    let mut buf = [0u8; RECORD_LEN];
    sim.store.read(RECORD_KEY + i as u16, &mut buf).unwrap();
    buf[0] = 1;
    sim.store
        .inner
        .write(RECORD_KEY + i as u16, &buf[..RECORD_LEN - 1])
        .unwrap();
}

/// A well-formed passkey record, as this firmware stores it.
fn record_bytes() -> Vec<u8> {
    let mut sim = Sim::new();
    make_rk(&mut sim, "a.example", b"u");
    let mut buf = [0u8; RECORD_LEN];
    sim.store.read(RECORD_KEY, &mut buf).unwrap();
    buf.to_vec()
}

fn make_rk(sim: &mut Sim, rp: &str, user: &[u8]) -> Registration {
    registration(&sim.ok(1, Some(&Make::new(rp, user).rk().body())))
}

fn signs_in(sim: &mut Sim, rp: &str, id: &[u8]) -> bool {
    sim.status(2, Some(&Get::new(rp).allow(id).body())) == status::OK
}

fn closed(sim: &mut Sim) -> bool {
    let make = Make::new("closed.example", b"c").body();
    sim.auth.storage_error() && sim.status(1, Some(&make)) != status::OK
}

#[test]
fn a_new_stick_makes_root_0_and_its_table() {
    let mut sim = Sim::unbooted();
    sim.platform.roots = [None; SLOTS];
    assert!(sim.boot());
    assert_eq!(sim.platform.saved.len(), 1);
    assert_eq!(sim.platform.saved[0].0, 0);
    assert_eq!(stored_table(&sim), Some(Table::first()));
    assert_eq!(sim.auth.slots(), (1, 0));
    let reg = make_rk(&mut sim, "a.example", b"u");
    assert_eq!(records(&mut sim), vec![(0, 0, RECORD_LEN)]);
    sim.power_cycle();
    assert_eq!(sim.platform.saved.len(), 1, "no second root");
    assert!(signs_in(&mut sim, "a.example", &reg.id));
}

#[test]
fn a_stick_from_before_key_slots_keeps_its_root_and_passkeys() {
    let mut sim = Sim::new();
    // Sim::new boots a stick with root 0 and no table: it gets table {0}.
    assert_eq!(stored_table(&sim), Some(Table::first()));
    assert!(sim.platform.saved.is_empty());
    let reg = make_rk(&mut sim, "a.example", b"u");
    make_version_1(&mut sim, 0);
    // Older firmware again, then this one: still slot 0's passkey.
    sim.platform.table = None;
    sim.platform.log.clear();
    sim.power_cycle();
    assert!(sim.platform.acts().is_empty());
    assert!(signs_in(&mut sim, "a.example", &reg.id));
    let get = sim.ok(2, Some(&Get::new("a.example").body()));
    assert_eq!(get.at(4).field("id").b(), b"u");
}

#[test]
fn anything_unexpected_fails_closed_and_creates_no_root() {
    type Setup = Box<dyn Fn(&mut Sim)>;
    let cases: Vec<(&str, Setup)> = vec![
        (
            "no table, another root",
            Box::new(|s| s.platform.roots[3] = Some([7; 32])),
        ),
        (
            "no table, root 0 unreadable",
            Box::new(|s| s.platform.roots_unreadable = 1),
        ),
        (
            "no table, root 0 all zero",
            Box::new(|s| s.platform.roots[0] = Some([0; 32])),
        ),
        (
            "no table, no root, passkeys",
            Box::new(|s| {
                s.platform.roots = [None; SLOTS];
                s.store.inner.write(RECORD_KEY, &record_bytes()).unwrap();
            }),
        ),
        (
            "no table, no root, a PIN",
            Box::new(|s| {
                s.platform.roots = [None; SLOTS];
                s.store.inner.write(PIN_KEY, &[0; 20]).unwrap();
            }),
        ),
        (
            "no table, no root, an unreadable record",
            Box::new(|s| {
                s.platform.roots = [None; SLOTS];
                s.store.inner.write(RECORD_KEY + 7, &[0xee; 9]).unwrap();
            }),
        ),
        (
            "table unreadable",
            Box::new(|s| s.platform.table_unreadable = true),
        ),
        (
            "table of the wrong length",
            Box::new(|s| s.platform.table = Some(table(1, 0, 0, 0)[..8].to_vec())),
        ),
        (
            "table torn",
            Box::new(|s| {
                let mut t = table(1, 0, 0, 0);
                t[6] ^= 0x10;
                s.platform.table = Some(t);
            }),
        ),
        (
            "active slot not occupied",
            Box::new(|s| s.platform.table = Some(table(1, 2, 0, 0))),
        ),
        (
            "occupied slot without a root",
            Box::new(|s| s.platform.table = Some(table(0b11, 0, 0, 0))),
        ),
        (
            "occupied slot with an unreadable root",
            Box::new(|s| {
                s.platform.roots[1] = Some([1; 32]);
                s.platform.roots_unreadable = 0b10;
                s.platform.table = Some(table(0b11, 0, 0, 0));
            }),
        ),
    ];
    for (name, setup) in cases {
        let mut sim = Sim::unbooted();
        setup(&mut sim);
        let table_before = sim.platform.table.clone();
        assert!(!sim.boot(), "{name}");
        assert!(closed(&mut sim), "{name}");
        assert!(sim.platform.saved.is_empty(), "{name}: no root made");
        assert_eq!(sim.platform.table, table_before, "{name}: table kept");
        assert_eq!(sim.auth.slots(), (0, 0xff), "{name}");
        // GetInfo still answers.
        sim.info();
    }
}

#[test]
fn reset_is_the_way_out_of_a_closed_stick() {
    let mut sim = Sim::unbooted();
    sim.platform.roots[2] = Some([2; 32]);
    sim.platform.roots[5] = Some([5; 32]);
    sim.store.inner.write(PIN_KEY, &[0; 20]).unwrap();
    sim.store
        .inner
        .write(RECORD_KEY + 4, &[1; RECORD_LEN])
        .unwrap();
    sim.platform.table = Some(vec![9; 9]);
    assert!(!sim.boot());
    sim.platform.now = 2_000;
    assert_eq!(sim.raw(&[7], false, None), [NEED_TOUCH]);
    assert_eq!(sim.raw(&[7], true, None), [status::OK]);
    assert_eq!(sim.platform.acts().last().unwrap().op, log::OP_RESET);
    assert_eq!(stored_table(&sim), Some(Table::first()));
    let saved = sim.platform.saved.clone();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].0, 0);
    assert_eq!(sim.platform.roots[0], Some(saved[0].1));
    assert!(sim.platform.roots[1..].iter().all(Option::is_none));
    assert!(sim.store.is_empty());
    assert!(!sim.auth.storage_error());
    let reg = make_rk(&mut sim, "a.example", b"u");
    sim.power_cycle();
    assert!(signs_in(&mut sim, "a.example", &reg.id));
}

#[test]
fn leftovers_of_an_unlisted_slot_are_recorded_before_they_go() {
    let mut sim = Sim::new();
    make_rk(&mut sim, "a.example", b"u");
    make_rk(&mut sim, "b.example", b"v");
    make_rk(&mut sim, "c.example", b"w");
    // Two passkeys and a root of slot 2, which the table does not list.
    move_record(&mut sim, 0, 2);
    move_record(&mut sim, 2, 2);
    sim.platform.roots[2] = Some([2; 32]);

    // The record cannot be written: nothing is deleted, the stick is closed.
    sim.platform.log_fail = true;
    assert!(!sim.power_cycle_closed());
    assert!(closed(&mut sim));
    assert_eq!(records(&mut sim).len(), 3);
    assert!(sim.platform.roots[2].is_some());

    // The next power-up can write it: one record for slot 2, then the
    // passkeys and the root go; slot 0's passkey stays.
    sim.platform.log_fail = false;
    sim.platform.log.clear();
    sim.power_cycle();
    let acts = sim.platform.acts();
    assert_eq!(acts.len(), 1);
    let act = acts[0];
    assert_eq!(
        (act.op, act.result, act.slot, act.flags, act.auth, act.signed),
        (log::OP_SLOT_ERASE, 0, 2, log::FLAG_BOOT, log::AUTH_NONE, 0)
    );
    assert_eq!(act.rp_id_hash, log::slot_site(0x01, 0, 2, true));
    assert_eq!(records(&mut sim), vec![(1, 0, RECORD_LEN)]);
    assert!(sim.platform.roots[2].is_none());
    assert_eq!(stored_table(&sim), Some(Table::first()));

    // Nothing left: the next power-up records nothing.
    sim.platform.log.clear();
    sim.power_cycle();
    assert!(sim.platform.acts().is_empty());

    // A passkey of an unlisted slot without its root is recorded too.
    move_record(&mut sim, 1, 6);
    sim.power_cycle();
    let act = sim.platform.acts()[0];
    assert_eq!(act.slot, 6);
    assert_eq!(act.rp_id_hash, log::slot_site(0x01, 0, 1, false));
    assert!(records(&mut sim).is_empty());
}

#[test]
fn an_erase_cut_short_is_finished_without_a_record() {
    let mut sim = Sim::new();
    make_rk(&mut sim, "a.example", b"u");
    make_rk(&mut sim, "b.example", b"v");
    move_record(&mut sim, 1, 3);
    sim.platform.roots[3] = Some([3; 32]);
    sim.platform.table = Some(table(0x01, 0, 0, 0b1000));
    sim.platform.log.clear();
    sim.power_cycle();
    assert!(sim.platform.acts().is_empty());
    assert_eq!(records(&mut sim), vec![(0, 0, RECORD_LEN)]);
    assert!(sim.platform.roots[3].is_none());
    assert_eq!(stored_table(&sim), Some(Table::first()));

    // If finishing fails, the marker stays and the stick still serves.
    move_record(&mut sim, 0, 3);
    sim.platform.table = Some(table(0x01, 0, 0, 0b1000));
    sim.auth = Authenticator::new();
    sim.platform.budget.set(Some(0));
    assert!(sim.boot());
    assert!(!sim.auth.storage_error());
    assert_eq!(
        table(0x01, 0, 0, 0b1000),
        *sim.platform.table.as_ref().unwrap()
    );
    sim.power_cycle();
    assert!(records(&mut sim).is_empty());
    assert_eq!(stored_table(&sim), Some(Table::first()));
}

#[test]
fn a_downgrade_then_this_firmware_records_what_older_firmware_left() {
    // Slot 1 is the only slot; older firmware, which knows only slot 0,
    // made a new root 0 and registered under it.
    let mut sim = Sim::new();
    sim.platform.roots[1] = Some([1; 32]);
    sim.platform.table = Some(table(0b10, 1, 0, 0));
    sim.power_cycle();
    let mine = make_rk(&mut sim, "mine.example", b"m");
    sim.platform.roots[0] = Some([0x33; 32]);
    let mut older = Sim::new();
    older.platform.roots[0] = Some([0x33; 32]);
    older.power_cycle();
    make_rk(&mut older, "old.example", b"o");
    let mut buf = [0u8; RECORD_LEN];
    older.store.read(RECORD_KEY, &mut buf).unwrap();
    buf[0] = 1;
    sim.store
        .inner
        .write(RECORD_KEY + 5, &buf[..RECORD_LEN - 1])
        .unwrap();

    sim.platform.log.clear();
    sim.power_cycle();
    let acts = sim.platform.acts();
    assert_eq!(acts.len(), 1);
    assert_eq!((acts[0].op, acts[0].slot), (log::OP_SLOT_ERASE, 0));
    assert_eq!(acts[0].rp_id_hash, log::slot_site(0b10, 1, 1, true));
    assert!(sim.platform.roots[0].is_none());
    assert_eq!(records(&mut sim), vec![(0, 1, RECORD_LEN)]);
    assert!(signs_in(&mut sim, "mine.example", &mine.id));
}

#[test]
fn a_reset_cut_at_any_write_is_finished_at_the_next_power_up() {
    let mut done = false;
    for cut in 0.. {
        let mut sim = Sim::new();
        sim.platform.roots[1] = Some([1; 32]);
        sim.platform.table = Some(table(0b11, 1, 0, 0));
        sim.power_cycle();
        let reg = make_rk(&mut sim, "a.example", b"u");
        set_pin(&mut sim, 2, "1234");
        let old = sim.platform.roots;
        sim.power_cycle();
        sim.platform.now = 500;
        assert_eq!(sim.raw(&[7], false, None), [NEED_TOUCH]);
        sim.platform.budget.set(Some(cut));
        let answer = sim.raw(&[7], true, None);
        let finished = answer == [status::OK];
        if !finished {
            assert_eq!(answer, [status::OTHER], "cut {cut}");
        }
        // Whatever was written, the next power-up serves the same slots
        // with new roots, no PIN and no passkeys.
        sim.power_cycle();
        assert_eq!(
            stored_table(&sim),
            Some(Table {
                occupied: 0b11,
                active: 1,
                flags: 0,
                erasing: 0,
            }),
            "cut {cut}"
        );
        if cut == 0 {
            // The flag was never written: the record does not claim a reset.
            let act = *sim
                .platform
                .acts()
                .iter()
                .rev()
                .find(|a| a.op == log::OP_RESET)
                .unwrap();
            assert_eq!(act.result, status::OTHER);
            assert!(!sim
                .platform
                .log
                .iter()
                .any(|l| matches!(l, Log::SetResult(_, 0))));
        }
        if cut > 0 {
            // From the first write on (the table's flag), the roots change.
            assert_ne!(sim.platform.roots[0], old[0], "cut {cut}");
            assert_ne!(sim.platform.roots[1], old[1], "cut {cut}");
            assert!(sim.store.is_empty(), "cut {cut}");
            assert!(!sim.info().at(4).field("clientPin").bool(), "cut {cut}");
            assert!(!signs_in(&mut sim, "a.example", &reg.id), "cut {cut}");
        } else {
            // The table write itself failed: nothing changed.
            assert_eq!(sim.platform.roots, old);
            assert!(signs_in(&mut sim, "a.example", &reg.id));
        }
        if finished {
            assert!(cut > 3, "a reset takes more writes than {cut}");
            done = true;
            break;
        }
    }
    assert!(done);
}

#[test]
fn a_reset_flag_left_in_the_table_is_finished_even_without_roots() {
    let mut sim = Sim::new();
    make_rk(&mut sim, "a.example", b"u");
    set_pin(&mut sim, 2, "1234");
    sim.platform.roots[0] = None;
    sim.platform.roots[4] = Some([4; 32]);
    sim.platform.table = Some(table(0x01, 0, FLAG_RESET_INCOMPLETE, 0b1_0000));
    sim.power_cycle();
    assert!(sim.platform.roots[0].is_some());
    assert!(sim.platform.roots[4].is_none());
    assert!(sim.store.is_empty());
    assert_eq!(stored_table(&sim), Some(Table::first()));
}

#[test]
fn a_cleanup_whose_delete_fails_is_marked_and_finished_without_a_second_record() {
    let mut sim = Sim::new();
    make_rk(&mut sim, "a.example", b"u");
    move_record(&mut sim, 0, 5);
    sim.platform.roots[5] = Some([5; 32]);
    // The record and the mark are written, then the deletes fail.
    sim.platform.log.clear();
    sim.auth = Authenticator::new();
    sim.platform.budget.set(Some(1));
    assert!(sim.boot());
    assert_eq!(sim.platform.acts().len(), 1);
    assert_eq!(stored_table(&sim).map(|t| t.erasing), Some(0b10_0000));
    assert!(!sim.auth.slot_allowed(SlotOp::Generate, 5));
    // The next power-up finishes it with no further record.
    sim.platform.log.clear();
    sim.power_cycle();
    assert!(sim.platform.acts().is_empty());
    assert!(records(&mut sim).is_empty());
    assert!(sim.platform.roots[5].is_none());
    assert_eq!(stored_table(&sim), Some(Table::first()));
}

#[test]
fn a_reset_that_answers_ok_leaves_no_unlisted_root() {
    let mut sim = Sim::new();
    sim.platform.roots[6] = Some([6; 32]);
    sim.platform.now = 500;
    assert_eq!(sim.raw(&[7], false, None), [NEED_TOUCH]);
    assert_eq!(sim.raw(&[7], true, None), [status::OK]);
    assert!(sim.platform.roots[6].is_none());
    let act = *sim.platform.acts().last().unwrap();
    assert_eq!(act.op, log::OP_RESET);
    assert!(matches!(
        sim.platform.log.last(),
        Some(Log::SetResult(_, 0))
    ));
}
