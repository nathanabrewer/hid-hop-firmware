// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Key slot changes from the phone: create, erase, make active. Each is
//! recorded before it takes effect, drops what a request earned under the
//! old slot, and leaves a store a power-up can always make sense of.
mod common;
use common::*;
use hidhop_authenticator::slots::Table;
use hidhop_authenticator::*;

fn stored_table(sim: &Sim) -> Table {
    Table::decode(sim.platform.table.as_ref().unwrap()).unwrap()
}

fn make_rk(sim: &mut Sim, rp: &str, user: &[u8]) -> Registration {
    registration(&sim.ok(1, Some(&Make::new(rp, user).rk().body())))
}

fn signs_in(sim: &mut Sim, rp: &str, id: &[u8]) -> bool {
    sim.status(2, Some(&Get::new(rp).allow(id).body())) == status::OK
}

fn last_act(sim: &Sim) -> LogAct {
    *sim.platform.acts().last().unwrap()
}

#[test]
fn create_then_make_active_then_back() {
    let mut sim = Sim::new();
    let in0 = make_rk(&mut sim, "a.example", b"u");

    assert_eq!(sim.slot(SlotOp::Generate, 1, None), SlotResult::Done);
    let act = last_act(&sim);
    assert_eq!(
        (act.op, act.result, act.slot, act.flags, act.auth, act.signed),
        (
            log::OP_SLOT_CREATE,
            0,
            1,
            log::SIGNED_UP,
            log::AUTH_PRESS,
            0
        )
    );
    assert_eq!(act.rp_id_hash, log::slot_site(0b11, 0, 0, false));
    assert_eq!(sim.platform.saved.last().unwrap().0, 1);
    assert_eq!(stored_table(&sim).occupied, 0b11);
    assert_eq!(sim.auth.slots(), (0b11, 0));
    // Slot 0 is still the one that signs.
    assert!(signs_in(&mut sim, "a.example", &in0.id));

    assert_eq!(sim.slot(SlotOp::Select, 1, None), SlotResult::Done);
    let act = last_act(&sim);
    assert_eq!((act.op, act.slot), (log::OP_SLOT_SELECT, 1));
    assert_eq!(act.rp_id_hash, log::slot_site(0b11, 1, 0, false));
    assert_eq!(stored_table(&sim).active, 1);
    assert!(!signs_in(&mut sim, "a.example", &in0.id));
    let in1 = make_rk(&mut sim, "a.example", b"u");
    assert_eq!(in1.id[1], 0);
    assert!(signs_in(&mut sim, "a.example", &in1.id));
    // Both passkeys are kept; each slot sees its own.
    assert_eq!(sim.passkeys(), 2);

    // It survives a power cycle, and selecting back restores slot 0's.
    sim.power_cycle();
    assert_eq!(sim.auth.slots(), (0b11, 1));
    assert!(signs_in(&mut sim, "a.example", &in1.id));
    assert_eq!(sim.slot(SlotOp::Select, 0, None), SlotResult::Done);
    assert!(signs_in(&mut sim, "a.example", &in0.id));
    assert!(!signs_in(&mut sim, "a.example", &in1.id));
}

#[test]
fn a_contribution_is_recorded_and_changes_the_root() {
    let mut a = Sim::new();
    let mut b = Sim::new();
    assert_eq!(a.slot(SlotOp::Generate, 2, None), SlotResult::Done);
    assert_eq!(
        b.slot(SlotOp::Generate, 2, Some(&[0x77; 32])),
        SlotResult::Done
    );
    assert_eq!(last_act(&b).flags, log::SIGNED_UP | log::FLAG_CONTRIBUTION);
    // Same CSPRNG output in both simulations: only the contribution differs.
    assert_ne!(a.platform.roots[2], b.platform.roots[2]);
    // A contribution is for creating only.
    assert_eq!(
        b.slot(SlotOp::Select, 2, Some(&[1; 32])),
        SlotResult::WrongState
    );
}

#[test]
fn ops_on_the_wrong_slot_write_nothing() {
    let mut sim = Sim::new();
    assert_eq!(sim.slot(SlotOp::Generate, 1, None), SlotResult::Done);
    sim.platform.log.clear();
    let before = (sim.platform.table.clone(), sim.platform.roots);
    for (op, slot) in [
        (SlotOp::Generate, 0), // occupied
        (SlotOp::Generate, 8), // out of range
        (SlotOp::Erase, 0),    // the active slot
        (SlotOp::Erase, 3),    // empty
        (SlotOp::Select, 3),   // empty
        (SlotOp::Select, 9),
    ] {
        assert!(!sim.auth.slot_allowed(op, slot), "{op:?} {slot}");
        assert_eq!(
            sim.slot(op, slot, None),
            SlotResult::WrongState,
            "{op:?} {slot}"
        );
    }
    assert!(sim.platform.log.is_empty());
    assert_eq!((sim.platform.table.clone(), sim.platform.roots), before);
    // A slot whose erase is unfinished cannot be created again until a
    // power-up finishes the erase.
    sim.platform.table = Some(
        Table {
            occupied: 0x01,
            active: 0,
            flags: 0,
            erasing: 0b10,
        }
        .encode()
        .to_vec(),
    );
    sim.auth = Authenticator::new();
    sim.platform.budget.set(Some(0));
    assert!(sim.boot());
    assert!(!sim.auth.slot_allowed(SlotOp::Generate, 1));
    // A closed stick changes nothing.
    sim.platform.table_unreadable = true;
    assert!(!sim.power_cycle_closed());
    assert!(!sim.auth.slot_allowed(SlotOp::Select, 0));
    assert_eq!(sim.slot(SlotOp::Generate, 2, None), SlotResult::WrongState);
}

#[test]
fn erase_deletes_only_that_slot_and_records_what_went() {
    let mut sim = Sim::new();
    let in0 = make_rk(&mut sim, "a.example", b"u");
    assert_eq!(sim.slot(SlotOp::Generate, 4, None), SlotResult::Done);
    assert_eq!(sim.slot(SlotOp::Select, 4, None), SlotResult::Done);
    make_rk(&mut sim, "a.example", b"v");
    make_rk(&mut sim, "b.example", b"w");
    assert_eq!(sim.slot(SlotOp::Select, 0, None), SlotResult::Done);
    assert_eq!(sim.passkeys(), 3);

    assert_eq!(sim.slot(SlotOp::Erase, 4, None), SlotResult::Done);
    let act = last_act(&sim);
    assert_eq!(
        (act.op, act.slot, act.flags),
        (log::OP_SLOT_ERASE, 4, log::SIGNED_UP)
    );
    assert_eq!(act.rp_id_hash, log::slot_site(0x01, 0, 2, true));
    assert_eq!(sim.passkeys(), 1);
    assert!(sim.platform.roots[4].is_none());
    assert_eq!(stored_table(&sim), Table::first());
    assert!(signs_in(&mut sim, "a.example", &in0.id));
    // A new slot 4 starts empty, with a new root.
    let old_root = sim
        .platform
        .saved
        .iter()
        .rev()
        .find(|(s, _)| *s == 4)
        .unwrap()
        .1;
    assert_eq!(sim.slot(SlotOp::Generate, 4, None), SlotResult::Done);
    assert_ne!(sim.platform.roots[4], Some(old_root));
}

#[test]
fn a_record_that_cannot_be_written_changes_nothing() {
    let mut sim = Sim::new();
    make_rk(&mut sim, "a.example", b"u");
    assert_eq!(sim.slot(SlotOp::Generate, 1, None), SlotResult::Done);
    sim.platform.log_fail = true;
    let before = (
        sim.platform.table.clone(),
        sim.platform.roots,
        sim.passkeys(),
    );
    for (op, slot) in [
        (SlotOp::Generate, 2),
        (SlotOp::Erase, 1),
        (SlotOp::Select, 1),
    ] {
        assert_eq!(sim.slot(op, slot, None), SlotResult::NotRecorded, "{op:?}");
    }
    assert_eq!(
        (
            sim.platform.table.clone(),
            sim.platform.roots,
            sim.passkeys()
        ),
        before
    );
    assert_eq!(sim.auth.slots(), (0b11, 0));
}

#[test]
fn nothing_earned_under_one_slot_survives_a_change() {
    // A PIN token.
    let mut sim = Sim::new();
    set_pin(&mut sim, 2, "1234");
    let (c, tok) = token(&mut sim, 2, "1234", Some(1), Some("a.example"));
    let make = |c: &Client, tok: &[u8]| Make::new("a.example", b"u").rk().token(c, tok).body();
    assert_eq!(sim.status(1, Some(&make(&c, &tok))), status::OK);
    assert_eq!(sim.slot(SlotOp::Generate, 1, None), SlotResult::Done);
    assert_eq!(
        sim.status(1, Some(&make(&c, &tok))),
        status::PIN_AUTH_INVALID
    );

    // A registration parked for a press: the change waits for it.
    let mut sim = Sim::new();
    let mut input = vec![1];
    input.extend(Make::new("a.example", b"u").body().bytes());
    assert_eq!(sim.raw(&input, false, None), [NEED_TOUCH]);
    assert_eq!(sim.slot(SlotOp::Generate, 1, None), SlotResult::Busy);
    assert!(sim.platform.acts().is_empty());
    // And a request the firmware says is in flight.
    let mut sim = Sim::new();
    let busy = sim.auth.slot_apply(
        &mut sim.platform,
        &mut sim.store,
        SlotOp::Generate,
        1,
        None,
        true,
    );
    assert_eq!(busy, SlotResult::Busy);
    assert_eq!(sim.platform.table, Some(Table::first().encode().to_vec()));
}

#[test]
fn create_cut_at_any_write_leaves_a_stick_that_powers_up() {
    for cut in 0.. {
        let mut sim = Sim::new();
        make_rk(&mut sim, "a.example", b"u");
        sim.platform.log.clear();
        sim.platform.budget.set(Some(cut));
        let result = sim.slot(SlotOp::Generate, 3, Some(&[5; 32]));
        sim.power_cycle();
        let table = stored_table(&sim);
        if result == SlotResult::Done {
            assert_eq!(table.occupied, 0b1001);
            assert!(sim.platform.roots[3].is_some());
            break;
        }
        assert_eq!(result, SlotResult::Failed, "cut {cut}");
        // Not listed: the root (if written) was recorded and deleted at
        // power-up, and the create's record says it failed.
        assert_eq!(table, Table::first(), "cut {cut}");
        assert!(sim.platform.roots[3].is_none(), "cut {cut}");
        assert!(sim
            .platform
            .log
            .iter()
            .any(|l| matches!(l, Log::SetResult(_, status::OTHER))));
        assert_eq!(sim.passkeys(), 1, "cut {cut}");
    }
}

#[test]
fn erase_cut_at_any_write_is_finished_at_power_up() {
    for cut in 0.. {
        let mut sim = Sim::new();
        assert_eq!(sim.slot(SlotOp::Generate, 2, None), SlotResult::Done);
        assert_eq!(sim.slot(SlotOp::Select, 2, None), SlotResult::Done);
        make_rk(&mut sim, "a.example", b"u");
        make_rk(&mut sim, "b.example", b"v");
        assert_eq!(sim.slot(SlotOp::Select, 0, None), SlotResult::Done);
        sim.platform.budget.set(Some(cut));
        let result = sim.slot(SlotOp::Erase, 2, None);
        if cut == 0 {
            // The table write failed: slot 2 is untouched, and the record
            // says the erase failed.
            assert_eq!(result, SlotResult::Failed);
            sim.power_cycle();
            assert_eq!(stored_table(&sim).occupied, 0b101);
            assert_eq!(sim.passkeys(), 2);
            continue;
        }
        if cut == 2 {
            // The table write, then the root: the secret goes first.
            assert!(sim.platform.roots[2].is_none());
            assert_eq!(sim.passkeys(), 2);
        }
        // From the table write on, the slot is gone, now or at power-up,
        // with no further record.
        assert_eq!(sim.auth.slots(), (0x01, 0), "cut {cut}");
        sim.platform.log.clear();
        sim.power_cycle();
        assert!(sim.platform.acts().is_empty(), "cut {cut}");
        assert_eq!(stored_table(&sim), Table::first(), "cut {cut}");
        assert!(sim.platform.roots[2].is_none(), "cut {cut}");
        assert_eq!(sim.passkeys(), 0, "cut {cut}");
        if result == SlotResult::Done {
            break;
        }
        assert_eq!(result, SlotResult::Failed, "cut {cut}");
    }
}
