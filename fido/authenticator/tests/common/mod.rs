// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Test harness: CBOR values, a mock platform, a simulated transport, and a
//! PIN/UV protocol client written independently of the authenticator code.
#![allow(dead_code)]

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;
use hidhop_authenticator::*;
use hmac::{Hmac, Mac};
use minicbor::data::Type;
use minicbor::{encode::write::Cursor, Decoder, Encoder};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::ops::{Deref, DerefMut};
use std::rc::Rc;

/// Writes left before the power is cut (roots, the slot table and the store
/// together); None: never. Every write after the cut fails.
pub type Budget = Rc<Cell<Option<usize>>>;

fn spend(budget: &Budget) -> bool {
    match budget.get() {
        None => true,
        Some(0) => false,
        Some(n) => {
            budget.set(Some(n - 1));
            true
        }
    }
}

/// The RAM store, with the power cut shared with the platform.
pub struct CutStore {
    pub inner: MemoryStore,
    pub budget: Budget,
}

impl Deref for CutStore {
    type Target = MemoryStore;
    fn deref(&self) -> &MemoryStore {
        &self.inner
    }
}

impl DerefMut for CutStore {
    fn deref_mut(&mut self) -> &mut MemoryStore {
        &mut self.inner
    }
}

impl Store for CutStore {
    fn read(&mut self, key: u16, buf: &mut [u8]) -> Result<Option<usize>, StoreError> {
        self.inner.read(key, buf)
    }
    fn write(&mut self, key: u16, data: &[u8]) -> Result<(), StoreError> {
        if !spend(&self.budget) {
            return Err(StoreError);
        }
        self.inner.write(key, data)
    }
    fn erase(&mut self, key: u16) -> Result<(), StoreError> {
        if !spend(&self.budget) {
            return Err(StoreError);
        }
        self.inner.erase(key)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum V {
    U(u64),
    N(i64),
    B(Vec<u8>),
    T(String),
    A(Vec<V>),
    M(Vec<(V, V)>),
    Bool(bool),
}

pub fn t(s: &str) -> V {
    V::T(s.into())
}
pub fn b(x: &[u8]) -> V {
    V::B(x.to_vec())
}
pub fn u(x: u64) -> V {
    V::U(x)
}
pub fn m(entries: Vec<(V, V)>) -> V {
    V::M(entries)
}

impl V {
    pub fn encode(&self, e: &mut Encoder<Cursor<&mut [u8]>>) {
        match self {
            V::U(x) => drop(e.u64(*x).unwrap()),
            V::N(x) => drop(e.i64(*x).unwrap()),
            V::B(x) => drop(e.bytes(x).unwrap()),
            V::T(x) => drop(e.str(x).unwrap()),
            V::Bool(x) => drop(e.bool(*x).unwrap()),
            V::A(items) => {
                e.array(items.len() as u64).unwrap();
                for item in items {
                    item.encode(e);
                }
            }
            V::M(entries) => {
                e.map(entries.len() as u64).unwrap();
                for (k, v) in entries {
                    k.encode(e);
                    v.encode(e);
                }
            }
        }
    }
    pub fn bytes(&self) -> Vec<u8> {
        let mut buf = vec![0u8; 8192];
        let mut e = Encoder::new(Cursor::new(&mut buf[..]));
        self.encode(&mut e);
        let n = e.writer().position();
        buf.truncate(n);
        buf
    }
    pub fn decode(d: &mut Decoder<'_>) -> V {
        match d.datatype().unwrap() {
            Type::U8 | Type::U16 | Type::U32 | Type::U64 => V::U(d.u64().unwrap()),
            Type::I8 | Type::I16 | Type::I32 | Type::I64 => V::N(d.i64().unwrap()),
            Type::Bytes => V::B(d.bytes().unwrap().to_vec()),
            Type::String => V::T(d.str().unwrap().to_string()),
            Type::Bool => V::Bool(d.bool().unwrap()),
            Type::Array => {
                let n = d.array().unwrap().unwrap();
                V::A((0..n).map(|_| V::decode(d)).collect())
            }
            Type::Map => {
                let n = d.map().unwrap().unwrap();
                V::M((0..n).map(|_| (V::decode(d), V::decode(d))).collect())
            }
            other => panic!("unexpected CBOR type {other:?}"),
        }
    }
    pub fn parse(data: &[u8]) -> V {
        let mut d = Decoder::new(data);
        let v = V::decode(&mut d);
        assert_eq!(d.position(), data.len(), "trailing bytes");
        // Responses must be canonical: minimal encodings (re-encoding gives
        // the same bytes) and map keys sorted by length, then bytewise.
        assert_eq!(v.bytes(), data, "non-canonical CBOR");
        v.check_order();
        v
    }
    fn check_order(&self) {
        match self {
            V::A(items) => items.iter().for_each(V::check_order),
            V::M(entries) => {
                let keys: Vec<Vec<u8>> = entries.iter().map(|(k, _)| k.bytes()).collect();
                for pair in keys.windows(2) {
                    let ordered = (pair[0].len(), &pair[0]) < (pair[1].len(), &pair[1]);
                    assert!(ordered, "map keys out of canonical order: {self:?}");
                }
                entries.iter().for_each(|(_, v)| v.check_order());
            }
            _ => {}
        }
    }
    pub fn get(&self, key: &V) -> Option<&V> {
        match self {
            V::M(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn at(&self, key: u64) -> &V {
        self.get(&V::U(key))
            .unwrap_or_else(|| panic!("missing key {key} in {self:?}"))
    }
    pub fn field(&self, key: &str) -> &V {
        self.get(&t(key))
            .unwrap_or_else(|| panic!("missing {key} in {self:?}"))
    }
    pub fn has(&self, key: u64) -> bool {
        self.get(&V::U(key)).is_some()
    }
    pub fn b(&self) -> &[u8] {
        match self {
            V::B(x) => x,
            _ => panic!("not bytes: {self:?}"),
        }
    }
    pub fn u(&self) -> u64 {
        match self {
            V::U(x) => *x,
            _ => panic!("not uint: {self:?}"),
        }
    }
    pub fn t(&self) -> &str {
        match self {
            V::T(x) => x,
            _ => panic!("not text: {self:?}"),
        }
    }
    pub fn bool(&self) -> bool {
        match self {
            V::Bool(x) => *x,
            _ => panic!("not bool: {self:?}"),
        }
    }
    pub fn len(&self) -> usize {
        match self {
            V::A(x) => x.len(),
            V::M(x) => x.len(),
            _ => panic!("not a container"),
        }
    }
}

/// What the authenticator told the sign-in log, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Log {
    Act(LogAct, u32),
    SessionOpen(LogAct, u32),
    SessionSign,
    SessionClose(u8),
    More(u32),
    SetResult(u32, u8),
    Request(LogRequest),
    Outcome(u8, u8),
}

pub struct MockPlatform {
    rng: u64,
    pub now: u32,
    pub uv: bool,
    /// Every root saved, in order.
    pub saved: Vec<(u8, [u8; 32])>,
    /// The roots in flash now.
    pub roots: [Option<[u8; 32]>; SLOTS],
    /// The slot table in flash now (any bytes, to test damaged ones).
    pub table: Option<Vec<u8>>,
    /// Reads of the table fail.
    pub table_unreadable: bool,
    /// Reads of these slots' roots fail (bit n: slot n).
    pub roots_unreadable: u8,
    pub budget: Budget,
    pub fail_random: bool,
    /// Every call returns the same bytes (a generator stuck while reporting
    /// success).
    pub repeat_random: bool,
    /// Calls cycle through this many distinct outputs (a generator stuck in
    /// a loop while reporting success).
    pub cycle_random: Option<u64>,
    /// Calls made since `cycle_random` was set.
    pub cycle_calls: u64,
    /// Every call fills its buffer with this one byte.
    pub constant_random: Option<u8>,
    /// Root saves fail.
    pub fail_save: bool,
    /// What the build presents; a release build's by default.
    pub aaguid: [u8; 16],
    /// Every call into the sign-in log, in order (failed ones too).
    pub log: Vec<Log>,
    /// Every log write fails from now on.
    pub log_fail: bool,
    /// The log's answer to requests without an act.
    pub decision: LogDecision,
    /// Only the outcome of a PIN token request fails to be written.
    pub outcome_fail: bool,
    /// The next act's record ends the open session (the ring reached it).
    pub ring_ends_session: bool,
    pub next_seq: u32,
    pub session_open: bool,
}

impl MockPlatform {
    /// The acts recorded (written successfully), in order.
    pub fn acts(&self) -> Vec<LogAct> {
        self.log
            .iter()
            .filter_map(|l| match l {
                Log::Act(a, _) | Log::SessionOpen(a, _) => Some(*a),
                _ => None,
            })
            .collect()
    }
    /// The requests without an act, in order.
    pub fn requests(&self) -> Vec<LogRequest> {
        self.log
            .iter()
            .filter_map(|l| match l {
                Log::Request(r) => Some(*r),
                _ => None,
            })
            .collect()
    }
}

impl Platform for MockPlatform {
    fn random(&mut self, out: &mut [u8]) -> bool {
        if self.fail_random {
            return false;
        }
        if let Some(b) = self.constant_random {
            out.fill(b);
            return true;
        }
        if self.repeat_random {
            self.rng = 0x0bad_5eed_0bad_5eed;
        }
        if let Some(period) = self.cycle_random {
            let step = self.cycle_calls % period + 1;
            self.cycle_calls += 1;
            self.rng = 0x0bad_5eed_0bad_5eed ^ step.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        for byte in out {
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 7;
            self.rng ^= self.rng << 17;
            *byte = (self.rng >> 24) as u8;
        }
        true
    }
    fn now_ms(&self) -> u32 {
        self.now
    }
    fn uv_available(&self) -> bool {
        self.uv
    }
    fn aaguid(&self) -> [u8; 16] {
        self.aaguid
    }
    fn load_slots(&mut self, out: &mut [u8; slots::TABLE_LEN]) -> Stored {
        match &self.table {
            _ if self.table_unreadable => Stored::Unreadable,
            None => Stored::Absent,
            Some(t) if t.len() == slots::TABLE_LEN => {
                out.copy_from_slice(t);
                Stored::Found
            }
            Some(_) => Stored::Unreadable,
        }
    }
    fn save_slots(&mut self, table: &[u8; slots::TABLE_LEN]) -> bool {
        if !spend(&self.budget) {
            return false;
        }
        self.table = Some(table.to_vec());
        true
    }
    fn load_root(&mut self, slot: u8, out: &mut [u8; 32]) -> Stored {
        match self.roots[slot as usize] {
            _ if self.roots_unreadable & (1 << slot) != 0 => Stored::Unreadable,
            None => Stored::Absent,
            Some(root) => {
                *out = root;
                Stored::Found
            }
        }
    }
    fn save_root(&mut self, slot: u8, root: &[u8; 32]) -> bool {
        if self.fail_save || !spend(&self.budget) {
            return false;
        }
        self.saved.push((slot, *root));
        self.roots[slot as usize] = Some(*root);
        true
    }
    fn erase_root(&mut self, slot: u8) -> bool {
        if !spend(&self.budget) {
            return false;
        }
        self.roots[slot as usize] = None;
        true
    }
    fn log_act(&mut self, act: &LogAct) -> Option<Logged> {
        if self.log_fail {
            return None;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.log.push(Log::Act(*act, seq));
        let session_ended = self.ring_ends_session && self.session_open;
        if session_ended {
            self.session_open = false;
        }
        Some(Logged { seq, session_ended })
    }
    fn log_session_open(&mut self, act: &LogAct) -> Option<Logged> {
        if self.log_fail {
            return None;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.log.push(Log::SessionOpen(*act, seq));
        self.session_open = true;
        Some(Logged {
            seq,
            session_ended: false,
        })
    }
    fn log_session_sign(&mut self) -> bool {
        if self.log_fail || !self.session_open {
            return false;
        }
        self.log.push(Log::SessionSign);
        true
    }
    fn log_session_close(&mut self, state: u8) {
        self.session_open = false;
        self.log.push(Log::SessionClose(state));
    }
    fn log_more(&mut self, seq: u32) -> bool {
        if self.log_fail {
            return false;
        }
        self.log.push(Log::More(seq));
        true
    }
    fn log_set_result(&mut self, seq: u32, result: u8) {
        self.log.push(Log::SetResult(seq, result));
    }
    fn log_request(&mut self, request: &LogRequest) -> LogDecision {
        self.log.push(Log::Request(*request));
        if self.log_fail {
            return LogDecision::Failed;
        }
        self.decision
    }
    fn log_outcome(&mut self, kind: u8, result: u8) -> bool {
        if self.log_fail || self.outcome_fail {
            return false;
        }
        self.log.push(Log::Outcome(kind, result));
        true
    }
}

pub const ROOT: [u8; 32] = [0x5a; 32];

/// What the simulated user does when a request waits.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Uv {
    Approve,
    Deny,
    /// Never answers (no phone): a UV park is reported as is.
    Absent,
}

pub struct Sim {
    pub auth: Authenticator,
    pub store: CutStore,
    pub platform: MockPlatform,
    pub touch: bool,
    pub uv: Uv,
    /// Every (touched, uv) evidence combination the authenticator was asked with.
    pub calls: Vec<(bool, Option<bool>)>,
}

impl Sim {
    /// A stick as firmware before key slots left it: root 0 (`ROOT`), no
    /// table yet; booted.
    pub fn new() -> Self {
        let mut s = Self::unbooted();
        assert!(s.boot());
        s
    }

    /// The same, not yet powered up.
    pub fn unbooted() -> Self {
        let budget: Budget = Rc::new(Cell::new(None));
        let mut roots = [None; SLOTS];
        roots[0] = Some(ROOT);
        Sim {
            auth: Authenticator::new(),
            store: CutStore {
                inner: MemoryStore::new(),
                budget: budget.clone(),
            },
            platform: MockPlatform {
                rng: 0x1234_5678_9abc_def1,
                now: 1_000,
                uv: false,
                saved: vec![],
                roots,
                table: None,
                table_unreadable: false,
                roots_unreadable: 0,
                budget,
                fail_random: false,
                repeat_random: false,
                cycle_random: None,
                constant_random: None,
                cycle_calls: 0,
                fail_save: false,
                aaguid: aaguid::HIDHOP,
                log: vec![],
                log_fail: false,
                decision: LogDecision::Go,
                outcome_fail: false,
                ring_ends_session: false,
                next_seq: 0,
                session_open: false,
            },
            touch: true,
            uv: Uv::Absent,
            calls: vec![],
        }
    }

    /// Power-up of the authenticator; false if it fails closed.
    pub fn boot(&mut self) -> bool {
        self.auth.boot(&mut self.platform, &mut self.store)
    }

    /// Simulates a power cycle: RAM state is lost, the store, the table
    /// and the roots are kept, and any power cut is over.
    pub fn power_cycle(&mut self) {
        self.platform.budget.set(None);
        self.auth = Authenticator::new();
        self.platform.now = 1_000;
        assert!(self.boot(), "the stick failed closed at power-up");
    }

    /// The same, for a power-up that may fail closed.
    pub fn power_cycle_closed(&mut self) -> bool {
        self.platform.budget.set(None);
        self.auth = Authenticator::new();
        self.platform.now = 1_000;
        self.boot()
    }

    /// A slot change the owner pressed for, with nothing else in flight.
    pub fn slot(&mut self, op: SlotOp, slot: u8, contribution: Option<&[u8; 32]>) -> SlotResult {
        self.auth.slot_apply(
            &mut self.platform,
            &mut self.store,
            op,
            slot,
            contribution,
            false,
        )
    }

    /// Passkey records in the store (every slot's).
    pub fn passkeys(&mut self) -> usize {
        let mut buf = [0u8; RECORD_LEN];
        (0..CAPACITY)
            .filter(|i| {
                self.store
                    .read(RECORD_KEY + *i as u16, &mut buf)
                    .unwrap()
                    .is_some()
            })
            .count()
    }

    /// One raw call with explicit evidence.
    pub fn raw(&mut self, input: &[u8], touched: bool, uv: Option<bool>) -> Vec<u8> {
        self.calls.push((touched, uv));
        let mut out = [0xa5u8; MAX_MESSAGE];
        let n = self.auth.process(
            &mut self.platform,
            &mut self.store,
            input,
            touched,
            uv,
            &mut out,
        );
        assert!((1..=MAX_MESSAGE).contains(&n));
        assert!(
            out[n..].iter().all(|b| *b == 0),
            "stale bytes after response"
        );
        out[..n].to_vec()
    }

    /// Like the transport: the first call has no evidence; park statuses are
    /// answered with the simulated user's touch/UV and the request re-run.
    pub fn send(&mut self, command: u8, body: Option<&V>) -> Vec<u8> {
        let mut input = vec![command];
        if let Some(body) = body {
            input.extend(body.bytes());
        }
        let mut touched = false;
        let mut uv = None;
        let mut waits = 0;
        loop {
            let out = self.raw(&input, touched, uv);
            // The log asked to hold the request: wait, then run it again.
            if out.len() == 3 && out[0] == NEED_WAIT && waits < 3 {
                self.platform.now += u32::from(u16::from_le_bytes([out[1], out[2]]));
                waits += 1;
                continue;
            }
            let wants_touch = out == [NEED_TOUCH] || out == [NEED_UV_AND_TOUCH];
            let wants_uv = out == [NEED_UV] || out == [NEED_UV_AND_TOUCH];
            if !wants_touch && !wants_uv {
                return out;
            }
            let mut progressed = false;
            if wants_uv && uv.is_none() && self.uv != Uv::Absent {
                uv = Some(self.uv == Uv::Approve);
                progressed = true;
            } else if wants_touch && !touched && self.touch {
                touched = true;
                progressed = true;
            }
            if !progressed {
                return out; // The user never acts: the transport would time out.
            }
        }
    }

    /// Sends and expects success; returns the decoded response (or Null map).
    pub fn ok(&mut self, command: u8, body: Option<&V>) -> V {
        let out = self.send(command, body);
        assert_eq!(out[0], 0, "command {command:#x} failed with {:#x}", out[0]);
        if out.len() == 1 {
            V::M(vec![])
        } else {
            V::parse(&out[1..])
        }
    }

    pub fn status(&mut self, command: u8, body: Option<&V>) -> u8 {
        let out = self.send(command, body);
        if out[0] != 0 {
            assert_eq!(out.len(), 1, "error with payload");
        }
        out[0]
    }

    pub fn info(&mut self) -> V {
        self.ok(0x04, None)
    }
}

// ---- PIN/UV auth protocol client (independent implementation) ----

type HmacSha256 = Hmac<Sha256>;

pub fn hmac(key: &[u8], data: &[&[u8]]) -> [u8; 32] {
    let mut h = <HmacSha256 as Mac>::new_from_slice(key).unwrap();
    for d in data {
        h.update(d);
    }
    h.finalize().into_bytes().into()
}

fn hkdf(z: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac(&[0u8; 32], &[z]);
    hmac(&prk, &[info, &[1]])
}

pub struct Client {
    pub protocol: u8,
    pub shared: Vec<u8>,
    pub cose: V,
    iv: u8,
}

impl Client {
    /// getKeyAgreement and encapsulate().
    pub fn new(sim: &mut Sim, protocol: u8) -> Client {
        Self::with_secret(sim, protocol, [0x11 + protocol; 32])
    }

    pub fn with_secret(sim: &mut Sim, protocol: u8, secret: [u8; 32]) -> Client {
        let r = sim.ok(
            0x06,
            Some(&m(vec![(u(1), u(protocol as u64)), (u(2), u(2))])),
        );
        let key = r.at(1);
        assert_eq!(key.get(&V::U(1)), Some(&V::U(2)));
        assert_eq!(key.get(&V::U(3)), Some(&V::N(-25)));
        assert_eq!(key.get(&V::N(-1)), Some(&V::U(1)));
        let mut point = vec![4u8];
        point.extend(key.get(&V::N(-2)).unwrap().b());
        point.extend(key.get(&V::N(-3)).unwrap().b());
        let peer = PublicKey::from_sec1_bytes(&point).unwrap();
        let sk = SecretKey::from_slice(&secret).unwrap();
        let z: [u8; 32] = (peer.to_projective() * *sk.to_nonzero_scalar())
            .to_affine()
            .x()
            .into();
        let shared = if protocol == 1 {
            Sha256::digest(z).to_vec()
        } else {
            [hkdf(&z, b"CTAP2 HMAC key"), hkdf(&z, b"CTAP2 AES key")].concat()
        };
        let public = sk.public_key().to_encoded_point(false);
        let cose = m(vec![
            (u(1), u(2)),
            (u(3), V::N(-25)),
            (V::N(-1), u(1)),
            (V::N(-2), b(public.x().unwrap())),
            (V::N(-3), b(public.y().unwrap())),
        ]);
        Client {
            protocol,
            shared,
            cose,
            iv: 0,
        }
    }

    fn aes_key(&self) -> &[u8] {
        if self.protocol == 1 {
            &self.shared
        } else {
            &self.shared[32..]
        }
    }

    pub fn encrypt(&mut self, plain: &[u8]) -> Vec<u8> {
        let cipher = Aes256::new_from_slice(self.aes_key()).unwrap();
        self.iv = self.iv.wrapping_add(1);
        let iv = if self.protocol == 1 {
            [0u8; 16]
        } else {
            [self.iv; 16]
        };
        let mut chain = iv;
        let mut out = if self.protocol == 1 {
            vec![]
        } else {
            iv.to_vec()
        };
        for block in plain.chunks(16) {
            let mut x = [0u8; 16];
            for i in 0..16 {
                x[i] = block[i] ^ chain[i];
            }
            cipher.encrypt_block((&mut x).into());
            chain = x;
            out.extend(x);
        }
        out
    }

    pub fn decrypt(&self, data: &[u8]) -> Vec<u8> {
        let cipher = Aes256::new_from_slice(self.aes_key()).unwrap();
        let (mut chain, body) = if self.protocol == 1 {
            ([0u8; 16], data)
        } else {
            (data[..16].try_into().unwrap(), &data[16..])
        };
        let mut out = vec![];
        for block in body.chunks(16) {
            let mut x: [u8; 16] = block.try_into().unwrap();
            cipher.decrypt_block((&mut x).into());
            for i in 0..16 {
                x[i] ^= chain[i];
            }
            chain = block.try_into().unwrap();
            out.extend(x);
        }
        out
    }

    pub fn authenticate(&self, key: &[u8], data: &[&[u8]]) -> Vec<u8> {
        let key = if key.len() > 32 { &key[..32] } else { key };
        let tag = hmac(key, data);
        if self.protocol == 1 {
            tag[..16].to_vec()
        } else {
            tag.to_vec()
        }
    }

    pub fn auth_shared(&self, data: &[&[u8]]) -> Vec<u8> {
        self.authenticate(&self.shared.clone(), data)
    }
}

pub fn padded(pin: &str) -> Vec<u8> {
    let mut p = pin.as_bytes().to_vec();
    p.resize(64, 0);
    p
}

pub fn pin_hash(pin: &str) -> Vec<u8> {
    Sha256::digest(pin.as_bytes())[..16].to_vec()
}

pub fn set_pin_request(c: &mut Client, pin: &str) -> V {
    let enc = c.encrypt(&padded(pin));
    let tag = c.auth_shared(&[&enc]);
    m(vec![
        (u(1), u(c.protocol as u64)),
        (u(2), u(3)),
        (u(3), c.cose.clone()),
        (u(4), V::B(tag)),
        (u(5), V::B(enc)),
    ])
}

pub fn set_pin(sim: &mut Sim, protocol: u8, pin: &str) {
    let mut c = Client::new(sim, protocol);
    let req = set_pin_request(&mut c, pin);
    sim.ok(0x06, Some(&req));
}

pub fn token_request(c: &mut Client, pin: &str, permissions: Option<u64>, rp: Option<&str>) -> V {
    let enc = c.encrypt(&pin_hash(pin));
    let mut entries = vec![
        (u(1), u(c.protocol as u64)),
        (u(2), u(if permissions.is_some() { 9 } else { 5 })),
        (u(3), c.cose.clone()),
        (u(6), V::B(enc)),
    ];
    if let Some(p) = permissions {
        entries.push((u(9), u(p)));
    }
    if let Some(rp) = rp {
        entries.push((u(10), t(rp)));
    }
    m(entries)
}

/// Obtains a pinUvAuthToken; returns (client, token).
pub fn token(
    sim: &mut Sim,
    protocol: u8,
    pin: &str,
    permissions: Option<u64>,
    rp: Option<&str>,
) -> (Client, Vec<u8>) {
    let mut c = Client::new(sim, protocol);
    let req = token_request(&mut c, pin, permissions, rp);
    let r = sim.ok(0x06, Some(&req));
    let tok = c.decrypt(r.at(2).b());
    assert_eq!(tok.len(), 32);
    (c, tok)
}

pub const CDH: [u8; 32] = [42; 32];

pub fn es256() -> V {
    V::A(vec![m(vec![
        (t("alg"), V::N(-7)),
        (t("type"), t("public-key")),
    ])])
}

pub fn user(id: &[u8], name: &str) -> V {
    m(vec![
        (t("id"), b(id)),
        (t("name"), t(name)),
        (t("displayName"), t(&format!("{name} display"))),
    ])
}

pub fn descriptor(id: &[u8]) -> V {
    m(vec![(t("id"), b(id)), (t("type"), t("public-key"))])
}

/// MakeCredential request builder.
pub struct Make {
    pub rp: String,
    pub user_id: Vec<u8>,
    pub name: String,
    pub rk: Option<bool>,
    pub uv: Option<bool>,
    pub up: Option<bool>,
    pub exclude: Vec<Vec<u8>>,
    pub extensions: Vec<(V, V)>,
    pub auth: Option<(u8, Vec<u8>)>,
}

impl Make {
    pub fn new(rp: &str, user_id: &[u8]) -> Make {
        Make {
            rp: rp.into(),
            user_id: user_id.to_vec(),
            name: "alice".into(),
            rk: None,
            uv: None,
            up: None,
            exclude: vec![],
            extensions: vec![],
            auth: None,
        }
    }
    pub fn rk(mut self) -> Self {
        self.rk = Some(true);
        self
    }
    pub fn name(mut self, name: &str) -> Self {
        self.name = name.into();
        self
    }
    pub fn uv(mut self) -> Self {
        self.uv = Some(true);
        self
    }
    pub fn exclude(mut self, id: &[u8]) -> Self {
        self.exclude.push(id.to_vec());
        self
    }
    pub fn ext(mut self, k: &str, v: V) -> Self {
        self.extensions.push((t(k), v));
        self
    }
    /// pinUvAuthParam from a token.
    pub fn token(mut self, c: &Client, tok: &[u8]) -> Self {
        self.auth = Some((c.protocol, c.authenticate(tok, &[&CDH])));
        self
    }
    pub fn param(mut self, protocol: u8, param: Vec<u8>) -> Self {
        self.auth = Some((protocol, param));
        self
    }
    pub fn body(&self) -> V {
        let mut e = vec![
            (u(1), b(&CDH)),
            (u(2), m(vec![(t("id"), t(&self.rp)), (t("name"), t("RP"))])),
            (u(3), user(&self.user_id, &self.name)),
            (u(4), es256()),
        ];
        if !self.exclude.is_empty() {
            e.push((
                u(5),
                V::A(self.exclude.iter().map(|id| descriptor(id)).collect()),
            ));
        }
        if !self.extensions.is_empty() {
            e.push((u(6), V::M(self.extensions.clone())));
        }
        let mut options = vec![];
        if let Some(x) = self.rk {
            options.push((t("rk"), V::Bool(x)));
        }
        if let Some(x) = self.up {
            options.push((t("up"), V::Bool(x)));
        }
        if let Some(x) = self.uv {
            options.push((t("uv"), V::Bool(x)));
        }
        if !options.is_empty() {
            e.push((u(7), V::M(options)));
        }
        if let Some((protocol, param)) = &self.auth {
            e.push((u(8), V::B(param.clone())));
            e.push((u(9), u(*protocol as u64)));
        }
        V::M(e)
    }
}

/// GetAssertion request builder.
pub struct Get {
    pub rp: String,
    pub allow: Vec<Vec<u8>>,
    pub up: Option<bool>,
    pub uv: Option<bool>,
    pub extensions: Vec<(V, V)>,
    pub auth: Option<(u8, Vec<u8>)>,
}

impl Get {
    pub fn new(rp: &str) -> Get {
        Get {
            rp: rp.into(),
            allow: vec![],
            up: None,
            uv: None,
            extensions: vec![],
            auth: None,
        }
    }
    pub fn allow(mut self, id: &[u8]) -> Self {
        self.allow.push(id.to_vec());
        self
    }
    pub fn silent(mut self) -> Self {
        self.up = Some(false);
        self
    }
    pub fn uv(mut self) -> Self {
        self.uv = Some(true);
        self
    }
    pub fn token(mut self, c: &Client, tok: &[u8]) -> Self {
        self.auth = Some((c.protocol, c.authenticate(tok, &[&CDH])));
        self
    }
    pub fn ext(mut self, k: &str, v: V) -> Self {
        self.extensions.push((t(k), v));
        self
    }
    pub fn body(&self) -> V {
        let mut e = vec![(u(1), t(&self.rp)), (u(2), b(&CDH))];
        if !self.allow.is_empty() {
            e.push((
                u(3),
                V::A(self.allow.iter().map(|id| descriptor(id)).collect()),
            ));
        }
        if !self.extensions.is_empty() {
            e.push((u(4), V::M(self.extensions.clone())));
        }
        let mut options = vec![];
        if let Some(x) = self.up {
            options.push((t("up"), V::Bool(x)));
        }
        if let Some(x) = self.uv {
            options.push((t("uv"), V::Bool(x)));
        }
        if !options.is_empty() {
            e.push((u(5), V::M(options)));
        }
        if let Some((protocol, param)) = &self.auth {
            e.push((u(6), V::B(param.clone())));
            e.push((u(7), u(*protocol as u64)));
        }
        V::M(e)
    }
}

/// Parsed attested credential from a MakeCredential response.
pub struct Registration {
    pub auth: Vec<u8>,
    pub flags: u8,
    pub id: Vec<u8>,
    pub key: VerifyingKey,
    pub extensions: Option<V>,
}

pub fn registration(r: &V) -> Registration {
    assert_eq!(r.at(1).t(), "none");
    assert_eq!(r.at(3), &V::M(vec![]));
    let auth = r.at(2).b().to_vec();
    let flags = auth[32];
    assert_eq!(&auth[33..37], &[0; 4]);
    let len = u16::from_be_bytes([auth[53], auth[54]]) as usize;
    let id = auth[55..55 + len].to_vec();
    let mut d = Decoder::new(&auth[55 + len..]);
    let cose = V::decode(&mut d);
    let mut point = vec![4u8];
    point.extend(cose.get(&V::N(-2)).unwrap().b());
    point.extend(cose.get(&V::N(-3)).unwrap().b());
    assert_eq!(cose.get(&V::U(3)), Some(&V::N(-7)));
    let key = VerifyingKey::from_sec1_bytes(&point).unwrap();
    let extensions = if flags & 0x80 != 0 {
        Some(V::decode(&mut d))
    } else {
        None
    };
    assert_eq!(d.position(), auth.len() - 55 - len);
    Registration {
        auth,
        flags,
        id,
        key,
        extensions,
    }
}

/// Verifies an assertion signature over authData || CDH and returns authData.
pub fn verify_assertion(r: &V, key: &VerifyingKey) -> Vec<u8> {
    let auth = r.at(2).b().to_vec();
    let mut signed = auth.clone();
    signed.extend(CDH);
    let sig = Signature::from_der(r.at(3).b()).unwrap();
    key.verify(&signed, &sig).expect("assertion signature");
    auth
}

pub fn rp_hash(rp: &str) -> Vec<u8> {
    Sha256::digest(rp.as_bytes()).to_vec()
}
