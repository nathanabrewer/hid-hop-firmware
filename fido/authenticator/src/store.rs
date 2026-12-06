// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! Persistent state: the PIN record and fixed-size discoverable-credential records.
//!
//! The firmware implements [`Store`] over its flash key-value store. Every
//! record is written whole, so a record is either the old or the new value
//! as long as the backend writes atomically (Zephyr NVS does).

/// Backend failure. Reads that fail are never treated as "absent": a broken
/// store must not look like a device without a PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreError;

pub trait Store {
    /// Copies record `key` into `buf` and returns its length, or `Ok(None)` if
    /// the record does not exist. A record longer than `buf` is an error.
    fn read(&mut self, key: u16, buf: &mut [u8]) -> Result<Option<usize>, StoreError>;
    /// Replaces record `key` with `data`.
    fn write(&mut self, key: u16, data: &[u8]) -> Result<(), StoreError>;
    /// Removes record `key`. Removing an absent record succeeds.
    fn erase(&mut self, key: u16) -> Result<(), StoreError>;
}

/// PIN hash, retries and PIN policy.
pub const PIN_KEY: u16 = 0x0000;
/// Discoverable credential `n` is stored under `RECORD_KEY + n`, n < CAPACITY.
pub const RECORD_KEY: u16 = 0x0100;
/// Number of discoverable credentials the device can hold.
pub const CAPACITY: usize = 32;
pub const PIN_LEN: usize = 20;

// Record layout. Strings are UTF-8, already truncated on a character boundary.
const VERSION: usize = 0;
const PROTECT: usize = 1;
const SEQ: usize = 2;
const ID: usize = 6;
const RP_HASH: usize = ID + crate::HANDLE_LEN;
const RP: usize = RP_HASH + 32;
pub(crate) const RP_MAX: usize = 32;
const USER_ID: usize = RP + 1 + RP_MAX;
pub(crate) const USER_ID_MAX: usize = 64;
const NAME: usize = USER_ID + 1 + USER_ID_MAX;
pub(crate) const NAME_MAX: usize = 64;
const DISPLAY: usize = NAME + 1 + NAME_MAX;
/// Size of a version 1 record (firmware before key slots): every one of
/// them belongs to slot 0.
pub(crate) const RECORD_LEN_V1: usize = DISPLAY + 1 + NAME_MAX;
/// The key slot whose root issued the credential (version 2).
const KEY_SLOT: usize = RECORD_LEN_V1;
/// Size of one discoverable-credential record.
pub const RECORD_LEN: usize = KEY_SLOT + 1;
const RECORD_VERSION: u8 = 2;

/// One discoverable credential. The private key is not stored: it is
/// re-derived from the slot root and the credential ID, exactly as for
/// non-discoverable credentials.
#[derive(Clone)]
pub(crate) struct Record {
    pub bytes: [u8; RECORD_LEN],
}

fn put(bytes: &mut [u8], at: usize, max: usize, value: &[u8]) {
    let len = value.len().min(max);
    bytes[at] = len as u8;
    bytes[at + 1..at + 1 + max].fill(0);
    bytes[at + 1..at + 1 + len].copy_from_slice(&value[..len]);
}

fn get(bytes: &[u8], at: usize) -> &[u8] {
    &bytes[at + 1..at + 1 + bytes[at] as usize]
}

/// Longest prefix of `s` that fits `max` bytes without splitting a character.
pub(crate) fn truncate(s: &str, max: usize) -> &[u8] {
    if s.len() <= max {
        return s.as_bytes();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s.as_bytes()[..end]
}

/// RP ID truncation of CTAP 2.1 §6.8.7, used only for display in credential
/// management. Never used for comparisons (the record keeps the full hash).
/// Leading partial UTF-8 sequences after the ellipsis are dropped.
pub(crate) fn truncate_rp(rp: &[u8], out: &mut [u8; RP_MAX]) -> usize {
    if rp.len() <= RP_MAX {
        out[..rp.len()].copy_from_slice(rp);
        return rp.len();
    }
    let mut used = 0;
    if let Some(colon) = rp.iter().position(|b| *b == b':') {
        let copy = (colon + 1).min(RP_MAX);
        out[..copy].copy_from_slice(&rp[..copy]);
        used = copy;
    }
    if RP_MAX - used < 3 {
        return used;
    }
    out[used..used + 3].copy_from_slice("\u{2026}".as_bytes());
    used += 3;
    let mut tail = &rp[rp.len() - (RP_MAX - used)..];
    while tail.first().is_some_and(|b| b & 0xc0 == 0x80) {
        tail = &tail[1..];
    }
    out[used..used + tail.len()].copy_from_slice(tail);
    used + tail.len()
}

impl Record {
    pub const fn empty() -> Self {
        Self {
            bytes: [0; RECORD_LEN],
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        key_slot: u8,
        protect: u8,
        seq: u32,
        id: &[u8; crate::HANDLE_LEN],
        rp_hash: &[u8; 32],
        rp: &str,
        user_id: &[u8],
        name: &str,
        display: &str,
    ) -> Self {
        let mut r = Self::empty();
        r.bytes[VERSION] = RECORD_VERSION;
        r.bytes[KEY_SLOT] = key_slot;
        r.bytes[PROTECT] = protect;
        r.bytes[SEQ..SEQ + 4].copy_from_slice(&seq.to_be_bytes());
        r.bytes[ID..ID + crate::HANDLE_LEN].copy_from_slice(id);
        r.bytes[RP_HASH..RP_HASH + 32].copy_from_slice(rp_hash);
        let mut stored = [0u8; RP_MAX];
        let len = truncate_rp(rp.as_bytes(), &mut stored);
        put(&mut r.bytes, RP, RP_MAX, &stored[..len]);
        put(&mut r.bytes, USER_ID, USER_ID_MAX, user_id);
        r.set_user(name, display);
        r
    }

    pub fn set_user(&mut self, name: &str, display: &str) {
        put(&mut self.bytes, NAME, NAME_MAX, truncate(name, NAME_MAX));
        put(
            &mut self.bytes,
            DISPLAY,
            NAME_MAX,
            truncate(display, NAME_MAX),
        );
    }

    /// A record read back from flash, `len` bytes long: a version 2 record,
    /// or a version 1 record, which is brought to version 2 in RAM (slot 0)
    /// so that rewriting it stores the current version. None if it is
    /// neither, or fails the structural check.
    pub fn checked(mut self, len: usize) -> Option<Self> {
        match (len, self.bytes[VERSION]) {
            (RECORD_LEN_V1, 1) => {
                self.bytes[VERSION] = RECORD_VERSION;
                self.bytes[KEY_SLOT] = 0;
            }
            (RECORD_LEN, RECORD_VERSION) => {}
            _ => return None,
        }
        self.valid().then_some(self)
    }

    /// Structural check of a record read back from flash.
    pub fn valid(&self) -> bool {
        let b = &self.bytes;
        b[VERSION] == RECORD_VERSION
            && (b[KEY_SLOT] as usize) < crate::SLOTS
            && (1..=3).contains(&b[PROTECT])
            && b[RP] as usize <= RP_MAX
            && (1..=USER_ID_MAX).contains(&(b[USER_ID] as usize))
            && b[NAME] as usize <= NAME_MAX
            && b[DISPLAY] as usize <= NAME_MAX
            && core::str::from_utf8(get(b, RP)).is_ok()
            && core::str::from_utf8(get(b, NAME)).is_ok()
            && core::str::from_utf8(get(b, DISPLAY)).is_ok()
    }

    pub fn protect(&self) -> u8 {
        self.bytes[PROTECT]
    }
    pub fn key_slot(&self) -> u8 {
        self.bytes[KEY_SLOT]
    }
    pub fn seq(&self) -> u32 {
        u32::from_be_bytes(self.bytes[SEQ..SEQ + 4].try_into().unwrap())
    }
    pub fn id(&self) -> &[u8; crate::HANDLE_LEN] {
        self.bytes[ID..ID + crate::HANDLE_LEN].try_into().unwrap()
    }
    pub fn rp_hash(&self) -> &[u8; 32] {
        self.bytes[RP_HASH..RP_HASH + 32].try_into().unwrap()
    }
    pub fn rp(&self) -> &str {
        core::str::from_utf8(get(&self.bytes, RP)).unwrap_or("")
    }
    pub fn user_id(&self) -> &[u8] {
        get(&self.bytes, USER_ID)
    }
    pub fn name(&self) -> &str {
        core::str::from_utf8(get(&self.bytes, NAME)).unwrap_or("")
    }
    pub fn display(&self) -> &str {
        core::str::from_utf8(get(&self.bytes, DISPLAY)).unwrap_or("")
    }
}

/// RAM-only [`Store`] for host tests and simulations. Not for firmware use:
/// nothing survives a power cycle.
pub struct MemoryStore {
    keys: [u16; CAPACITY + 1],
    lens: [usize; CAPACITY + 1],
    used: [bool; CAPACITY + 1],
    data: [[u8; RECORD_LEN]; CAPACITY + 1],
    /// When set, every operation fails (exercises fail-closed paths).
    pub broken: bool,
    /// Number of successful writes and erases, for tests.
    pub writes: usize,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStore {
    pub const fn new() -> Self {
        Self {
            keys: [0; CAPACITY + 1],
            lens: [0; CAPACITY + 1],
            used: [false; CAPACITY + 1],
            data: [[0; RECORD_LEN]; CAPACITY + 1],
            broken: false,
            writes: 0,
        }
    }

    fn find(&self, key: u16) -> Option<usize> {
        (0..=CAPACITY).find(|&i| self.used[i] && self.keys[i] == key)
    }

    /// Number of records present.
    pub fn len(&self) -> usize {
        self.used.iter().filter(|u| **u).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// True if any stored record contains `needle` (secret-leak checks in tests).
    pub fn contains(&self, needle: &[u8]) -> bool {
        (0..=CAPACITY).any(|i| {
            self.used[i]
                && self.data[i][..self.lens[i]]
                    .windows(needle.len())
                    .any(|w| w == needle)
        })
    }
}

impl Store for MemoryStore {
    fn read(&mut self, key: u16, buf: &mut [u8]) -> Result<Option<usize>, StoreError> {
        if self.broken {
            return Err(StoreError);
        }
        match self.find(key) {
            None => Ok(None),
            Some(i) if self.lens[i] <= buf.len() => {
                buf[..self.lens[i]].copy_from_slice(&self.data[i][..self.lens[i]]);
                Ok(Some(self.lens[i]))
            }
            Some(_) => Err(StoreError),
        }
    }

    fn write(&mut self, key: u16, data: &[u8]) -> Result<(), StoreError> {
        if self.broken || data.len() > RECORD_LEN {
            return Err(StoreError);
        }
        let i = match self.find(key) {
            Some(i) => i,
            None => (0..=CAPACITY).find(|&i| !self.used[i]).ok_or(StoreError)?,
        };
        self.used[i] = true;
        self.keys[i] = key;
        self.lens[i] = data.len();
        self.data[i] = [0; RECORD_LEN];
        self.data[i][..data.len()].copy_from_slice(data);
        self.writes += 1;
        Ok(())
    }

    fn erase(&mut self, key: u16) -> Result<(), StoreError> {
        if self.broken {
            return Err(StoreError);
        }
        if let Some(i) = self.find(key) {
            self.used[i] = false;
            self.data[i] = [0; RECORD_LEN];
            self.writes += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(rp: &str) -> ([u8; RP_MAX], usize) {
        let mut out = [0u8; RP_MAX];
        let len = truncate_rp(rp.as_bytes(), &mut out);
        (out, len)
    }

    #[test]
    fn rp_truncation_matches_specification_examples() {
        for (input, expected) in [
            ("example.com", "example.com"),
            (
                "myfidousingwebsite.hostingprovider.net",
                "\u{2026}ngwebsite.hostingprovider.net",
            ),
            (
                "mygreatsite.hostingprovider.info",
                "mygreatsite.hostingprovider.info",
            ),
            (
                "otherprotocol://myfidousingwebsite.hostingprovider.net",
                "otherprotocol:\u{2026}ingprovider.net",
            ),
            (
                "veryexcessivelylargeprotocolname://example.com",
                "veryexcessivelylargeprotocolname",
            ),
        ] {
            let (out, len) = stored(input);
            assert_eq!(core::str::from_utf8(&out[..len]).unwrap(), expected);
        }
    }

    #[test]
    fn record_round_trip_and_truncation() {
        let long = "\u{e9}".repeat(40); // 80 bytes of two-byte characters
        let r = Record::new(
            5,
            2,
            7,
            &[3; 50],
            &[4; 32],
            "example.com",
            &[9; 64],
            &long,
            "D",
        );
        assert!(r.valid());
        assert_eq!(r.protect(), 2);
        assert_eq!(r.seq(), 7);
        assert_eq!(r.id(), &[3; 50]);
        assert_eq!(r.rp(), "example.com");
        assert_eq!(r.user_id(), &[9; 64]);
        assert_eq!(r.name(), "\u{e9}".repeat(32));
        assert_eq!(r.display(), "D");
        assert_eq!(r.key_slot(), 5);
        let mut broken = r.clone();
        broken.bytes[0] = 9;
        assert!(!broken.valid());
        let mut no_slot = r.clone();
        no_slot.bytes[KEY_SLOT] = crate::SLOTS as u8;
        assert!(!no_slot.valid());
    }

    #[test]
    fn version_1_records_are_slot_0() {
        let mut old = Record::new(3, 2, 7, &[3; 50], &[4; 32], "example.com", &[9], "n", "d");
        old.bytes[VERSION] = 1;
        old.bytes[KEY_SLOT] = 0;
        let read = old.clone().checked(RECORD_LEN_V1).unwrap();
        assert_eq!((read.bytes[VERSION], read.key_slot()), (RECORD_VERSION, 0));
        assert_eq!(read.rp(), "example.com");
        // A version 1 record of the new length, or a version 2 one of the
        // old length, is neither.
        assert!(old.clone().checked(RECORD_LEN).is_none());
        let new = Record::new(3, 2, 7, &[3; 50], &[4; 32], "example.com", &[9], "n", "d");
        assert!(new.clone().checked(RECORD_LEN_V1).is_none());
        assert_eq!(new.checked(RECORD_LEN).unwrap().key_slot(), 3);
    }
}
