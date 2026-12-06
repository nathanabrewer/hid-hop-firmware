// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! The key slot table: which of the [`SLOTS`] roots exist, which one the
//! stick uses, and which change was cut short by a power loss.
//!
//! Stored as nine bytes, `[version, occupied, active, flags, erasing]`
//! followed by the bitwise complement of the last four, so that a torn or
//! damaged table reads as invalid rather than as a different table. An
//! invalid table never falls back to a default: the stick makes and signs
//! nothing until authenticatorReset (docs/FIDO2.md, key slots).

use crate::SLOTS;

/// Length of the stored table.
pub const TABLE_LEN: usize = 9;
/// Layout version of the stored table.
pub const TABLE_VERSION: u8 = 1;
/// `flags` bit: an authenticatorReset was recorded and has not finished.
pub const FLAG_RESET_INCOMPLETE: u8 = 0x01;
/// Every `flags` bit this firmware knows. A table with any other bit set
/// was written by firmware that knows something this one does not, and is
/// treated as invalid (it cannot be finished here).
const KNOWN_FLAGS: u8 = FLAG_RESET_INCOMPLETE;

/// What a platform read of the table or of a root found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    /// Nothing is stored under that name.
    Absent,
    /// The value was read in full and has the expected length.
    Found,
    /// A read error, or a value of the wrong length.
    Unreadable,
}

/// The decoded slot table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Table {
    /// Bit n: slot n has a root.
    pub occupied: u8,
    /// The slot every credential operation uses; always occupied.
    pub active: u8,
    /// `FLAG_*`.
    pub flags: u8,
    /// Bit n: slot n's erase was recorded and has not finished (its root or
    /// passkeys may still be in the store). Never set for an occupied slot.
    pub erasing: u8,
}

impl Table {
    /// The table of a stick with only slot 0.
    pub const fn first() -> Self {
        Self {
            occupied: 0x01,
            active: 0,
            flags: 0,
            erasing: 0,
        }
    }

    /// A table this firmware may use: the active slot exists and is
    /// occupied, no occupied slot is being erased, and no unknown flag is set.
    pub fn valid(&self) -> bool {
        (self.active as usize) < SLOTS
            && self.occupied & (1 << self.active) != 0
            && self.occupied & self.erasing == 0
            && self.flags & !KNOWN_FLAGS == 0
    }

    pub fn encode(&self) -> [u8; TABLE_LEN] {
        let body = [self.occupied, self.active, self.flags, self.erasing];
        let mut out = [0u8; TABLE_LEN];
        out[0] = TABLE_VERSION;
        out[1..5].copy_from_slice(&body);
        for (i, byte) in body.iter().enumerate() {
            out[5 + i] = !byte;
        }
        out
    }

    /// None for anything but a well-formed, valid table of this version.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != TABLE_LEN || bytes[0] != TABLE_VERSION {
            return None;
        }
        if (0..4).any(|i| bytes[1 + i] != !bytes[5 + i]) {
            return None;
        }
        let table = Self {
            occupied: bytes[1],
            active: bytes[2],
            flags: bytes[3],
            erasing: bytes[4],
        };
        table.valid().then_some(table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_complements() {
        let t = Table {
            occupied: 0b1010_0101,
            active: 2,
            flags: FLAG_RESET_INCOMPLETE,
            erasing: 0b0100_0000,
        };
        let bytes = t.encode();
        assert_eq!(bytes[0], TABLE_VERSION);
        assert_eq!(Table::decode(&bytes), Some(t));
        for i in 0..TABLE_LEN {
            for bit in 0..8 {
                let mut torn = bytes;
                torn[i] ^= 1 << bit;
                assert_eq!(Table::decode(&torn), None, "byte {i} bit {bit}");
            }
        }
        assert_eq!(Table::decode(&bytes[..8]), None);
        let mut longer = [0u8; TABLE_LEN + 1];
        longer[..TABLE_LEN].copy_from_slice(&bytes);
        assert_eq!(Table::decode(&longer), None);
    }

    #[test]
    fn invalid_tables_fail_closed() {
        let bad = [
            // The active slot is not occupied.
            Table {
                occupied: 0x02,
                active: 0,
                flags: 0,
                erasing: 0,
            },
            // No slot at all.
            Table {
                occupied: 0,
                active: 0,
                flags: 0,
                erasing: 0,
            },
            // Out of range.
            Table {
                occupied: 0xff,
                active: 8,
                flags: 0,
                erasing: 0,
            },
            // A slot both occupied and being erased.
            Table {
                occupied: 0x03,
                active: 0,
                flags: 0,
                erasing: 0x02,
            },
            // A flag this firmware does not know.
            Table {
                occupied: 0x01,
                active: 0,
                flags: 0x80,
                erasing: 0,
            },
        ];
        for t in bad {
            assert!(!t.valid());
            assert_eq!(Table::decode(&t.encode()), None, "{t:?}");
        }
        assert!(Table::first().valid());
    }
}
