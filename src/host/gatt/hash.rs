//! The Database Hash of the attribute table, computed while the table is
//! compiled.
//!
//! The Database Hash characteristic (0x2B2A) carries it. It is the one the
//! Core specification defines (volume 3, part G, section 7.3.1): the AES-CMAC
//! of RFC 4493 with a key of zeros over these octets, attribute by attribute
//! in handle order:
//!
//! - the handle, the type and the value of each Primary Service (0x2800),
//!   Secondary Service (0x2801), Include (0x2802), Characteristic (0x2803) and
//!   Characteristic Extended Properties (0x2900) attribute;
//! - the handle and the type of each Characteristic User Description (0x2901),
//!   Client Characteristic Configuration (0x2902), Server Characteristic
//!   Configuration (0x2903), Characteristic Presentation Format (0x2904) and
//!   Characteristic Aggregate Format (0x2905) descriptor.
//!
//! Handles and types are two octets, least significant first, and a value is
//! as a read gives it. No other attribute counts: characteristic values, other
//! descriptors (the HID Report Reference, a type of the vendor's own) and the
//! security an attribute needs change no hash. The characteristic gives the
//! CMAC least significant octet first, as Zephyr's `db_hash_gen` does (it
//! swaps the CMAC's octets), which the qualification tests expect; a client
//! that computes the hash from what it discovered finds the same value.
//!
//! The AES-128 of this module runs only while the table is compiled, as a
//! `const fn`: the device never computes the hash, and the link layer's ECB
//! is not involved. A Report Map changed without changing the layout keeps
//! the hash; `BlueZ` keeps a cached service whose start handle, UUID and
//! number of handles are the same anyway, with its cached Report Map, so a
//! firmware that changes the Report Map changes the HID service's number of
//! handles too (a filler descriptor whose presence follows a revision), or
//! the central has to pair again.

use super::{Attr, CHARACTERISTIC, Kind, PRIMARY_SERVICE, Uuid, Value};

/// The AES S-box (FIPS 197, figure 7).
const SBOX: [u8; 256] = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76, 0xCA, 0x82, 0xC9,
    0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0, 0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F,
    0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15, 0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07,
    0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75, 0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3,
    0x29, 0xE3, 0x2F, 0x84, 0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58,
    0xCF, 0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8, 0x51, 0xA3,
    0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2, 0xCD, 0x0C, 0x13, 0xEC, 0x5F,
    0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73, 0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88,
    0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB, 0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC,
    0x62, 0x91, 0x95, 0xE4, 0x79, 0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A,
    0xAE, 0x08, 0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A, 0x70,
    0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E, 0xE1, 0xF8, 0x98, 0x11,
    0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF, 0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42,
    0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
];
/// The round constants of the AES-128 key expansion (FIPS 197, 5.2), one for
/// each of rounds 1 to 10.
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];
/// The reduction of a doubling in GF(2^8) that carries out of the top bit: the
/// AES polynomial x^8 + x^4 + x^3 + x + 1 without its x^8 (FIPS 197, 4.2.1).
const AES_REDUCTION: u8 = 0x1B;
/// The reduction of a doubling of a CMAC subkey that carries out of the top
/// bit: `R_128` of RFC 4493, section 2.3.
const CMAC_REDUCTION: u8 = 0x87;
/// The first octet of the CMAC padding of an incomplete last block: a one bit,
/// then zeros (RFC 4493, section 2.4).
const PADDING: u8 = 0x80;
/// The Characteristic Extended Properties descriptor, whose value the hash
/// takes.
const EXTENDED_PROPERTIES: u16 = 0x2900;
/// The first of the descriptors whose handle and type the hash takes: the
/// Characteristic User Description.
const FIRST_DESCRIPTOR: u16 = 0x2901;
/// The last of them: the Characteristic Aggregate Format.
const LAST_DESCRIPTOR: u16 = 0x2905;
/// The last of the declaration types whose handle, type and value the hash
/// takes, from the Primary Service on: the Characteristic declaration.
const LAST_DECLARATION: u16 = CHARACTERISTIC;

/// The eleven round keys of AES-128.
type Schedule = [[u8; 16]; 11];

/// An AES-CMAC (RFC 4493) that takes its message octet by octet.
struct Cmac {
    /// How many octets of `pending` count, 0 to 16.
    filled:   usize,
    /// The message octets after the last block processed: up to a whole
    /// block, which is processed only once a further octet shows that it is
    /// not the last.
    pending:  [u8; 16],
    /// The round keys of the key.
    schedule: Schedule,
    /// The chaining value, the encryption of the blocks processed so far.
    state:    [u8; 16],
}

impl Cmac {
    /// The CMAC of the message given so far, most significant octet first.
    const fn finish(self) -> [u8; 16] {
        let [first, second] = subkeys(&self.schedule);
        let mut last = self.pending;
        let key = if self.filled == 16 {
            first
        } else {
            if let Some(octet) = last.get_mut(self.filled) {
                *octet = PADDING;
            }
            second
        };
        encrypt(&self.schedule, xor(xor(self.state, last), key))
    }

    /// A CMAC with `key` over no octets yet.
    const fn new(key: [u8; 16]) -> Self { Self { filled: 0, pending: [0; 16], schedule: expand(key), state: [0; 16] } }

    /// Takes `octet`, the next of the message.
    const fn octet(&mut self, octet: u8) {
        if self.filled == 16 {
            self.state = encrypt(&self.schedule, xor(self.state, self.pending));
            self.pending = [0; 16];
            self.filled = 0;
        }
        if let Some(target) = self.pending.get_mut(self.filled) {
            *target = octet;
        }
        self.filled = self.filled.saturating_add(1);
    }

    /// Takes each octet of `octets` in order.
    const fn octets(&mut self, octets: &[u8]) {
        let mut rest = octets;
        while let Some((&octet, tail)) = rest.split_first() {
            self.octet(octet);
            rest = tail;
        }
    }

    /// Takes `value` least significant octet first.
    const fn u16(&mut self, value: u16) { self.octets(&value.to_le_bytes()); }
}

/// The AES-CMAC with `key` of `message`, most significant octet first, as
/// RFC 4493 gives it: for the tests of the AES and the CMAC themselves.
#[cfg(test)]
#[must_use = "the CMAC is only computed"]
pub(super) const fn cmac(key: [u8; 16], message: &[u8]) -> [u8; 16] {
    let mut mac = Cmac::new(key);
    mac.octets(message);
    mac.finish()
}

/// The Database Hash of the table `attrs`, least significant octet first, as
/// the characteristic carries it: see the module documentation.
///
/// # Panics
///
/// If a Characteristic Extended Properties descriptor holds anything but a
/// constant value, which the hash takes and only a read could give.
#[must_use = "the hash is only computed"]
pub(super) const fn database(attrs: &[Attr]) -> [u8; 16] {
    let mut mac = Cmac::new([0; 16]);
    let mut handle: u16 = 1;
    let mut rest = attrs;
    while let Some((attr, tail)) = rest.split_first() {
        if let Uuid::U16(kind) = attr.type_uuid() {
            if (kind >= PRIMARY_SERVICE && kind <= LAST_DECLARATION) || kind == EXTENDED_PROPERTIES {
                assert!(
                    kind != EXTENDED_PROPERTIES || matches!(attr.value_source(), Value::Const(_)),
                    "the Characteristic Extended Properties hold a constant value"
                );
                mac.u16(handle);
                mac.u16(kind);
                value(&mut mac, attr, handle);
            } else if kind >= FIRST_DESCRIPTOR && kind <= LAST_DESCRIPTOR {
                mac.u16(handle);
                mac.u16(kind);
            } else {
                // Not one the hash takes.
            }
        }
        handle = handle.saturating_add(1);
        rest = tail;
    }
    let mut hash = mac.finish();
    hash.reverse();
    hash
}

/// Doubles `block`, a big-endian 128-bit number, in GF(2^128): the step of
/// the CMAC subkeys (RFC 4493, section 2.3).
const fn double(block: [u8; 16]) -> [u8; 16] {
    let mut out: [u8; 16] = [0; 16];
    let mut carry: u8 = 0;
    let mut index: usize = 16;
    while let Some(previous) = index.checked_sub(1) {
        index = previous;
        let (Some(&octet), Some(target)) = (block.get(index), out.get_mut(index)) else { return out };
        *target = octet.unbounded_shl(1) | carry;
        carry = octet.unbounded_shr(7);
    }
    if carry != 0 {
        out[15] ^= CMAC_REDUCTION;
    }
    out
}

/// The encryption of `block` with the round keys `schedule` (FIPS 197,
/// section 5.1); the octets are in the specification's order, column by
/// column.
const fn encrypt(schedule: &Schedule, block: [u8; 16]) -> [u8; 16] {
    let mut state = xor(block, schedule[0]);
    let mut round: usize = 1;
    while round < 10 {
        let Some(&key) = schedule.get(round) else { return state };
        state = xor(mix_columns(shift_rows(sub_bytes(state))), key);
        round = round.saturating_add(1);
    }
    xor(shift_rows(sub_bytes(state)), schedule[10])
}

/// The round keys of the AES-128 key `key` (FIPS 197, section 5.2).
const fn expand(key: [u8; 16]) -> Schedule {
    let mut schedule: Schedule = [[0; 16]; 11];
    schedule[0] = key;
    let mut round: usize = 0;
    while let (Some(&previous), Some(&constant)) = (schedule.get(round), RCON.get(round)) {
        let [p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15] = previous;
        let w0 = [p0 ^ sub(p13) ^ constant, p1 ^ sub(p14), p2 ^ sub(p15), p3 ^ sub(p12)];
        let w1 = [p4 ^ w0[0], p5 ^ w0[1], p6 ^ w0[2], p7 ^ w0[3]];
        let w2 = [p8 ^ w1[0], p9 ^ w1[1], p10 ^ w1[2], p11 ^ w1[3]];
        let w3 = [p12 ^ w2[0], p13 ^ w2[1], p14 ^ w2[2], p15 ^ w2[3]];
        round = round.saturating_add(1);
        if let Some(next) = schedule.get_mut(round) {
            *next = [
                w0[0], w0[1], w0[2], w0[3], w1[0], w1[1], w1[2], w1[3], w2[0], w2[1], w2[2], w2[3], w3[0], w3[1],
                w3[2], w3[3],
            ];
        }
    }
    schedule
}

/// `MixColumns` of one column, `column` (FIPS 197, section 5.1.3).
const fn mix_column(column: [u8; 4]) -> [u8; 4] {
    let [a0, a1, a2, a3] = column;
    [
        times_two(a0) ^ times_two(a1) ^ a1 ^ a2 ^ a3,
        a0 ^ times_two(a1) ^ times_two(a2) ^ a2 ^ a3,
        a0 ^ a1 ^ times_two(a2) ^ times_two(a3) ^ a3,
        times_two(a0) ^ a0 ^ a1 ^ a2 ^ times_two(a3),
    ]
}

/// `MixColumns` of the state (FIPS 197, section 5.1.3).
const fn mix_columns(state: [u8; 16]) -> [u8; 16] {
    let [s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15] = state;
    let [c0, c1, c2, c3] = mix_column([s0, s1, s2, s3]);
    let [c4, c5, c6, c7] = mix_column([s4, s5, s6, s7]);
    let [c8, c9, c10, c11] = mix_column([s8, s9, s10, s11]);
    let [c12, c13, c14, c15] = mix_column([s12, s13, s14, s15]);
    [c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15]
}

/// `ShiftRows` of the state (FIPS 197, section 5.1.2): row `r` turns left by
/// `r` columns.
const fn shift_rows(state: [u8; 16]) -> [u8; 16] {
    let [s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15] = state;
    [s0, s5, s10, s15, s4, s9, s14, s3, s8, s13, s2, s7, s12, s1, s6, s11]
}

/// The S-box's value for `octet`.
const fn sub(octet: u8) -> u8 {
    match SBOX.get(usize::from(octet)) {
        Some(&value) => value,
        None => 0,
    }
}

/// `SubBytes` of the state (FIPS 197, section 5.1.1).
const fn sub_bytes(state: [u8; 16]) -> [u8; 16] {
    let mut out = state;
    let mut index: usize = 0;
    while let Some(octet) = out.get_mut(index) {
        *octet = sub(*octet);
        index = index.saturating_add(1);
    }
    out
}

/// The CMAC subkeys K1 and K2 of the round keys `schedule` (RFC 4493,
/// section 2.3).
const fn subkeys(schedule: &Schedule) -> [[u8; 16]; 2] {
    let first = double(encrypt(schedule, [0; 16]));
    [first, double(first)]
}

/// `octet` times two in GF(2^8) (FIPS 197, section 4.2.1).
const fn times_two(octet: u8) -> u8 {
    let doubled = octet.unbounded_shl(1);
    if octet & 0x80 == 0 { doubled } else { doubled ^ AES_REDUCTION }
}

/// Takes the value of the declaration or descriptor `attr` at `handle`, as a
/// read gives it.
const fn value(mac: &mut Cmac, attr: &Attr, handle: u16) {
    match (attr.kind(), attr.value_source()) {
        (Kind::Service, _) => uuid(mac, attr.uuid()),
        (Kind::Characteristic(props), _) => {
            mac.octet(props);
            mac.u16(handle.saturating_add(1));
            uuid(mac, attr.uuid());
        },
        (_, Value::Const(bytes)) => mac.octets(bytes),
        // Refused by `database`: only the Extended Properties get here.
        _ => {},
    }
}

/// Takes `uuid` as ATT carries it: two or sixteen octets, least significant
/// first.
const fn uuid(mac: &mut Cmac, uuid: Uuid) {
    match uuid {
        Uuid::U16(short) => mac.u16(short),
        Uuid::U128(long) => mac.octets(long),
    }
}

/// `left` XOR `right`, octet by octet.
const fn xor(left: [u8; 16], right: [u8; 16]) -> [u8; 16] {
    let mut out = left;
    let mut index: usize = 0;
    while let (Some(target), Some(&octet)) = (out.get_mut(index), right.get(index)) {
        *target ^= octet;
        index = index.saturating_add(1);
    }
    out
}

#[cfg(test)] mod tests;
