//! Tests of the Database Hash: the AES-128 against FIPS 197, the CMAC against
//! RFC 4493 and the `cmac` crate, and the octets the hash takes.

extern crate alloc;

use super::*;
use crate::host::{Aes as _, smp::toolbox, test_aes::Software};
use alloc::vec::Vec;

/// The key of the RFC 4493 examples.
const RFC_KEY: [u8; 16] =
    [0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C];
/// The 64-octet message of RFC 4493; the examples take its first 0, 16, 40
/// and 64 octets.
const RFC_MESSAGE: [u8; 64] = [
    0x6B, 0xC1, 0xBE, 0xE2, 0x2E, 0x40, 0x9F, 0x96, 0xE9, 0x3D, 0x7E, 0x11, 0x73, 0x93, 0x17, 0x2A, 0xAE, 0x2D, 0x8A,
    0x57, 0x1E, 0x03, 0xAC, 0x9C, 0x9E, 0xB7, 0x6F, 0xAC, 0x45, 0xAF, 0x8E, 0x51, 0x30, 0xC8, 0x1C, 0x46, 0xA3, 0x5C,
    0xE4, 0x11, 0xE5, 0xFB, 0xC1, 0x19, 0x1A, 0x0A, 0x52, 0xEF, 0xF6, 0x9F, 0x24, 0x45, 0xDF, 0x4F, 0x9B, 0x17, 0xAD,
    0x2B, 0x41, 0x7B, 0xE6, 0x6C, 0x37, 0x10,
];
/// The four examples of RFC 4493: message length and CMAC.
const RFC_EXAMPLES: [(usize, [u8; 16]); 4] = [
    (0, [0xBB, 0x1D, 0x69, 0x29, 0xE9, 0x59, 0x37, 0x28, 0x7F, 0xA3, 0x7D, 0x12, 0x9B, 0x75, 0x67, 0x46]),
    (16, [0x07, 0x0A, 0x16, 0xB4, 0x6B, 0x4D, 0x41, 0x44, 0xF7, 0x9B, 0xDD, 0x9D, 0xD0, 0x4A, 0x28, 0x7C]),
    (40, [0xDF, 0xA6, 0x67, 0x47, 0xDE, 0x9A, 0xE6, 0x30, 0x30, 0xCA, 0x32, 0x61, 0x14, 0x97, 0xC8, 0x27]),
    (64, [0x51, 0xF0, 0xBE, 0xBF, 0x7E, 0x3B, 0x9D, 0x92, 0xFC, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3C, 0xFE]),
];

crate::gatt! {
    const TABLE;
    service 0x1801 {
        char 0x2A05 [indicate] = Value::Empty;
        ccc;
        char 0x2B2A [read] = Value::Hash;
    }
    service 0x180F {
        char 0x2A19 [read, notify] = Value::Const(&[50]);
        ccc;
        desc 0x2904 [read] = Value::Const(&[4, 0, 0xAD, 0x27, 1, 0, 0]);
        desc 0x2908 [read] = Value::Const(&[1, 1]);
    }
    service (Uuid::U128(&[0xA0; 16])) {
        char (Uuid::U128(&[0xA1; 16])) [read, write; encrypted] = Value::Const(&[1, 2, 3]);
        desc 0x2900 [read] = Value::Const(&[0x01, 0x00]);
        desc 0x2901 [read] = Value::Const(b"setting");
    }
}

/// The octets the hash of [`TABLE`] takes, built by hand from the
/// specification's list.
fn table_message() -> Vec<u8> {
    [
        // The GATT service and its Service Changed, with its configuration.
        &[0x01, 0x00, 0x00, 0x28, 0x01, 0x18][..],
        &[0x02, 0x00, 0x03, 0x28, 0x20, 0x03, 0x00, 0x05, 0x2A],
        &[0x04, 0x00, 0x02, 0x29],
        &[0x05, 0x00, 0x03, 0x28, 0x02, 0x06, 0x00, 0x2A, 0x2B],
        // The Battery service: the level's declaration, its configuration
        // and its Presentation Format, but neither the level nor the Report
        // Reference.
        &[0x07, 0x00, 0x00, 0x28, 0x0F, 0x18],
        &[0x08, 0x00, 0x03, 0x28, 0x12, 0x09, 0x00, 0x19, 0x2A],
        &[0x0A, 0x00, 0x02, 0x29],
        &[0x0B, 0x00, 0x04, 0x29],
        // The vendor's service, the 128-bit UUIDs whole, the Extended
        // Properties with their value and the User Description without.
        &[0x0D, 0x00, 0x00, 0x28],
        &[0xA0; 16],
        &[0x0E, 0x00, 0x03, 0x28, 0x0A, 0x0F, 0x00],
        &[0xA1; 16],
        &[0x10, 0x00, 0x00, 0x29, 0x01, 0x00],
        &[0x11, 0x00, 0x01, 0x29],
    ]
    .concat()
}

#[test]
fn the_aes_matches_fips_197() {
    let key = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F];
    let plain = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let expected = [0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30, 0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4, 0xC5, 0x5A];
    assert_eq!(encrypt(&expand(key), plain), expected);
}

#[test]
fn the_aes_matches_the_aes_crate_for_many_keys() {
    let mut key = [0_u8; 16];
    let mut block = [0_u8; 16];
    for round in 0_u8..64 {
        let expected = Software.encrypt(key, block);
        assert_eq!(encrypt(&expand(key), block), expected, "round {round}");
        key = xor(key, expected);
        block = Software.encrypt(block, key);
    }
}

#[test]
fn the_cmac_matches_rfc_4493_and_the_cmac_crate() {
    for (len, expected) in RFC_EXAMPLES {
        let message = assert_some!(RFC_MESSAGE.get(..len));
        assert_eq!(cmac(RFC_KEY, message), expected, "{len} octets");
    }
    for len in 0..=RFC_MESSAGE.len() {
        let message = assert_some!(RFC_MESSAGE.get(..len));
        assert_eq!(cmac([0; 16], message), toolbox::cmac(&Software, [0; 16], &[message]), "{len} octets");
    }
}

#[test]
fn the_hash_is_the_cmac_of_the_specification_s_octets() {
    let mut expected = toolbox::cmac(&Software, [0; 16], &[&table_message()]);
    expected.reverse();
    assert_eq!(TABLE.hash(), expected);
    assert_eq!(database(TABLE.attrs()), expected);
}

#[test]
fn values_and_security_leave_the_hash_and_the_layout_changes_it() {
    crate::gatt! {
        const ONE;
        service 0x180F {
            char 0x2A19 [read, notify] = Value::Const(&[50]);
            ccc;
        }
    }
    crate::gatt! {
        const OTHER_VALUE;
        service 0x180F {
            char 0x2A19 [read, notify; encrypted] = Value::Const(&[60, 1]);
            ccc;
        }
    }
    crate::gatt! {
        const OTHER_PROPS;
        service 0x180F {
            char 0x2A19 [read] = Value::Const(&[50]);
        }
    }
    crate::gatt! {
        const MOVED;
        service 0x180F {
            char 0x2A1A [read] = Value::Const(&[1]);
            char 0x2A19 [read, notify] = Value::Const(&[50]);
            ccc;
        }
    }
    crate::gatt! {
        const EXTRA_DESCRIPTOR;
        service 0x180F {
            char 0x2A19 [read, notify] = Value::Const(&[50]);
            ccc;
            desc 0x2908 [read] = Value::Const(&[1, 1]);
        }
    }
    assert_eq!(ONE.hash(), OTHER_VALUE.hash());
    // A descriptor the hash does not take changes it only through the
    // handles after it, of which this table has none.
    assert_eq!(ONE.hash(), EXTRA_DESCRIPTOR.hash());
    assert_ne!(ONE.hash(), OTHER_PROPS.hash());
    assert_ne!(ONE.hash(), MOVED.hash());
    assert_ne!(OTHER_PROPS.hash(), MOVED.hash());
}
