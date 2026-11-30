//! Tests of the local identity.

use super::*;
use crate::host::test_aes::Software;
use core::array::from_fn;

/// The address [`the_derivation_is_pinned`] expects, computed with another
/// AES implementation (Python's `cryptography`): its top two bits happen to
/// be set already.
const PINNED_ADDRESS: [u8; 6] = [0x9E, 0xB1, 0xB6, 0x3C, 0x7E, 0xFE];
/// The key [`the_derivation_is_pinned`] expects, computed the same way.
const PINNED_IRK: [u8; 16] =
    [0xFC, 0x62, 0xD8, 0x0E, 0x67, 0x73, 0xA8, 0x77, 0x1A, 0xD0, 0xF2, 0xB6, 0x9E, 0x53, 0xB8, 0xD2];

/// A device secret with the roots 0 to 15 and 16 to 31.
fn secret() -> DeviceSecret {
    DeviceSecret::new(from_fn(|index| index.strict_cast()), from_fn(|index| index.strict_add(16).strict_cast()))
}

#[test]
fn variants_hold_a_slot_and_a_generation() {
    let variant = Variant::new(2, 0x0403_0201);
    assert_eq!(variant.to_bytes(), [0x02, 0x01, 0x02, 0x03, 0x04]);
    assert_eq!((variant.slot(), variant.generation()), (2, 0x0403_0201));
    assert_eq!(Variant::from_bytes([0x02, 0x01, 0x02, 0x03, 0x04]), variant);
    assert_eq!(variant.block(), [0x02, 0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(Variant::new(2, 5).next_generation(), Variant::new(2, 6));
    // The generation goes on past 255, and wraps only after 2^32.
    assert_eq!(Variant::new(1, 255).next_generation(), Variant::new(1, 256));
    assert_eq!(Variant::new(1, u32::MAX).next_generation(), Variant::new(1, 0));
}

#[test]
fn a_generation_below_256_encrypts_the_16_bit_variant_of_the_mx_firmwares() {
    // Their variant: the slot in the low octet, the generation in the high
    // one, least significant octet first, then zeros.
    for (slot, generation) in [(0, 0), (0, 1), (2, 1), (2, 255)] {
        let mx = [slot, generation, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(Variant::new(slot, u32::from(generation)).block(), mx);
    }
    // Past 255, the higher octets of the generation make other identities.
    let secret = secret();
    let low = Local::derive(&Software, &secret, Variant::new(0, 1));
    for generation in [0x101, 0x1_0001, 0x100_0001] {
        let high = Local::derive(&Software, &secret, Variant::new(0, generation));
        assert_ne!(high.address(), low.address());
        assert_ne!(high.irk(), low.irk());
    }
}

#[test]
fn ficr_words_are_taken_least_significant_octet_first() {
    let from_words = DeviceSecret::from_words([0x0302_0100, 0x0706_0504, 0x0B0A_0908, 0x0F0E_0D0C], [
        0x1312_1110,
        0x1716_1514,
        0x1B1A_1918,
        0x1F1E_1D1C,
    ]);
    let expected = secret();
    assert_eq!((from_words.er, from_words.ir), (expected.er, expected.ir));
}

#[test]
fn the_identity_is_the_roots_encrypting_the_variant() {
    let variant = Variant::new(0, 1);
    let identity = Local::derive(&Software, &secret(), variant);
    let block = [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let encrypted = Software.encrypt(secret().er, block);
    let mut address = *encrypted.split_array_ref::<6>().0;
    address[5] |= 0xC0;
    assert_eq!(identity.address(), address);
    assert_eq!(identity.irk(), Software.encrypt(secret().ir, block));
    assert_eq!(identity.variant(), variant);
    assert_eq!(identity.peer(), Peer::new(address, true));
}

#[test]
fn the_derivation_is_pinned() {
    // The values of the scheme for these roots: a change here changes every
    // device's address and orphans its bonds.
    let identity = Local::derive(&Software, &secret(), Variant::new(0, 1));
    assert_eq!(identity.address(), PINNED_ADDRESS);
    assert_eq!(identity.irk(), PINNED_IRK);
}

#[test]
fn every_variant_gives_a_static_random_identity_of_its_own() {
    let secret = secret();
    let mut seen = [([0; 6], [0; 16]); 64];
    for (index, entry) in seen.iter_mut().enumerate() {
        let number: u8 = index.strict_cast();
        let identity =
            Local::derive(&Software, &secret, Variant::new(number.strict_rem(4), u32::from(number.strict_div(4))));
        assert_eq!(identity.address()[5] & 0xC0, 0xC0);
        assert_ne!(identity.irk(), [0; 16]);
        *entry = (identity.address(), identity.irk());
    }
    for (index, entry) in seen.iter().enumerate() {
        assert!(
            seen.get(index.strict_add(1)..)
                .unwrap_or_default()
                .iter()
                .all(|other| other.0 != entry.0 && other.1 != entry.1)
        );
    }
}

#[test]
fn a_new_pairing_gives_a_new_identity() {
    let secret = secret();
    let first = Local::derive(&Software, &secret, Variant::new(0, 0));
    let second = Local::derive(&Software, &secret, Variant::new(0, 0).next_generation());
    assert_ne!(first.address(), second.address());
    assert_ne!(first.irk(), second.irk());
    // The same variant gives the same identity again.
    assert!(first == Local::derive(&Software, &secret, Variant::new(0, 0)));
}

#[test]
fn static_random_addresses_have_the_type_bits_and_a_random_part() {
    assert_eq!(static_random([1, 2, 3, 4, 5, 6]), [1, 2, 3, 4, 5, 0xC6]);
    assert_eq!(static_random([0, 0, 0, 0, 0, 0xC0]), [1, 0, 0, 0, 0, 0xC0]);
    assert_eq!(static_random([0xFF; 6]), [0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(static_random([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]), [0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
}
