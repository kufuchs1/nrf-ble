//! The device's own identity: a static random address and an identity
//! resolving key.
//!
//! Both come from a device secret and a [`Variant`], with AES, so the
//! firmware can change identity without storing one: the address is the
//! first six octets of the secret's encryption root (ER) encrypting the
//! variant, with its two most significant bits set, as a static random
//! address must have them, and the identity resolving key is the identity
//! root (IR) encrypting the variant. On the chip the two roots are the
//! factory values in FICR ([`DeviceSecret::from_ficr`]); the host tests give
//! plain bytes ([`DeviceSecret::new`]).
//!
//! This is the scheme of the MX firmwares, which derive their address and key
//! the same way: the same roots and variant give the same identity, so a
//! firmware that moves to this host keeps the address its central bonded
//! with. Neither value reveals the factory device ID, and a central that
//! knows the identity of one variant cannot tell that of another from it.
//!
//! The variant is a slot number and a 32-bit generation; a device that
//! bonds with one central uses slot 0. The block the roots encrypt is the
//! slot octet, then the generation least significant octet first, then
//! zeros. The MX firmwares encrypt a 16-bit variant, the slot in its low
//! octet and an 8-bit generation in its high one: for every generation below
//! 256 the two blocks are the same, and so are the identities. Each time the
//! device enters pairing mode it takes the next generation
//! ([`Variant::next_generation`]), so it pairs again under a new identity
//! and `BlueZ`, which keeps the old bond under the old address, needs no
//! `remove` first: it refuses a second Just Works pairing with a device it
//! has a bond with, and it would resolve the resolvable private address of
//! an old identity, connect and encrypt with the old key, which the device
//! no longer has.
//!
//! So the firmware stores the generation in flash apart from the bond, never
//! erased with it, and bumps and stores it before it advertises in pairing
//! mode, not when the pairing bonds. A bond that was cleared or lost, by a
//! torn write or a power failure before it was stored, then never brings back
//! a generation `BlueZ` may hold a bond with; nor does a pairing `BlueZ`
//! completed whose bond the device never stored. The bond itself keeps the
//! variant it was made under ([`crate::host::bond::Bond::local`]), which
//! reconnection advertises with. A generation comes back only after 2^32
//! pairing modes: a flash that stores a record for each wears out long
//! before.
//!
//! The identity resolving key is kept least significant octet first, the
//! order the Identity Information PDU carries it in and
//! [`crate::link::Link::add_peer`] takes it in. It is the AES output as it
//! comes, as the MX firmwares hand it to the controller.

use crate::{
    host::{Aes, util::wipe},
    pdu::Peer,
};

/// Octets of a stored [`Variant`] ([`Variant::to_bytes`]).
pub const VARIANT_LEN: usize = 5;

/// The device secret the identities derive from: the encryption root and the
/// identity root, 16 octets each. Both are overwritten when it is dropped.
pub struct DeviceSecret {
    /// The encryption root, as the AES key.
    er: [u8; 16],
    /// The identity root, as the AES key.
    ir: [u8; 16],
}

/// Our identity for one [`Variant`]: the static random address and the
/// identity resolving key. The key is overwritten when it is dropped.
#[derive(Clone, Eq, PartialEq)]
pub struct Local {
    /// The static random address, least significant octet first.
    address: [u8; 6],
    /// The identity resolving key, least significant octet first.
    irk:     [u8; 16],
    /// The variant it was derived for.
    variant: Variant,
}

/// Which identity the device takes: a slot and a generation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Variant {
    /// The generation, which each pairing mode bumps.
    generation: u32,
    /// The slot.
    slot:       u8,
}

impl DeviceSecret {
    /// The roots in FICR: ER and IR, each read as four words, every word
    /// least significant octet first, as the MX firmwares read them.
    #[inline]
    #[must_use = "the secret is only read"]
    pub fn from_ficr() -> Self {
        use core::array;
        use embassy_nrf::pac::FICR;
        Self::from_words(array::from_fn(|word| FICR.er(word).read()), array::from_fn(|word| FICR.ir(word).read()))
    }

    /// The roots from their four words each, every word least significant
    /// octet first.
    #[inline]
    #[must_use = "the secret is only built"]
    pub fn from_words(er: [u32; 4], ir: [u32; 4]) -> Self {
        let octets = |words: [u32; 4]| {
            let mut root = [0; 16];
            for (chunk, word) in root.as_chunks_mut::<4>().0.iter_mut().zip(words) {
                *chunk = word.to_le_bytes();
            }
            root
        };
        Self::new(octets(er), octets(ir))
    }

    /// The roots as AES keys: the encryption root `er` and the identity
    /// root `ir`.
    #[inline]
    #[must_use = "the secret is only built"]
    pub const fn new(er: [u8; 16], ir: [u8; 16]) -> Self { Self { er, ir } }
}

impl Drop for DeviceSecret {
    #[inline]
    fn drop(&mut self) {
        wipe(&mut self.er);
        wipe(&mut self.ir);
    }
}

impl Local {
    /// The static random address, least significant octet first, for
    /// [`crate::link::Link::set_identity`] and the Identity Address
    /// Information PDU.
    #[inline]
    #[must_use = "the address is only read"]
    pub const fn address(&self) -> [u8; 6] { self.address }

    /// The identity of `variant` derived from `secret` with `aes`: see the
    /// module documentation.
    #[inline]
    #[must_use = "the identity is only derived"]
    pub fn derive<A>(aes: &A, secret: &DeviceSecret, variant: Variant) -> Self
    where
        A: Aes,
    {
        let block = variant.block();
        let mut address_block = aes.encrypt(secret.er, block);
        let [address0, address1, address2, address3, address4, address5, ..] = address_block;
        let address = static_random([address0, address1, address2, address3, address4, address5]);
        wipe(&mut address_block);
        let mut irk = aes.encrypt(secret.ir, block);
        // An all zero key means "none" to the resolving list; the MX
        // firmwares take 1 in its place.
        if irk == [0; 16] {
            irk[0] = 1;
        }
        Self { address, irk, variant }
    }

    /// The identity resolving key, least significant octet first.
    #[inline]
    #[must_use = "the key is only read"]
    pub const fn irk(&self) -> [u8; 16] { self.irk }

    /// The address with its type, random.
    #[inline]
    #[must_use = "the address is only read"]
    pub const fn peer(&self) -> Peer { Peer::new(self.address, true) }

    /// The variant the identity belongs to.
    #[inline]
    #[must_use = "the variant is only read"]
    pub const fn variant(&self) -> Variant { self.variant }
}

impl Drop for Local {
    #[inline]
    fn drop(&mut self) { wipe(&mut self.irk); }
}

impl Variant {
    /// The AES block the roots encrypt: the stored variant, then zeros.
    const fn block(self) -> [u8; 16] {
        let [slot, generation0, generation1, generation2, generation3] = self.to_bytes();
        [slot, generation0, generation1, generation2, generation3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    }

    /// The variant stored as `bytes` ([`Self::to_bytes`]).
    #[inline]
    #[must_use = "the variant is only built"]
    pub const fn from_bytes(bytes: [u8; VARIANT_LEN]) -> Self {
        let [slot, generation0, generation1, generation2, generation3] = bytes;
        Self { generation: u32::from_le_bytes([generation0, generation1, generation2, generation3]), slot }
    }

    /// The generation, which each pairing mode bumps.
    #[inline]
    #[must_use = "the generation is only read"]
    pub const fn generation(self) -> u32 { self.generation }

    /// The variant of `slot` in `generation`.
    #[inline]
    #[must_use = "the variant is only built"]
    pub const fn new(slot: u8, generation: u32) -> Self { Self { generation, slot } }

    /// The same slot in the next generation, for a new pairing mode; after
    /// `u32::MAX` comes 0.
    #[inline]
    #[must_use = "the variant is only built"]
    pub const fn next_generation(self) -> Self { Self::new(self.slot, self.generation.wrapping_add(1)) }

    /// The slot.
    #[inline]
    #[must_use = "the slot is only read"]
    pub const fn slot(self) -> u8 { self.slot }

    /// The variant as stored: the slot, then the generation least
    /// significant octet first.
    #[inline]
    #[must_use = "the octets are only built"]
    pub const fn to_bytes(self) -> [u8; VARIANT_LEN] {
        let [generation0, generation1, generation2, generation3] = self.generation.to_le_bytes();
        [self.slot, generation0, generation1, generation2, generation3]
    }
}

/// A static random address from six random octets, least significant first
/// (Core, Vol 6, Part B, 1.3.2.1): the two most significant bits set, and the
/// rest neither all zeros nor all ones, which flips the lowest bit.
const fn static_random(mut octets: [u8; 6]) -> [u8; 6] {
    let mut random = octets;
    random[5] &= 0x3F;
    if random == [0; 6] || random == [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F] {
        octets[0] ^= 1;
    }
    octets[5] |= 0xC0;
    octets
}

#[cfg(test)] mod tests;
