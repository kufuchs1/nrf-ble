//! Tests of the security manager: complete pairings against a reference
//! central built from the toolbox and a second key pair, with every PDU
//! compared octet for octet, and every way a pairing is refused, fails or
//! times out.

extern crate std;

/// Random PDUs and events from a central.
mod fuzz;

use super::*;
use crate::{
    host::{smp::toolbox::tests::hex, test_aes::Software},
    link::{ConnectionParams, Epoch},
};
use core::cell::Cell;
use nrf_ll::testing::resolvable_address_with;

/// The private key of the reference central: device A of P-256 data set 2.
pub const CENTRAL_SECRET: &str = "06a51669 3c9aa31a 6084545d 0c5db641 b48572b9 7203ddff b7ac73f7 d0457663";

/// The central's address on the air: a public address.
pub const CENTRAL_ADDRESS: [u8; 6] = [0xCE, 0xBF, 0x37, 0x37, 0x12, 0x56];

/// The central's identity resolving key, least significant octet first.
pub const CENTRAL_IRK: [u8; 16] = [0xA5; 16];

/// The central's identity address, public.
pub const CENTRAL_IDENTITY: [u8; 6] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];

/// Our identity resolving key, least significant octet first.
pub const OUR_IRK: [u8; 16] =
    [0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F];

/// Our static random identity address, least significant octet first.
pub const OUR_ADDRESS: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0xC6];

/// The `AuthReq` of a Linux central: bonding, MITM, Secure Connections and
/// CT2.
pub const LINUX_AUTH: u8 = 0x2D;

/// The time the pairing starts at.
const START: u64 = 1_000;

/// The variant `BlueZ` pairs with when host privacy is on.
const BOTH_WAYS: Variant =
    Variant { central_id: true, check: CheckAt::AfterDhKey, key_pair: KeyPairAt::BeforePairing };

/// The keyboard of the Passkey Entry tests: `KeyboardOnly`, refusing Just
/// Works.
#[cfg(feature = "passkey")]
pub const KEYBOARD: Security = Security::new(IoCapability::KeyboardOnly, true);

/// AES and a seeded xorshift generator: the device for the state machine.
#[derive(Clone)]
pub struct Device(pub u64);

impl Aes for Device {
    fn encrypt(&self, key: [u8; 16], block: [u8; 16]) -> [u8; 16] { Software.encrypt(key, block) }
}

impl Random for Device {
    fn fill(&mut self, out: &mut [u8]) {
        for octet in out {
            self.0 ^= self.0.wrapping_shl(13);
            self.0 ^= self.0.wrapping_shr(7);
            self.0 ^= self.0.wrapping_shl(17);
            *octet = self.0.to_le_bytes()[0];
        }
    }
}

/// When the central's `DHKey` check arrives in a pairing.
#[derive(Clone, Copy, Eq, PartialEq)]
enum CheckAt {
    /// After the Diffie-Hellman key.
    AfterDhKey,
    /// Before the Diffie-Hellman key.
    BeforeDhKey,
}

/// When our key pair is made in a pairing.
#[derive(Clone, Copy, Eq, PartialEq)]
enum KeyPairAt {
    /// Before the pairing, as pairable advertising does.
    BeforePairing,
    /// When the central's public key comes.
    OnDemand,
}

/// The variants of a complete pairing.
#[derive(Clone, Copy)]
struct Variant {
    /// The central offers its identity keys.
    central_id: bool,
    /// When the central's `DHKey` check arrives.
    check:      CheckAt,
    /// When our key pair is made.
    key_pair:   KeyPairAt,
}

/// The reference central: the initiator's side of Just Works, from the
/// toolbox and a key pair of its own.
pub struct Central {
    /// Its address on the air: A.
    pub address:   Peer,
    /// Our confirm value as received.
    pub confirm:   [u8; 16],
    /// R of f6: zero, or the passkey of Passkey Entry.
    pub f6_r:      [u8; 16],
    /// Our `IOcap` for f6, as our Pairing Response gave it.
    pub io_cap_b:  [u8; 3],
    /// The long term key, most significant octet first.
    pub ltk:       [u8; 16],
    /// The `MacKey`.
    pub mac_key:   [u8; 16],
    /// Its nonce.
    pub na:        [u8; 16],
    /// Our nonce as received.
    pub nb:        [u8; 16],
    /// Its key pair, from [`CENTRAL_SECRET`], a valid private key.
    pub pair:      Option<KeyPair>,
    /// Our public key as received, most significant octet first.
    pub peer_key:  [u8; PUBLIC_KEY_LEN],
    /// Its public key, X then Y.
    pub public:    [u8; PUBLIC_KEY_LEN],
    /// Its Pairing Request.
    pub request:   [u8; 7],
    /// Our address as the central sees it: B.
    pub responder: Peer,
}

impl Central {
    /// Its Pairing `DHKey` Check: computes the keys from our public key and
    /// nonce.
    pub(crate) fn check(&mut self) -> [u8; 17] {
        let computed = self.pair.as_ref().and_then(|pair| pair.dh_key(&self.peer_key, || ()).ok());
        assert!(computed.is_some(), "our public key is valid");
        let dh_key = computed.unwrap_or_default();
        let (address_a, address_b) = (address(self.address), address(self.responder));
        (self.mac_key, self.ltk) = f5(&Software, &dh_key, (&self.na, &self.nb), (&address_a, &address_b));
        let io_cap = [self.request[3], self.request[2], self.request[1]];
        let ea = f6(&Software, &self.mac_key, (&self.na, &self.nb), &self.f6_r, io_cap, (&address_a, &address_b));
        pdu(PAIRING_DHKEY_CHECK, &reversed(&ea))
    }

    /// Our Pairing `DHKey` Check as it must be.
    pub(crate) fn expected_check(&self) -> [u8; 17] {
        let (address_a, address_b) = (address(self.address), address(self.responder));
        let eb =
            f6(&Software, &self.mac_key, (&self.nb, &self.na), &self.f6_r, self.io_cap_b, (&address_b, &address_a));
        pdu(PAIRING_DHKEY_CHECK, &reversed(&eb))
    }

    /// A central with the given request parameters, which takes our address
    /// on the air as `responder`.
    pub(crate) fn new(params: [u8; 6], responder: Peer) -> Self {
        let mut secret = hex::<KEY_LEN>(CENTRAL_SECRET);
        let mut request = [PAIRING_REQUEST; 7];
        request[1..].copy_from_slice(&params);
        let pair = KeyPair::generate(&mut secret, || ());
        assert!(pair.is_some(), "a valid private key");
        let public = pair.as_ref().map_or([0; PUBLIC_KEY_LEN], |valid| *valid.public_key());
        Self {
            address: Peer::new(CENTRAL_ADDRESS, false),
            confirm: [0; 16],
            io_cap_b: [0x09, 0x00, 0x03],
            ltk: [0; 16],
            mac_key: [0; 16],
            na: hex("d5cb8454 d177733e ffffb2ec 712baeab"),
            nb: [0; 16],
            pair,
            peer_key: [0; PUBLIC_KEY_LEN],
            public,
            f6_r: [0; 16],
            request,
            responder,
        }
    }

    /// Its Pairing Public Key.
    pub(crate) fn public_key(&self) -> [u8; 65] { pdu(PAIRING_PUBLIC_KEY, &flip_coordinates(&self.public)) }

    /// Its Pairing Random.
    pub(crate) fn random(&self) -> [u8; 17] { pdu(PAIRING_RANDOM, &reversed(&self.na)) }

    /// Its Pairing Confirm of `round` with its own `passkey`, from a fresh
    /// nonce: `Cai = f4(PKax, PKbx, Nai, 0x80 | r_i)`.
    #[cfg(feature = "passkey")]
    pub(crate) fn round_confirm(&mut self, round: u8, passkey: u32) -> [u8; 17] {
        self.na[0] = round;
        self.na[15] = round.wrapping_mul(7);
        let (own_x, _) = self.public.split_array_ref::<KEY_LEN>();
        let (peer_x, _) = self.peer_key.split_array_ref::<KEY_LEN>();
        let confirm =
            f4(&Software, own_x, peer_x, &self.na, 0x80 | u8::from(passkey.unbounded_shr(u32::from(round)) & 1 != 0));
        pdu(PAIRING_CONFIRM, &reversed(&confirm))
    }

    /// Takes our Pairing Confirm.
    pub(crate) fn take_confirm(&mut self, pdu: &[u8]) {
        assert_eq!(pdu.first(), Some(&PAIRING_CONFIRM));
        self.confirm = reversed(assert_some!(pdu.get(1..).and_then(|value| value.try_into().ok())));
    }

    /// Takes our Pairing Public Key.
    pub(crate) fn take_public_key(&mut self, pdu: &[u8]) {
        assert_eq!(pdu.first(), Some(&PAIRING_PUBLIC_KEY));
        self.peer_key = flip_coordinates(assert_some!(pdu.get(1..).and_then(|value| value.try_into().ok())));
    }

    /// Takes our Pairing Random and checks our confirm value with it, as an
    /// initiator does.
    pub(crate) fn take_random(&mut self, pdu: &[u8]) {
        assert_eq!(pdu.first(), Some(&PAIRING_RANDOM));
        self.nb = reversed(assert_some!(pdu.get(1..).and_then(|value| value.try_into().ok())));
        let (own_x, _) = self.public.split_array_ref::<KEY_LEN>();
        let (peer_x, _) = self.peer_key.split_array_ref::<KEY_LEN>();
        assert_eq!(self.confirm, f4(&Software, peer_x, own_x, &self.nb, 0), "Cb = f4(PKbx, PKax, Nb, 0)");
    }

    /// Takes our Pairing Random of `round` and checks our confirm value of
    /// the round with it: `Cbi = f4(PKbx, PKax, Nbi, 0x80 | r_i)`.
    #[cfg(feature = "passkey")]
    pub(crate) fn take_round_random(&mut self, pdu: &[u8], round: u8, passkey: u32) {
        assert_eq!(pdu.first(), Some(&PAIRING_RANDOM));
        self.nb = reversed(assert_some!(pdu.get(1..).and_then(|value| value.try_into().ok())));
        let (own_x, _) = self.public.split_array_ref::<KEY_LEN>();
        let (peer_x, _) = self.peer_key.split_array_ref::<KEY_LEN>();
        let z = 0x80 | u8::from(passkey.unbounded_shr(u32::from(round)) & 1 != 0);
        assert_eq!(self.confirm, f4(&Software, peer_x, own_x, &self.nb, z), "Cb of round {round}");
    }

    /// Takes the passkey as R of f6, and our `IOcap` as a keyboard.
    #[cfg(feature = "passkey")]
    pub(crate) fn with_passkey(mut self, passkey: u32) -> Self {
        self.f6_r = [0; 16];
        self.f6_r[12..].copy_from_slice(&passkey.to_be_bytes());
        self.io_cap_b = [0x0D, 0x00, 0x02];
        self
    }
}

/// The request parameters of a Linux central: keyboard and display, no OOB
/// data, `AuthReq` 0x2D, 16 octets, and its identity keys if `central_id`
/// besides encryption and signing, ours if `our_id`.
pub const fn linux_request(central_id: bool, our_id: bool) -> [u8; 6] {
    let init = if central_id { 0x07 } else { 0x05 };
    let resp = if our_id { 0x07 } else { 0x05 };
    [0x04, 0x00, LINUX_AUTH, 0x10, init, resp]
}

/// The request of a Linux central with IO capability `io`: no OOB data,
/// `AuthReq` 0x2D, 16 octets, the identity keys both ways.
#[cfg(feature = "passkey")]
pub const fn request_with_io(io: u8) -> [u8; 6] { [io, 0x00, LINUX_AUTH, 0x10, 0x07, 0x07] }

/// A PDU of `code` and `params`.
pub fn pdu<const N: usize>(code: u8, params: &[u8]) -> [u8; N] {
    let mut out = [code; N];
    out[1..].copy_from_slice(params);
    out
}

/// The time `millis` milliseconds into the test.
fn at(millis: u64) -> Instant { Instant::from_millis(millis) }

/// The link information of a link from `peer` to our address `local`.
fn info(peer: Peer, local: Peer) -> Info {
    Info::for_test(Epoch::for_test(1), peer, None, local, ConnectionParams::new(24, 0, 72))
}

/// A resolvable private address of our identity resolving key, as the link
/// layer advertises with: B of a pairing with privacy.
pub fn local_rpa() -> Peer {
    let address = resolvable_address_with(OUR_IRK, [0x34, 0x12, 0x48], |key, block| Software.encrypt(key, block));
    Peer::new(address, true)
}

/// The next PDU, queued whole at `now`, and the outcome that gives.
fn out(responder: &mut Responder, now: Instant) -> (Output, Option<Outcome>) {
    let output = responder.next_pdu();
    assert!(output.is_some(), "a PDU to send");
    let outcome = responder.pdu_sent(now);
    (output.unwrap_or(Output { data: [0; PDU_MAX], len: 0 }), outcome)
}

/// Runs every job that waits, as the crypto task does, the idle refill of
/// the key pair slot included, and returns the last outcome there was.
fn run_jobs(responder: &mut Responder, device: &mut Device) -> Option<Outcome> {
    let mut outcome = None;
    while let Some(job) = responder.take_job() {
        let result = job.run(&mut device.clone(), || ());
        if let Some(last) = responder.job_done(device, result, at(START)) {
            outcome = Some(last);
        }
    }
    outcome
}

/// The public key of the ready key pair in the slot.
fn ready_key(responder: &mut Responder) -> [u8; PUBLIC_KEY_LEN] {
    let key = match responder.slot {
        Slot::Ready(ref mut pair) => Some(*pair.public_key()),
        Slot::Empty | Slot::Used(_) => None,
    };
    assert!(key.is_some(), "no ready key pair");
    key.unwrap_or([0; PUBLIC_KEY_LEN])
}

/// A security manager for a link from the central's address to `local`,
/// with our identity, which takes pairing requests.
fn responder(local: Peer) -> Responder {
    let mut responder = Responder::new();
    responder.set_identity(OUR_IRK, OUR_ADDRESS);
    responder.set_pairable(true);
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local));
    responder
}

/// Starts a pairing in `variant` up to our Pairing Response, compared octet
/// for octet: the security manager, the device, the central and the public
/// key the device's octets give.
fn start_pairing(variant: Variant) -> (Responder, Device, Central, [u8; PUBLIC_KEY_LEN]) {
    let local = local_rpa();
    let mut responder = responder(local);
    let mut device = Device(0x0123_4567_89AB_CDEF);
    let central = Central::new(linux_request(variant.central_id, true), local);
    // Our key pair comes from the device's first 32 octets.
    let expected_pair = {
        let mut secret = [0; KEY_LEN];
        device.clone().fill(&mut secret);
        KeyPair::generate(&mut secret, || ())
    };
    assert!(expected_pair.is_some(), "a valid private key");
    let expected_public = expected_pair.map_or([0; PUBLIC_KEY_LEN], |pair| *pair.public_key());
    if variant.key_pair == KeyPairAt::BeforePairing {
        responder.prepare_key_pair();
        assert!(!responder.has_key_pair());
        run_jobs(&mut responder, &mut device);
        assert!(responder.has_key_pair());
    }

    assert_eq!(responder.receive(&mut device, &central.request, false, at(START)), Some(Outcome::Started));
    assert!(responder.is_pairing());
    assert_eq!(responder.deadline(), Some(at(START + 30_000)));
    let (response, outcome) = out(&mut responder, at(START + 10));
    assert_eq!(outcome, None);
    let dist = |id| if id { 0x02 } else { 0x00 };
    assert_eq!(response.bytes(), &[0x02, 0x03, 0x00, 0x09, 0x10, dist(variant.central_id), 0x02]);
    assert_eq!(responder.deadline(), Some(at(START + 30_010)));
    (responder, device, central, expected_public)
}

/// Pairs up to the moment the central checks our `DHKey` check: the
/// Pairing Response, our public key, Cb, Nb and Eb, each compared octet for
/// octet.
fn pair_up_to_encryption(variant: Variant) -> (Responder, Device, Central) {
    let (mut responder, mut device, mut central, expected_public) = start_pairing(variant);
    assert_eq!(responder.receive(&mut device, &central.public_key(), false, at(START + 20)), None);
    if variant.key_pair == KeyPairAt::OnDemand {
        // The key pair is made now, and our public key waits for it.
        assert!(!responder.has_output());
        assert!(responder.take_job().is_some_and(|job| job.is_key_pair()));
        let result = Job { kind: JobKind::KeyPair }.run(&mut device.clone(), || ());
        assert_eq!(responder.job_done(&mut device, result, at(START)), None);
    }
    // Our public key, then Cb; the Diffie-Hellman job waits for both.
    let (public_key, _) = out(&mut responder, at(START + 30));
    assert_eq!(public_key.bytes(), &pdu::<65>(PAIRING_PUBLIC_KEY, &flip_coordinates(&expected_public)));
    central.take_public_key(public_key.bytes());
    assert!(!responder.has_job());
    let (confirm, _) = out(&mut responder, at(START + 30));
    assert_eq!(confirm.bytes().len(), 17);
    central.take_confirm(confirm.bytes());
    assert!(responder.has_job());
    if variant.check == CheckAt::AfterDhKey {
        assert_eq!(run_jobs(&mut responder, &mut device), None);
    }

    assert_eq!(responder.receive(&mut device, &central.random(), false, at(START + 40)), None);
    let (random, _) = out(&mut responder, at(START + 50));
    central.take_random(random.bytes());
    assert_eq!(random.bytes(), &pdu::<17>(PAIRING_RANDOM, &reversed(&central.nb)));

    let check = central.check();
    assert_eq!(responder.receive(&mut device, &check, false, at(START + 60)), None);
    if variant.check == CheckAt::BeforeDhKey {
        // Ea waits for the Diffie-Hellman key.
        assert!(!responder.has_output());
        assert_eq!(responder.ltk_request(0, [0; 8]), None);
        assert_eq!(run_jobs(&mut responder, &mut device), None);
    }
    let (our_check, _) = out(&mut responder, at(START + 70));
    assert_eq!(our_check.bytes(), &central.expected_check());
    // The secrets of the derivation are gone, but for the long term key.
    assert_eq!(responder.dh_key, [0; KEY_LEN]);
    assert!(!responder.has_key_pair());
    (responder, device, central)
}

/// Pairs completely in `variant` and returns the bond, `None` if there is
/// none, which fails the assertion before.
fn pair(variant: Variant) -> Option<(Responder, Device, Central, Bonded)> {
    let (mut responder, mut device, central) = pair_up_to_encryption(variant);
    // The link layer asks for the key with EDIV 0 and Rand 0 only.
    let ltk = reversed(&central.ltk);
    assert_eq!(responder.ltk_request(0, [0; 8]), Some(ltk));
    assert_eq!(responder.ltk_request(1, [0; 8]), None);
    assert_eq!(responder.ltk_request(0, [0, 0, 0, 0, 0, 0, 0, 1]), None);

    assert_eq!(responder.encryption_changed(true, at(START + 75)), None);
    let (info, outcome) = out(&mut responder, at(START + 80));
    assert_eq!(outcome, None);
    assert_eq!(info.bytes(), &pdu::<17>(IDENTITY_INFORMATION, &OUR_IRK));
    let (our_address, mut bonded) = out(&mut responder, at(START + 80));
    assert_eq!(our_address.bytes(), &[0x09, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0xC6]);
    if variant.central_id {
        assert_eq!(bonded, None);
        assert_eq!(
            responder.receive(&mut device, &pdu::<17>(IDENTITY_INFORMATION, &CENTRAL_IRK), true, at(START + 90)),
            None
        );
        let mut address = [IDENTITY_ADDRESS_INFORMATION, 0x00, 0, 0, 0, 0, 0, 0];
        address[2..].copy_from_slice(&CENTRAL_IDENTITY);
        bonded = responder.receive(&mut device, &address, true, at(START + 90));
    }
    let Some(Outcome::Bonded(bond)) = ({
        let value = bonded;
        assert!(matches!(value, Some(Outcome::Bonded(_))), "no bond: {value:?}");
        value
    }) else {
        return None;
    };
    assert_eq!(bond.ltk, ltk);
    // The pairing is over, with its secrets and its timer.
    assert!(!responder.is_pairing());
    assert!(!responder.has_output());
    assert_eq!(responder.deadline(), None);
    assert_eq!(responder.ltk, [0; 16]);
    assert_eq!(responder.ltk_request(0, [0; 8]), None);
    Some((responder, device, central, bond))
}

#[test]
fn a_pairing_distributes_identity_keys_both_ways() {
    let (.., bond) = assert_some!(pair(BOTH_WAYS));
    let identity = assert_some!(bond.identity, "the central's identity");
    assert_eq!(identity.address.peer(), Peer::new(CENTRAL_IDENTITY, false));
    assert_eq!(identity.irk, CENTRAL_IRK);
}

#[test]
fn a_pairing_without_the_central_s_identity_bonds_once_ours_is_queued() {
    let (.., bond) = assert_some!(pair(Variant { central_id: false, ..BOTH_WAYS }));
    assert!(bond.identity.is_none());
}

#[test]
fn a_request_that_does_not_ask_for_our_identity_keys_is_refused() {
    // Its bond could never reconnect: the central could not resolve the
    // address a reconnection advertises from.
    for resp in [0x05, 0x00, 0x01, 0xFD] {
        let mut responder = responder(local_rpa());
        let mut params = linux_request(true, false);
        params[5] = resp;
        let (outcome, answer) = refused(&mut responder, &pdu::<7>(PAIRING_REQUEST, &params));
        assert_eq!(outcome, Some(Outcome::Refused(Reason::AUTHENTICATION_REQUIREMENTS)), "{resp:02X}");
        assert_eq!(answer.bytes(), &[PAIRING_FAILED, 0x03], "{resp:02X}");
        // No key pair is made for it, and it is no attempt: a request that
        // asks for our keys is answered at once.
        assert!(!responder.has_job());
        let mut device = Device(4);
        let request = pdu::<7>(PAIRING_REQUEST, &linux_request(true, true));
        assert_eq!(responder.receive(&mut device, &request, false, at(1)), Some(Outcome::Started));
        assert_eq!(out(&mut responder, at(1)).0.bytes().first(), Some(&PAIRING_RESPONSE));
    }
}

#[test]
fn a_dhkey_check_before_the_diffie_hellman_key_waits_for_it() {
    assert!(pair(Variant { check: CheckAt::BeforeDhKey, ..BOTH_WAYS }).is_some());
    assert!(pair(Variant { check: CheckAt::BeforeDhKey, key_pair: KeyPairAt::OnDemand, central_id: false }).is_some());
}

#[test]
fn a_public_key_before_our_key_pair_waits_for_its_job() {
    assert!(pair(Variant { key_pair: KeyPairAt::OnDemand, ..BOTH_WAYS }).is_some());
}

#[test]
fn the_long_term_key_is_reversed_for_the_link_layer() {
    // The sample data of f5 (appendix D.3), with the addresses of the
    // samples on the air: the key the link layer takes is the sample's,
    // least significant octet first.
    let mut responder = responder(local_rpa());
    responder.central = Peer::new([0xCE, 0xBF, 0x37, 0x37, 0x12, 0x56], false);
    responder.local = Peer::new([0xC1, 0xCF, 0x2D, 0x70, 0x13, 0xA7], false);
    responder.na = hex("d5cb8454 d177733e ffffb2ec 712baeab");
    responder.nb = hex("a6e8e7cc 25a75f6e 216583f7 ff3dc4cf");
    responder.dh_key = hex("ec0234a3 57c8ad05 341010a6 0a397d9b 99796b13 b4f866f1 868d34f3 73bfa698");
    responder.io_cap = [0x2D, 0x00, 0x04];
    let mac_key = hex("2965f176 a1084a02 fd3f6a20 ce636e20");
    let (address_a, address_b) = (address(responder.central), address(responder.local));
    responder.check =
        f6(&Software, &mac_key, (&responder.na, &responder.nb), &[0; 16], responder.io_cap, (&address_a, &address_b));
    responder.state = State::Check(true);
    assert_eq!(responder.verify(&Software), Ok(None));
    let ltk = assert_some!(responder.ltk_request(0, [0; 8]));
    assert_eq!(ltk, reversed(&hex("69867911 69d7cd23 980522b5 94750a38")));
    // The link layer's session key derivation reverses it again into the
    // key AES takes, most significant octet first, which is f5's.
    let skd = [0x5A; 16];
    let session = Software.encrypt(reversed(&ltk), reversed(&skd));
    assert_eq!(session, Software.encrypt(hex("69867911 69d7cd23 980522b5 94750a38"), reversed(&skd)));
    assert_eq!(responder.dh_key, [0; KEY_LEN]);
}

#[test]
fn b_is_our_address_on_the_air_and_a_the_central_s() {
    // A central that takes our identity address as B computes another Ea.
    let local = local_rpa();
    for (central_view, responder_view) in
        [(Peer::new(CENTRAL_ADDRESS, false), Peer::new(OUR_ADDRESS, true)), (Peer::new(CENTRAL_ADDRESS, true), local)]
    {
        let mut responder = responder(local);
        let mut device = Device(7);
        let mut central = Central::new(linux_request(true, true), responder_view);
        central.address = central_view;
        responder.receive(&mut device, &central.request, false, at(0));
        out(&mut responder, at(0));
        responder.receive(&mut device, &central.public_key(), false, at(0));
        run_jobs(&mut responder, &mut device);
        central.take_public_key(out(&mut responder, at(0)).0.bytes());
        central.take_confirm(out(&mut responder, at(0)).0.bytes());
        run_jobs(&mut responder, &mut device);
        responder.receive(&mut device, &central.random(), false, at(0));
        central.take_random(out(&mut responder, at(0)).0.bytes());
        let outcome = responder.receive(&mut device, &central.check(), false, at(0));
        assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::DHKEY_CHECK_FAILED }));
        assert_eq!(out(&mut responder, at(0)).0.bytes(), &[PAIRING_FAILED, 0x0B]);
    }
}

/// Sends `request` to a fresh security manager and returns its outcome and
/// the PDU it answers with.
fn refused(responder: &mut Responder, request: &[u8]) -> (Option<Outcome>, Output) {
    let outcome = responder.receive(&mut Device(1), request, false, at(0));
    let next = responder.next_pdu();
    assert!(next.is_some(), "an answer");
    let answer = next.unwrap_or(Output { data: [0; PDU_MAX], len: 0 });
    assert_eq!(responder.pdu_sent(at(0)), None);
    assert!(!responder.has_output());
    assert!(!responder.is_pairing());
    assert_eq!(responder.deadline(), None);
    (outcome, answer)
}

#[test]
fn requests_out_of_policy_or_range_are_refused() {
    let cases: [(&[u8], u8); 12] = [
        // Without Secure Connections, or without bonding.
        (&[0x01, 0x04, 0x00, 0x05, 0x10, 0x07, 0x07], 0x03),
        (&[0x01, 0x04, 0x00, 0x2C, 0x10, 0x07, 0x07], 0x03),
        // A key size under 16 octets, and out of the range 7 to 16.
        (&[0x01, 0x04, 0x00, 0x2D, 0x0F, 0x07, 0x07], 0x06),
        (&[0x01, 0x04, 0x00, 0x2D, 0x07, 0x07, 0x07], 0x06),
        (&[0x01, 0x04, 0x00, 0x2D, 0x06, 0x07, 0x07], 0x0A),
        (&[0x01, 0x04, 0x00, 0x2D, 0x11, 0x07, 0x07], 0x0A),
        // A reserved IO capability or OOB data flag.
        (&[0x01, 0x05, 0x00, 0x2D, 0x10, 0x07, 0x07], 0x0A),
        (&[0x01, 0x04, 0x02, 0x2D, 0x10, 0x07, 0x07], 0x0A),
        // Out of band data, which we lack.
        (&[0x01, 0x04, 0x01, 0x2D, 0x10, 0x07, 0x07], 0x02),
        // The wrong length.
        (&[0x01, 0x04, 0x00, 0x2D, 0x10, 0x07], 0x0A),
        (&[0x01, 0x04, 0x00, 0x2D, 0x10, 0x07, 0x07, 0x00], 0x0A),
        (&[0x01], 0x0A),
    ];
    for (request, reason) in cases {
        let mut responder = responder(local_rpa());
        let (outcome, answer) = refused(&mut responder, request);
        assert_eq!(outcome, Some(Outcome::Refused(Reason(reason))), "{request:02X?}");
        assert_eq!(answer.bytes(), &[PAIRING_FAILED, reason], "{request:02X?}");
    }
}

#[test]
fn a_request_is_refused_while_pairing_is_not_allowed() {
    let mut responder = responder(local_rpa());
    responder.set_pairable(false);
    let (outcome, answer) = refused(&mut responder, &pdu::<7>(PAIRING_REQUEST, &linux_request(true, true)));
    assert_eq!(outcome, Some(Outcome::Refused(Reason::PAIRING_NOT_SUPPORTED)));
    assert_eq!(answer.bytes(), &[0x05, 0x05]);
    // No key pair is made for it.
    assert!(!responder.has_job());
}

#[test]
fn unknown_codes_get_command_not_supported() {
    for code in [0x00, 0x0F, 0x10, 0xFF] {
        // Without a pairing: answered, not reported.
        let mut responder = responder(local_rpa());
        let (mut outcome, answer) = refused(&mut responder, &[code, 0x00]);
        assert_eq!(outcome, None);
        assert_eq!(answer.bytes(), &[PAIRING_FAILED, 0x07]);
        // During a pairing: it ends, and the Pairing Failed replaces the
        // response still queued.
        let mut device = Device(3);
        responder.receive(&mut device, &pdu::<7>(PAIRING_REQUEST, &linux_request(true, true)), false, at(0));
        outcome = responder.receive(&mut device, &[code], false, at(0));
        assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::COMMAND_NOT_SUPPORTED }));
        assert_eq!(out(&mut responder, at(0)).0.bytes(), &[PAIRING_FAILED, 0x07]);
        assert!(!responder.has_output());
    }
    // An empty PDU has no code, and is dropped.
    let mut responder = responder(local_rpa());
    assert_eq!(responder.receive(&mut Device(3), &[], false, at(0)), None);
    assert!(!responder.has_output());
}

/// A pairing that has reached each state, by the PDUs the central sent:
/// 0 after the request, 1 after the public key, 2 after the nonce, 3 after
/// the `DHKey` check.
fn pairing_at(step: usize) -> (Responder, Device, Central) {
    let local = local_rpa();
    let mut responder = responder(local);
    let mut device = Device(5);
    let mut central = Central::new(linux_request(true, true), local);
    responder.prepare_key_pair();
    run_jobs(&mut responder, &mut device);
    responder.receive(&mut device, &central.request, false, at(0));
    out(&mut responder, at(0));
    if step >= 1 {
        responder.receive(&mut device, &central.public_key(), false, at(0));
        central.take_public_key(out(&mut responder, at(0)).0.bytes());
        central.take_confirm(out(&mut responder, at(0)).0.bytes());
        run_jobs(&mut responder, &mut device);
    }
    if step >= 2 {
        responder.receive(&mut device, &central.random(), false, at(0));
        central.take_random(out(&mut responder, at(0)).0.bytes());
    }
    if step >= 3 {
        let check = central.check();
        responder.receive(&mut device, &check, false, at(0));
        assert_eq!(out(&mut responder, at(0)).0.bytes(), &central.expected_check());
    }
    assert!(!responder.has_output());
    (responder, device, central)
}

/// Sends `pdu`, `encrypted` or not, to the pairing at `step`, which must
/// fail with `reason`.
fn fails_with(step: usize, pdu: &[u8], encrypted: bool, reason: Reason) -> Responder {
    let (mut responder, mut device, _) = pairing_at(step);
    let outcome = responder.receive(&mut device, pdu, encrypted, at(0));
    assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason }), "step {step}, {pdu:02X?}");
    assert_eq!(out(&mut responder, at(0)).0.bytes(), &[PAIRING_FAILED, reason.code()], "step {step}, {pdu:02X?}");
    assert!(!responder.is_pairing());
    assert!(!responder.has_output());
    assert_eq!(responder.ltk_request(0, [0; 8]), None);
    assert_eq!(responder.ltk, [0; 16]);
    assert_eq!(responder.dh_key, [0; KEY_LEN]);
    responder
}

#[test]
fn pdus_out_of_turn_get_unspecified_reason() {
    let central = Central::new(linux_request(true, true), local_rpa());
    let request = pdu::<7>(PAIRING_REQUEST, &linux_request(true, true));
    let value = [0x77; 16];
    let random = pdu::<17>(PAIRING_RANDOM, &value);
    let check = pdu::<17>(PAIRING_DHKEY_CHECK, &value);
    let info = pdu::<17>(IDENTITY_INFORMATION, &value);
    let address = [IDENTITY_ADDRESS_INFORMATION, 0, 1, 2, 3, 4, 5, 6];
    // A second request, the central's public key, nonce or check out of
    // turn, and keys before the encryption.
    for step in 0..=3 {
        fails_with(step, &request, false, Reason::UNSPECIFIED);
        fails_with(step, &info, false, Reason::UNSPECIFIED);
        fails_with(step, &address, false, Reason::UNSPECIFIED);
    }
    for step in 1..=3 {
        fails_with(step, &central.public_key(), false, Reason::UNSPECIFIED);
    }
    for step in [0, 2, 3] {
        fails_with(step, &random, false, Reason::UNSPECIFIED);
    }
    for step in [0, 1, 3] {
        fails_with(step, &check, false, Reason::UNSPECIFIED);
    }
    // Codes the central never sends in a Just Works pairing as initiator:
    // response, confirm, the legacy and signing keys, a security request and
    // keypresses.
    for code in [0x02, 0x03, 0x06, 0x07, 0x0A, 0x0B, 0x0E] {
        let mut wrong = [code; 17];
        wrong[1..].fill(0);
        fails_with(1, &wrong, false, Reason::UNSPECIFIED);
    }
}

#[test]
fn pdus_of_the_wrong_length_get_invalid_parameters() {
    let central = Central::new(linux_request(true, true), local_rpa());
    fails_with(0, &central.public_key()[..64], false, Reason::INVALID_PARAMETERS);
    fails_with(1, &[PAIRING_RANDOM; 16], false, Reason::INVALID_PARAMETERS);
    fails_with(2, &[PAIRING_DHKEY_CHECK; 18], false, Reason::INVALID_PARAMETERS);
}

#[test]
fn refused_public_keys_get_dhkey_check_failed() {
    let central = Central::new(linux_request(true, true), local_rpa());
    let own = ready_key(&mut pairing_at(0).0);
    let mut off_curve = central.public;
    off_curve[63] ^= 1;
    // The negation: the same X, and the field prime less Y.
    let mut own_negated = own;
    let prime = hex::<KEY_LEN>("ffffffff 00000001 00000000 00000000 00000000 ffffffff ffffffff ffffffff");
    let mut borrow = false;
    for (octet, prime_octet) in own_negated.split_array_mut::<KEY_LEN>().1.iter_mut().zip(prime).rev() {
        let (less_octet, first) = prime_octet.overflowing_sub(*octet);
        let (less_borrow, second) = less_octet.overflowing_sub(u8::from(borrow));
        *octet = less_borrow;
        borrow = first || second;
    }
    for key in [off_curve, ecc::DEBUG_PUBLIC_KEY, own, own_negated] {
        let refused = pdu::<65>(PAIRING_PUBLIC_KEY, &flip_coordinates(&key));
        let mut responder = fails_with(0, &refused, false, Reason::DHKEY_CHECK_FAILED);
        // Our public key never went out: the key pair stays ready, the same,
        // and nothing is computed.
        assert_eq!(ready_key(&mut responder), own);
        assert!(!responder.has_job());
    }
    // A key that arrives before our key pair fails once the pair is there.
    let mut responder = responder(local_rpa());
    let mut device = Device(9);
    responder.receive(&mut device, &central.request, false, at(0));
    out(&mut responder, at(0));
    let key = pdu::<65>(PAIRING_PUBLIC_KEY, &flip_coordinates(&ecc::DEBUG_PUBLIC_KEY));
    assert_eq!(responder.receive(&mut device, &key, false, at(0)), None);
    let outcome = run_jobs(&mut responder, &mut device);
    assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::DHKEY_CHECK_FAILED }));
    assert_eq!(out(&mut responder, at(0)).0.bytes(), &[PAIRING_FAILED, 0x0B]);
    // The key pair was never shown: it stays for the next pairing, which
    // shows it, once the waiting interval of Repeated Attempts is over.
    let kept = ready_key(&mut responder);
    assert!(!responder.has_job());
    assert_eq!(responder.receive(&mut device, &central.request, false, at(60_000)), Some(Outcome::Started));
    out(&mut responder, at(0));
    responder.receive(&mut device, &central.public_key(), false, at(0));
    assert_eq!(out(&mut responder, at(0)).0.bytes(), &pdu::<65>(PAIRING_PUBLIC_KEY, &flip_coordinates(&kept)));
}

#[test]
fn a_wrong_dhkey_check_fails_and_wipes_the_keys() {
    for check_before_dh in [false, true] {
        let local = local_rpa();
        let mut responder = responder(local);
        let mut device = Device(11);
        let mut central = Central::new(linux_request(true, true), local);
        responder.prepare_key_pair();
        run_jobs(&mut responder, &mut device);
        responder.receive(&mut device, &central.request, false, at(0));
        out(&mut responder, at(0));
        responder.receive(&mut device, &central.public_key(), false, at(0));
        central.take_public_key(out(&mut responder, at(0)).0.bytes());
        central.take_confirm(out(&mut responder, at(0)).0.bytes());
        if !check_before_dh {
            run_jobs(&mut responder, &mut device);
        }
        responder.receive(&mut device, &central.random(), false, at(0));
        central.take_random(out(&mut responder, at(0)).0.bytes());
        let mut check = central.check();
        check[16] ^= 0x80;
        let mut outcome = responder.receive(&mut device, &check, false, at(0));
        if check_before_dh {
            assert_eq!(outcome, None);
            outcome = run_jobs(&mut responder, &mut device);
        }
        assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::DHKEY_CHECK_FAILED }));
        assert_eq!(out(&mut responder, at(0)).0.bytes(), &[PAIRING_FAILED, 0x0B]);
        assert!(!responder.has_output());
        assert_eq!(responder.ltk_request(0, [0; 8]), None);
        assert_eq!(responder.ltk, [0; 16]);
        assert_eq!(responder.dh_key, [0; KEY_LEN]);
    }
}

#[test]
fn a_pairing_failed_from_the_central_ends_the_pairing_unanswered() {
    for step in 0..=3 {
        let (mut responder, mut device, _) = pairing_at(step);
        let outcome = responder.receive(&mut device, &[PAIRING_FAILED, 0x04], false, at(0));
        assert_eq!(outcome, Some(Outcome::Failed { by_central: true, reason: Reason::CONFIRM_VALUE_FAILED }));
        assert!(!responder.has_output());
        assert!(!responder.is_pairing());
        assert_eq!(responder.deadline(), None);
        assert_eq!(responder.ltk_request(0, [0; 8]), None);
        // Another is not answered either, and nothing is reported.
        assert_eq!(responder.receive(&mut device, &[PAIRING_FAILED, 0x08], false, at(0)), None);
        assert!(!responder.has_output());
    }
    // Without a reason, it is unspecified.
    let (mut responder, mut device, _) = pairing_at(1);
    let outcome = responder.receive(&mut device, &[PAIRING_FAILED], false, at(0));
    assert_eq!(outcome, Some(Outcome::Failed { by_central: true, reason: Reason::UNSPECIFIED }));
}

/// Exchanges the public keys of the pairing under way at `now`: the
/// central's, then ours and our confirm value, its key pair made first where
/// the slot is empty.
fn show_public_key(responder: &mut Responder, device: &mut Device, central: &Central, now: u64) {
    assert_eq!(responder.receive(device, &central.public_key(), false, at(now)), None);
    run_jobs(responder, device);
    while responder.has_output() {
        out(responder, at(now));
    }
    assert_eq!(responder.key_use, KeyUse::Shown, "our public key went out");
}

/// A Pairing Request from `central` on a new link at `now`, its outcome,
/// and if it started, the public keys and the central's Pairing Failed at
/// once.
fn attempt(responder: &mut Responder, device: &mut Device, central: &Central, now: u64) -> Option<Outcome> {
    attempt_from(responder, device, central, &info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()), now)
}

/// [`attempt`] on a new link of `link`: from its address on the air, and
/// its identity if the link layer resolved one.
fn attempt_from(
    responder: &mut Responder,
    device: &mut Device,
    central: &Central,
    link: &Info,
    now: u64,
) -> Option<Outcome> {
    responder.connected(link);
    let outcome = responder.receive(device, &central.request, false, at(now));
    let answer = out(responder, at(now)).0;
    if outcome == Some(Outcome::Started) {
        assert_eq!(answer.bytes().first(), Some(&PAIRING_RESPONSE));
        show_public_key(responder, device, central, now);
        let failed = responder.receive(device, &[PAIRING_FAILED, 0x04], false, at(now));
        assert_eq!(failed, Some(Outcome::Failed { by_central: true, reason: Reason::CONFIRM_VALUE_FAILED }));
    } else {
        assert_eq!(answer.bytes(), &[PAIRING_FAILED, 0x09]);
    }
    outcome
}

#[test]
fn a_request_within_the_waiting_interval_gets_repeated_attempts() {
    let (mut responder, mut device, central) = pairing_at(1);
    let refused = Some(Outcome::Refused(Reason::REPEATED_ATTEMPTS));
    assert!(responder.receive(&mut device, &[PAIRING_FAILED, 0x04], false, at(0)).is_some());
    // 2 s after the first failure, doubling with each further one up to
    // 60 s; a refused request neither counts nor extends the interval.
    let mut failed = 0_u64;
    for wait in [2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000] {
        assert_eq!(attempt(&mut responder, &mut device, &central, failed + wait - 1), refused, "{wait}");
        assert!(!responder.is_pairing());
        failed += wait;
        assert_eq!(attempt(&mut responder, &mut device, &central, failed), Some(Outcome::Started), "{wait}");
    }
    // The timer's end counts as a failure.
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
    assert_eq!(responder.receive(&mut device, &central.request, false, at(100_000_000)), Some(Outcome::Started));
    out(&mut responder, at(100_000_000));
    show_public_key(&mut responder, &mut device, &central, 100_000_000);
    assert_eq!(responder.on_time(at(100_030_000)), Some(Outcome::TimedOut));
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
    assert_eq!(responder.receive(&mut device, &central.request, false, at(100_031_999)), refused);
}

/// A pairing that ends before our public key went out costs no key pair and
/// reveals nothing: however it ends, it starts no waiting interval, so a
/// central's cheap Pairing Failed right after our Pairing Response cannot
/// lock every central out of pairing.
#[test]
fn a_pairing_that_ends_before_our_public_key_is_no_failed_attempt() {
    for end in 0_i32..5_i32 {
        let (mut responder, mut device, central) = pairing_at(0);
        match end {
            0_i32 => assert!(responder.receive(&mut device, &[PAIRING_FAILED, 0x08], false, at(0)).is_some()),
            // An unexpected Pairing Confirm, in Just Works.
            1_i32 => assert!(responder.receive(&mut device, &pdu::<17>(0x03, &[0; 16]), false, at(0)).is_some()),
            // A public key that is not on the curve.
            2_i32 => assert!(
                responder.receive(&mut device, &pdu::<65>(PAIRING_PUBLIC_KEY, &[1; 64]), false, at(0)).is_some()
            ),
            3_i32 => assert_eq!(responder.on_time(at(40_000)), Some(Outcome::TimedOut)),
            _ => responder.disconnected(at(0)),
        }
        assert!(!responder.is_pairing(), "end {end}");
        assert!(responder.attempts.admits(Peer::new(CENTRAL_ADDRESS, false), at(40_000)), "end {end}");
        responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
        assert_eq!(
            responder.receive(&mut device, &central.request, false, at(40_001)),
            Some(Outcome::Started),
            "end {end}"
        );
    }
}

/// A pairing whose link ends after our public key went out counts as a
/// failed attempt: a central that connects, sends its public key and drops
/// the link backs off as one that fails does, instead of costing two P-256
/// multiplications a link without end.
#[test]
fn a_link_that_ends_after_our_public_key_counts_as_a_failed_attempt() {
    let (mut responder, mut device, central) = pairing_at(1);
    responder.disconnected(at(10));
    let peer = Peer::new(CENTRAL_ADDRESS, false);
    assert!(!responder.attempts.admits(peer, at(2_009)));
    assert!(responder.attempts.admits(peer, at(2_010)));
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
    let refused = Some(Outcome::Refused(Reason::REPEATED_ATTEMPTS));
    assert_eq!(responder.receive(&mut device, &central.request, false, at(11)), refused);
    // Each such link doubles the wait, as a failure does.
    assert_eq!(attempt(&mut responder, &mut device, &central, 2_010), Some(Outcome::Started));
    assert!(!responder.attempts.admits(peer, at(6_009)));
    assert!(responder.attempts.admits(peer, at(6_010)));
}

#[test]
fn a_refused_request_and_a_cut_pairing_are_no_failed_attempts() {
    // A pairing the end of its link cut before our public key.
    let (mut responder, mut device, _) = pairing_at(0);
    responder.disconnected(at(0));
    // A request refused for its parameters.
    let mut request = [PAIRING_REQUEST, 0x04, 0x00, 0x04, 0x10, 0x07, 0x07];
    let outcome = responder.receive(&mut device, &request, false, at(0));
    assert_eq!(outcome, Some(Outcome::Refused(Reason::AUTHENTICATION_REQUIREMENTS)));
    request[3] = LINUX_AUTH;
    assert_eq!(responder.receive(&mut device, &request, false, at(0)), Some(Outcome::Started));
}

#[test]
fn a_bond_ends_the_central_s_waiting_intervals() {
    let (mut responder, mut device, central) = pair_up_to_encryption(BOTH_WAYS);
    // Failures of the central, counted while it pairs, the last waiting 16 s.
    let peer = Peer::new(CENTRAL_ADDRESS, false);
    for _ in 0_u8..4 {
        responder.attempts.failed(peer, at(START));
    }
    assert!(!responder.attempts.admits(peer, at(START + 90)));
    assert!(responder.ltk_request(0, [0; 8]).is_some());
    assert_eq!(responder.encryption_changed(true, at(START + 75)), None);
    out(&mut responder, at(START + 80));
    out(&mut responder, at(START + 80));
    responder.receive(&mut device, &pdu::<17>(IDENTITY_INFORMATION, &CENTRAL_IRK), true, at(START + 90));
    let mut address = [IDENTITY_ADDRESS_INFORMATION, 0x00, 0, 0, 0, 0, 0, 0];
    address[2..].copy_from_slice(&CENTRAL_IDENTITY);
    assert!(matches!(responder.receive(&mut device, &address, true, at(START + 90)), Some(Outcome::Bonded(_))));
    assert!(responder.attempts.admits(peer, at(START + 90)));
    // The next failure waits 2 s.
    responder.prepare_key_pair();
    run_jobs(&mut responder, &mut device);
    assert_eq!(attempt(&mut responder, &mut device, &central, 10_000), Some(Outcome::Started));
    assert!(!responder.attempts.admits(peer, at(11_999)));
    assert!(responder.attempts.admits(peer, at(12_000)));
}

/// The link of another central than the reference one, at `address`, a
/// resolvable private address the link layer did not resolve.
fn other_central(address: u8) -> Info { info(Peer::new([address, 0x22, 0x33, 0x44, 0x55, 0x66], true), local_rpa()) }

/// The failures of one central (Core specification, volume 3, part H,
/// section 2.3.6) keep only that central waiting: another one pairs while
/// the first waits a minute between attempts.
#[test]
fn a_central_in_its_waiting_interval_keeps_no_other_from_pairing() {
    let (mut responder, mut device, central) = pairing_at(1);
    let refused = Some(Outcome::Refused(Reason::REPEATED_ATTEMPTS));
    assert!(responder.receive(&mut device, &[PAIRING_FAILED, 0x04], false, at(0)).is_some());
    for now in [2_000, 6_000, 14_000, 30_000, 62_000] {
        assert_eq!(attempt(&mut responder, &mut device, &central, now), Some(Outcome::Started), "{now}");
    }
    // The reference central waits 60 s now, until 122 s; another central
    // pairs at once, and right after its own failure the reference one is
    // still refused.
    assert_eq!(attempt(&mut responder, &mut device, &central, 62_001), refused);
    assert_eq!(attempt_from(&mut responder, &mut device, &central, &other_central(1), 62_002), Some(Outcome::Started));
    assert_eq!(attempt(&mut responder, &mut device, &central, 62_003), refused);
    // A third central too, and the second waits 2 s after its own failure.
    assert_eq!(attempt_from(&mut responder, &mut device, &central, &other_central(2), 62_004), Some(Outcome::Started));
    assert_eq!(attempt_from(&mut responder, &mut device, &central, &other_central(1), 64_001), refused);
    assert_eq!(attempt_from(&mut responder, &mut device, &central, &other_central(1), 64_002), Some(Outcome::Started));
    assert_eq!(attempt(&mut responder, &mut device, &central, 121_999), refused);
    assert_eq!(attempt(&mut responder, &mut device, &central, 122_000), Some(Outcome::Started));
}

/// A central that pairs from a new resolvable private address at each
/// attempt is a new central each time, which the interval of the centrals
/// not in the table holds back as one central's interval holds it back.
#[test]
fn a_central_that_changes_its_address_backs_off_as_one_central() {
    let (mut responder, mut device, central) = pairing_at(1);
    let refused = Some(Outcome::Refused(Reason::REPEATED_ATTEMPTS));
    assert!(responder.receive(&mut device, &[PAIRING_FAILED, 0x04], false, at(0)).is_some());
    // The first failure holds no other central back.
    let mut failed = 0_u64;
    let mut address = 0_u8;
    for wait in [0, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000] {
        if wait > 0 {
            address = address.strict_add(1);
            let link = other_central(address);
            assert_eq!(
                attempt_from(&mut responder, &mut device, &central, &link, failed + wait - 1),
                refused,
                "{wait}"
            );
        }
        failed += wait;
        address = address.strict_add(1);
        let link = other_central(address);
        assert_eq!(
            attempt_from(&mut responder, &mut device, &central, &link, failed),
            Some(Outcome::Started),
            "{wait}"
        );
    }
    // A central that enters the table now waits as long: 60 s.
    let last = other_central(address);
    assert_eq!(attempt_from(&mut responder, &mut device, &central, &last, failed + 59_999), refused);
    assert_eq!(attempt_from(&mut responder, &mut device, &central, &last, failed + 60_000), Some(Outcome::Started));
}

/// A central whose resolvable private address the link layer resolved is
/// kept under its identity address: a new address of the same identity
/// still waits, and one that resolves to another identity does not.
#[test]
fn a_resolved_central_waits_under_its_identity() {
    let (mut responder, mut device, central) = pairing_at(1);
    let refused = Some(Outcome::Refused(Reason::REPEATED_ATTEMPTS));
    assert!(responder.receive(&mut device, &[PAIRING_FAILED, 0x04], false, at(0)).is_some());
    let identity = Peer::new(CENTRAL_IDENTITY, false);
    let resolved = |address, claimed| {
        let mut info = other_central(address);
        info.identity = Some(claimed);
        info
    };
    assert_eq!(attempt_from(&mut responder, &mut device, &central, &resolved(1, identity), 0), Some(Outcome::Started));
    assert_eq!(attempt_from(&mut responder, &mut device, &central, &resolved(2, identity), 1_999), refused);
    assert_eq!(
        attempt_from(&mut responder, &mut device, &central, &resolved(3, identity), 2_000),
        Some(Outcome::Started)
    );
    // It waits 4 s now; another identity from the same address pairs.
    let other = Peer::new([0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F], false);
    assert_eq!(attempt_from(&mut responder, &mut device, &central, &resolved(3, other), 2_001), Some(Outcome::Started));
    assert_eq!(attempt_from(&mut responder, &mut device, &central, &resolved(4, identity), 5_999), refused);
    assert_eq!(
        attempt_from(&mut responder, &mut device, &central, &resolved(4, identity), 6_000),
        Some(Outcome::Started)
    );
}

/// Each quiet minute after a central's interval halves its next one, down
/// to 2 s, where the central is forgotten (Core specification, volume 3,
/// part H, section 2.3.6: the waiting interval decreases exponentially when
/// no new failed attempts come).
#[test]
fn a_central_s_waiting_interval_halves_with_each_quiet_minute() {
    let (mut responder, mut device, central) = pairing_at(1);
    let refused = Some(Outcome::Refused(Reason::REPEATED_ATTEMPTS));
    assert!(responder.receive(&mut device, &[PAIRING_FAILED, 0x04], false, at(0)).is_some());
    for now in [2_000, 6_000, 14_000, 30_000, 62_000] {
        assert_eq!(attempt(&mut responder, &mut device, &central, now), Some(Outcome::Started), "{now}");
    }
    // 60 s from 62 s, then a quiet minute: halved to 32 s, the failure
    // doubles it back to 60 s.
    assert_eq!(attempt(&mut responder, &mut device, &central, 182_000), Some(Outcome::Started));
    assert_eq!(attempt(&mut responder, &mut device, &central, 241_999), refused);
    // Three quiet minutes: 60 s halved three times, doubled once, 16 s.
    assert_eq!(attempt(&mut responder, &mut device, &central, 422_000), Some(Outcome::Started));
    assert_eq!(attempt(&mut responder, &mut device, &central, 437_999), refused);
    // Within its interval's end, a failure doubles: 32 s.
    assert_eq!(attempt(&mut responder, &mut device, &central, 438_000), Some(Outcome::Started));
    assert_eq!(attempt(&mut responder, &mut device, &central, 469_999), refused);
    // Five quiet minutes forget the central: 2 s, as at its first failure.
    assert_eq!(attempt(&mut responder, &mut device, &central, 770_000), Some(Outcome::Started));
    assert_eq!(attempt(&mut responder, &mut device, &central, 771_999), refused);
    assert_eq!(attempt(&mut responder, &mut device, &central, 772_000), Some(Outcome::Started));
}

#[test]
fn a_late_diffie_hellman_result_is_dropped() {
    let local = local_rpa();
    let mut responder = responder(local);
    let mut device = Device(13);
    let mut central = Central::new(linux_request(true, true), local);
    responder.prepare_key_pair();
    run_jobs(&mut responder, &mut device);
    responder.receive(&mut device, &central.request, false, at(0));
    out(&mut responder, at(0));
    responder.receive(&mut device, &central.public_key(), false, at(0));
    central.take_public_key(out(&mut responder, at(0)).0.bytes());
    central.take_confirm(out(&mut responder, at(0)).0.bytes());
    let job = assert_some!(responder.take_job());
    assert!(!job.is_key_pair());
    // The central gives up while the job runs, and pairs again after the
    // waiting interval of Repeated Attempts.
    responder.receive(&mut device, &[PAIRING_FAILED, 0x08], false, at(0));
    assert_eq!(responder.receive(&mut device, &central.request, false, at(60_000)), Some(Outcome::Started));
    out(&mut responder, at(0));
    let result = job.run(&mut device.clone(), || ());
    assert_eq!(responder.job_done(&mut device, result, at(START)), None);
    assert_eq!(responder.dh_key, [0; KEY_LEN]);
    // The new pairing makes a key pair of its own and goes on.
    assert!(assert_some!(responder.take_job()).is_key_pair());
    assert!(!responder.has_output());
}

#[test]
fn the_pairing_times_out_30_s_after_the_last_pdu_queued() {
    let (mut responder, mut device, central) = pairing_at(1);
    // The confirm value was the last PDU queued, at time 0.
    assert_eq!(responder.deadline(), Some(at(30_000)));
    responder.receive(&mut device, &central.random(), false, at(10_000));
    // Receiving does not restart the timer; queueing does.
    assert_eq!(responder.deadline(), Some(at(30_000)));
    assert_eq!(responder.on_time(at(15_000)), None);
    out(&mut responder, at(20_000));
    assert_eq!(responder.deadline(), Some(at(50_000)));
    assert_eq!(responder.on_time(at(49_999)), None);
    assert!(responder.is_pairing());
    assert_eq!(responder.on_time(at(50_000)), Some(Outcome::TimedOut));
    assert!(!responder.is_pairing());
    assert_eq!(responder.deadline(), None);
    assert_eq!(responder.on_time(at(90_000)), None);
    // No more security manager PDUs on this link, in or out.
    assert!(!responder.has_output());
    assert_eq!(responder.receive(&mut device, &central.request, false, at(50_001)), None);
    assert_eq!(responder.receive(&mut device, &[0xFF], false, at(50_001)), None);
    assert!(!responder.has_output());
    // A new link pairs again.
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
    responder.prepare_key_pair();
    run_jobs(&mut responder, &mut device);
    assert_eq!(responder.receive(&mut device, &central.request, false, at(60_000)), Some(Outcome::Started));
}

#[test]
fn the_timer_runs_until_the_identity_keys_complete() {
    let (mut responder, mut device, _) = pair_up_to_encryption(BOTH_WAYS);
    assert_eq!(responder.deadline(), Some(at(START + 30_070)));
    assert!(responder.ltk_request(0, [0; 8]).is_some());
    assert_eq!(responder.encryption_changed(true, at(START + 75)), None);
    out(&mut responder, at(START + 80));
    out(&mut responder, at(START + 90));
    // The central never sends its keys.
    assert_eq!(responder.on_time(at(START + 30_090)), Some(Outcome::TimedOut));
    assert_eq!(responder.ltk, [0; 16]);
    let info = pdu::<17>(IDENTITY_INFORMATION, &CENTRAL_IRK);
    assert_eq!(responder.receive(&mut device, &info, true, at(START + 30_100)), None);
}

#[test]
fn a_failed_encryption_fails_the_pairing() {
    let (mut responder, ..) = pair_up_to_encryption(BOTH_WAYS);
    let outcome = responder.encryption_changed(false, at(START + 75));
    assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::UNSPECIFIED }));
    assert_eq!(out(&mut responder, at(0)).0.bytes(), &[PAIRING_FAILED, 0x08]);
    assert_eq!(responder.ltk_request(0, [0; 8]), None);
    // Without a pairing, the encryption is not the security manager's.
    assert_eq!(responder.encryption_changed(true, at(START + 75)), None);
    assert_eq!(responder.encryption_changed(false, at(START + 75)), None);
}

#[test]
fn the_central_s_keys_must_come_encrypted_and_in_order() {
    let info = pdu::<17>(IDENTITY_INFORMATION, &CENTRAL_IRK);
    let mut address = [IDENTITY_ADDRESS_INFORMATION, 0x00, 0, 0, 0, 0, 0, 0];
    address[2..].copy_from_slice(&CENTRAL_IDENTITY);
    let attempts: [(&[&[u8]], bool, u8); 4] = [
        // Not encrypted.
        (&[&info], false, 0x08),
        // The address before the key, or twice the key.
        (&[&address], true, 0x08),
        (&[&info, &info], true, 0x08),
        // A reserved address type.
        (&[&info, &[IDENTITY_ADDRESS_INFORMATION, 0x02, 1, 2, 3, 4, 5, 6]], true, 0x0A),
    ];
    for (pdus, encrypted, reason) in attempts {
        let (mut responder, mut device, _) = pair_up_to_encryption(BOTH_WAYS);
        assert!(responder.ltk_request(0, [0; 8]).is_some());
        assert_eq!(responder.encryption_changed(true, at(START + 75)), None);
        let (last, first) = assert_some!(pdus.split_last());
        for pdu in first {
            assert_eq!(responder.receive(&mut device, pdu, encrypted, at(0)), None);
        }
        let outcome = responder.receive(&mut device, last, encrypted, at(0));
        assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason(reason) }));
    }
    // Keys the central did not offer.
    let (mut responder, mut device, _) = pair_up_to_encryption(Variant { central_id: false, ..BOTH_WAYS });
    let outcome = responder.receive(&mut device, &info, true, at(0));
    assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::UNSPECIFIED }));
}

#[test]
fn only_the_encryption_with_the_pairing_s_key_completes_it() {
    let info = pdu::<17>(IDENTITY_INFORMATION, &CENTRAL_IRK);
    let mut address = [IDENTITY_ADDRESS_INFORMATION, 0x00, 0, 0, 0, 0, 0, 0];
    address[2..].copy_from_slice(&CENTRAL_IDENTITY);
    for ending in 0_u8..3 {
        // The link is encrypted with another key, the bond's, whose request
        // came before our DHKey check: the pairing waits for its own key.
        let (mut responder, mut device, central) = pair_up_to_encryption(BOTH_WAYS);
        assert_eq!(responder.encryption_changed(true, at(START + 75)), None);
        assert!(!responder.has_output(), "none of our identity keys");
        assert!(responder.is_pairing());
        match ending {
            0 => {
                // The central's keys on that link fail the pairing.
                let outcome = responder.receive(&mut device, &info, true, at(START + 80));
                assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::UNSPECIFIED }));
            },
            1 => {
                // Without them the timer ends the pairing.
                assert_eq!(responder.deadline(), Some(at(START + 30_070)));
                assert_eq!(responder.on_time(at(START + 30_070)), Some(Outcome::TimedOut));
            },
            _ => {
                // A refresh with the pairing's key afterwards completes it.
                assert_eq!(responder.ltk_request(0, [0; 8]), Some(reversed(&central.ltk)));
                assert_eq!(responder.encryption_changed(true, at(START + 75)), None);
                out(&mut responder, at(START + 80));
                out(&mut responder, at(START + 80));
                assert_eq!(responder.receive(&mut device, &info, true, at(START + 90)), None);
                let outcome = responder.receive(&mut device, &address, true, at(START + 90));
                assert!(matches!(outcome, Some(Outcome::Bonded(_))));
            },
        }
    }
}

#[test]
fn the_central_s_keys_may_overtake_the_encryption_event() {
    let (mut responder, mut device, central) = pair_up_to_encryption(BOTH_WAYS);
    let mut address = [IDENTITY_ADDRESS_INFORMATION, 0x00, 0, 0, 0, 0, 0, 0];
    address[2..].copy_from_slice(&CENTRAL_IDENTITY);
    assert!(responder.ltk_request(0, [0; 8]).is_some());
    assert_eq!(responder.receive(&mut device, &pdu::<17>(IDENTITY_INFORMATION, &CENTRAL_IRK), true, at(0)), None);
    assert_eq!(responder.receive(&mut device, &address, true, at(0)), None);
    // The bond waits for the encryption and our own keys.
    assert_eq!(responder.encryption_changed(true, at(START + 75)), None);
    out(&mut responder, at(0));
    let Some(Outcome::Bonded(bond)) = ({
        let value = out(&mut responder, at(0)).1;
        assert!(matches!(value, Some(Outcome::Bonded(_))), "no bond");
        value
    }) else {
        return;
    };
    assert_eq!(bond.ltk, reversed(&central.ltk));
    assert_eq!(assert_some!(bond.identity).address.peer(), Peer::new(CENTRAL_IDENTITY, false));
}

/// Pairs up to the encryption and sends our identity keys: the pairing
/// waits for the central's.
fn encrypted_with_our_keys_sent() -> (Responder, Device) {
    let (mut responder, device, _) = pair_up_to_encryption(BOTH_WAYS);
    assert!(responder.ltk_request(0, [0; 8]).is_some());
    assert_eq!(responder.encryption_changed(true, at(START + 75)), None);
    assert_eq!(out(&mut responder, at(START + 80)).1, None);
    assert_eq!(out(&mut responder, at(START + 80)).1, None);
    (responder, device)
}

#[test]
fn an_identity_address_that_is_not_static_is_dropped_with_its_key() {
    for (kind, top) in [(0x01, 0x40), (0x01, 0x00), (0x01, 0x80)] {
        let (mut responder, mut device) = encrypted_with_our_keys_sent();
        responder.receive(&mut device, &pdu::<17>(IDENTITY_INFORMATION, &CENTRAL_IRK), true, at(0));
        let address = [IDENTITY_ADDRESS_INFORMATION, kind, 1, 2, 3, 4, 5, top];
        let Some(Outcome::Bonded(bond)) = ({
            let value = responder.receive(&mut device, &address, true, at(0));
            assert!(matches!(value, Some(Outcome::Bonded(_))), "no bond");
            value
        }) else {
            return;
        };
        assert!(bond.identity.is_none());
        assert_eq!(responder.peer_irk, [0; 16]);
    }
    // A static random identity is kept.
    let (mut responder, mut device) = encrypted_with_our_keys_sent();
    responder.receive(&mut device, &pdu::<17>(IDENTITY_INFORMATION, &CENTRAL_IRK), true, at(0));
    let address = [IDENTITY_ADDRESS_INFORMATION, 0x01, 1, 2, 3, 4, 5, 0xC0];
    let Some(Outcome::Bonded(bond)) = ({
        let value = responder.receive(&mut device, &address, true, at(0));
        assert!(matches!(value, Some(Outcome::Bonded(_))), "no bond");
        value
    }) else {
        return;
    };
    assert_eq!(assert_some!(bond.identity).address.peer(), Peer::new([1, 2, 3, 4, 5, 0xC0], true));
}

#[test]
fn a_failure_waits_for_the_public_key_being_sent() {
    let (mut responder, mut device, central) = pairing_at(0);
    responder.receive(&mut device, &central.public_key(), false, at(0));
    // The first fragment of our public key went out.
    let public_key = assert_some!(responder.next_pdu());
    let outcome = responder.receive(&mut device, &[0xFF], false, at(0));
    assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::COMMAND_NOT_SUPPORTED }));
    // The rest of it comes from the same PDU, then the Pairing Failed, but
    // not the confirm value.
    assert_eq!(responder.next_pdu(), Some(public_key));
    assert_eq!(responder.pdu_sent(at(0)), None);
    assert_eq!(out(&mut responder, at(0)).0.bytes(), &[PAIRING_FAILED, 0x07]);
    assert!(!responder.has_output());
    // No Diffie-Hellman job for the failed pairing; its key pair, whose
    // public key went out, is dropped, and the slot is refilled.
    assert!(!responder.has_key_pair());
    assert!(matches!(responder.slot, Slot::Empty));
    assert_eq!(responder.job, None);
    assert!(responder.take_job().is_some_and(|job| job.is_key_pair()));
}

#[test]
fn a_new_link_forgets_the_pairing_but_not_the_key_pair() {
    let (mut responder, mut device, central) = pairing_at(0);
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
    assert!(!responder.is_pairing());
    assert!(!responder.has_output());
    assert_eq!(responder.deadline(), None);
    assert!(responder.has_key_pair());
    // The public key of the old pairing is out of turn on the new link.
    let outcome = responder.receive(&mut device, &central.public_key(), false, at(0));
    assert_eq!(outcome, None);
    assert_eq!(out(&mut responder, at(0)).0.bytes(), &[PAIRING_FAILED, 0x08]);
    responder.disconnected(at(0));
    assert!(!responder.has_output());
}

#[test]
fn a_key_pair_is_made_once() {
    let mut responder = Responder::new();
    responder.prepare_key_pair();
    responder.prepare_key_pair();
    let job = assert_some!(responder.take_job());
    assert!(job.is_key_pair());
    // Not again while it runs, nor once it is there.
    responder.prepare_key_pair();
    assert!(!responder.has_job());
    let calls = Cell::new(0_i32);
    let mut result = job.run(&mut Device(17), || calls.set(calls.get() + 1_i32));
    assert_eq!(calls.get(), 1_i32);
    assert_eq!(responder.job_done(&mut Device(17), result, at(START)), None);
    responder.prepare_key_pair();
    assert!(!responder.has_job());
    // A second key pair is dropped.
    result = Job { kind: JobKind::KeyPair }.run(&mut Device(19), || ());
    let first = ready_key(&mut responder);
    assert_eq!(responder.job_done(&mut Device(19), result, at(START)), None);
    assert_eq!(ready_key(&mut responder), first);
}

#[test]
fn nothing_is_computed_until_a_pairing_needs_it() {
    // Reconnection mode, our identity set: no job, before and after a link.
    let mut responder = Responder::new();
    responder.set_identity(OUR_IRK, OUR_ADDRESS);
    responder.set_pairable(false);
    assert!(!responder.has_job());
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
    responder.disconnected(at(0));
    assert!(!responder.has_job());
    assert!(responder.take_job().is_none());
    // Pairing mode alone computes nothing either, until the advertising
    // call asks for the key pair.
    responder.set_pairable(true);
    assert!(!responder.has_job());
    responder.prepare_key_pair();
    assert!(responder.take_job().is_some_and(|job| job.is_key_pair()));
}

#[test]
fn a_bond_leaves_the_slot_empty_and_the_next_pairing_gets_a_new_key_pair() {
    let (mut responder, mut device, _, _) = assert_some!(pair(BOTH_WAYS));
    let first = responder.own_key;
    // No refill after the bond, while the link is in use.
    assert!(!responder.is_pairing());
    assert!(matches!(responder.slot, Slot::Empty));
    assert!(!responder.has_job());
    // The next pairing, on a new link, asks for its own key pair, and shows
    // that one.
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
    let mut central = Central::new(linux_request(true, true), local_rpa());
    assert_eq!(responder.receive(&mut device, &central.request, false, at(0)), Some(Outcome::Started));
    out(&mut responder, at(0));
    assert_eq!(responder.receive(&mut device, &central.public_key(), false, at(0)), None);
    assert!(responder.take_job().is_some_and(|job| job.is_key_pair()));
    let result = Job { kind: JobKind::KeyPair }.run(&mut Device(29), || ());
    assert_eq!(responder.job_done(&mut device, result, at(START)), None);
    let (public_key, _) = out(&mut responder, at(0));
    assert_ne!(responder.own_key, first);
    assert_eq!(public_key.bytes(), &pdu::<65>(PAIRING_PUBLIC_KEY, &flip_coordinates(&responder.own_key)));
    central.take_public_key(public_key.bytes());
    // It is the pairing's now: not ready for another.
    assert!(!responder.has_key_pair());
    assert!(matches!(responder.slot, Slot::Used(_)));
}

#[test]
fn a_pairing_that_ends_before_our_public_key_keeps_the_key_pair() {
    // Failed by either side, timed out or the link gone, after the request.
    for end in 0_i32..4_i32 {
        let (mut responder, mut device, central) = pairing_at(0);
        let kept = ready_key(&mut responder);
        match end {
            0_i32 => assert!(responder.receive(&mut device, &[PAIRING_FAILED, 0x08], false, at(0)).is_some()),
            1_i32 => assert!(responder.receive(&mut device, &[0xFF], false, at(0)).is_some()),
            2_i32 => assert_eq!(responder.on_time(at(40_000)), Some(Outcome::TimedOut)),
            _ => responder.disconnected(at(0)),
        }
        assert!(!responder.is_pairing(), "end {end}");
        assert_eq!(ready_key(&mut responder), kept, "end {end}");
        assert!(!responder.has_job(), "end {end}");
        // The next pairing shows it, without a job, after the waiting
        // interval of Repeated Attempts.
        responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
        assert_eq!(responder.receive(&mut device, &central.request, false, at(60_000)), Some(Outcome::Started));
        out(&mut responder, at(0));
        responder.receive(&mut device, &central.public_key(), false, at(0));
        let shown = out(&mut responder, at(0)).0;
        assert_eq!(shown.bytes(), &pdu::<65>(PAIRING_PUBLIC_KEY, &flip_coordinates(&kept)), "end {end}");
        out(&mut responder, at(0));
        // Only the Diffie-Hellman job, once our confirm value is queued.
        assert_eq!(responder.job, Some(Task::DhKey), "end {end}");
    }
}

#[test]
fn a_key_pair_whose_public_key_went_out_serves_no_other_pairing() {
    // However the pairing ends after our public key was queued: failed by
    // either side, timed out, or the link gone; with the Diffie-Hellman job
    // still waiting (step 0, the key just queued) or already run.
    for step in 0..=3 {
        for end in 0_i32..4_i32 {
            let (mut responder, mut device, central) = pairing_at(step);
            if step == 0 {
                responder.receive(&mut device, &central.public_key(), false, at(0));
                out(&mut responder, at(0));
                out(&mut responder, at(0));
                // The Diffie-Hellman job waits; the key pair is the pairing's.
                assert_eq!(responder.job, Some(Task::DhKey));
                assert!(matches!(responder.slot, Slot::Used(_)));
            }
            let shown = responder.own_key;
            match end {
                0_i32 => assert!(responder.receive(&mut device, &[PAIRING_FAILED, 0x08], false, at(0)).is_some()),
                1_i32 => assert!(responder.receive(&mut device, &[0xFF], false, at(0)).is_some()),
                2_i32 => assert_eq!(responder.on_time(at(40_000)), Some(Outcome::TimedOut)),
                _ => responder.disconnected(at(0)),
            }
            assert!(!responder.is_pairing(), "step {step}, end {end}");
            assert!(matches!(responder.slot, Slot::Empty), "step {step}, end {end}");
            assert_eq!(responder.job, None, "no Diffie-Hellman job for the ended pairing");
            // The refill makes a new one, only while pairable.
            responder.set_pairable(false);
            assert!(!responder.has_job(), "step {step}, end {end}");
            responder.set_pairable(true);
            let job = assert_some!(responder.take_job());
            assert!(job.is_key_pair(), "step {step}, end {end}");
            let result = job.run(&mut device.clone(), || ());
            assert_eq!(responder.job_done(&mut device, result, at(START)), None);
            assert!(responder.has_key_pair());
            assert_ne!(ready_key(&mut responder), shown, "step {step}, end {end}");
        }
    }
}

#[test]
fn the_refill_waits_for_the_end_of_the_pairing() {
    // The Diffie-Hellman job took the key pair: the slot is empty, but the
    // pairing runs.
    let (mut responder, mut device, central) = pairing_at(1);
    assert!(matches!(responder.slot, Slot::Empty));
    assert!(!responder.has_job());
    assert!(responder.take_job().is_none());
    responder.receive(&mut device, &central.random(), false, at(0));
    out(&mut responder, at(0));
    assert!(!responder.has_job());
    // The pairing times out: now the slot is refilled.
    assert_eq!(responder.on_time(at(40_000)), Some(Outcome::TimedOut));
    assert!(responder.take_job().is_some_and(|job| job.is_key_pair()));
}

#[test]
fn a_pairing_that_starts_during_the_refill_waits_for_it() {
    // A pairing failed after our public key went out.
    let (mut responder, mut device, _) = pairing_at(1);
    assert!(responder.receive(&mut device, &[PAIRING_FAILED, 0x08], false, at(0)).is_some());
    let mut central = Central::new(linux_request(true, true), local_rpa());
    // The refill runs when the central's next Pairing Request arrives: no
    // second key pair is asked for.
    let refill = assert_some!(responder.take_job());
    assert!(refill.is_key_pair());
    assert_eq!(responder.receive(&mut device, &central.request, false, at(60_000)), Some(Outcome::Started));
    assert_eq!(responder.job, None);
    out(&mut responder, at(0));
    // The central's key waits for it.
    assert_eq!(responder.receive(&mut device, &central.public_key(), false, at(0)), None);
    assert!(!responder.has_output());
    assert!(!responder.has_job());
    let result = refill.run(&mut device.clone(), || ());
    assert_eq!(responder.job_done(&mut device, result, at(START)), None);
    let (public_key, _) = out(&mut responder, at(0));
    central.take_public_key(public_key.bytes());
    central.take_confirm(out(&mut responder, at(0)).0.bytes());
    // Then the Diffie-Hellman job, and no refill while the pairing runs.
    let job = assert_some!(responder.take_job());
    assert!(!job.is_key_pair());
    assert!(!responder.has_job());
}

#[test]
fn the_diffie_hellman_job_calls_the_hook_once_and_drops_the_key_pair() {
    let (mut responder, mut device, central) = pairing_at(0);
    responder.receive(&mut device, &central.public_key(), false, at(0));
    out(&mut responder, at(0));
    out(&mut responder, at(0));
    let job = assert_some!(responder.take_job());
    assert!(!job.is_key_pair());
    assert!(!responder.has_key_pair());
    let calls = Cell::new(0_i32);
    let result = job.run(&mut device.clone(), || calls.set(calls.get() + 1_i32));
    assert_eq!(calls.get(), 1_i32);
    assert_eq!(responder.job_done(&mut device, result, at(START)), None);
    assert_eq!(responder.dh, Dh::Ready);
}

#[test]
fn just_works_never_replaces_the_keys_of_a_bond_on_its_link() {
    let (mut responder, mut device, central, _) = assert_some!(pair(BOTH_WAYS));
    responder.set_pairable(false);
    let mut outcome = responder.receive(&mut device, &central.request, true, at(0));
    assert_eq!(outcome, Some(Outcome::Refused(Reason::PAIRING_NOT_SUPPORTED)));
    out(&mut responder, at(0));
    // Pairable, the link's keys refuse a Just Works pairing.
    responder.set_pairable(true);
    outcome = responder.receive(&mut device, &central.request, true, at(0));
    assert_eq!(outcome, Some(Outcome::Refused(Reason::AUTHENTICATION_REQUIREMENTS)));
    assert_eq!(out(&mut responder, at(0)).0.bytes(), &[PAIRING_FAILED, 0x03]);
    assert!(!responder.is_pairing());
    assert!(!responder.has_job());
    // A new link has no keys: its pairing goes on, with a new key pair.
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
    assert_eq!(responder.receive(&mut device, &central.request, false, at(0)), Some(Outcome::Started));
    assert!(assert_some!(responder.take_job()).is_key_pair());
}

#[test]
fn reasons_carry_their_codes() {
    assert_eq!(Reason::from_code(0x0B), Reason::DHKEY_CHECK_FAILED);
    assert_eq!(Reason::REPEATED_ATTEMPTS.code(), 0x09);
    assert_eq!(Reason::AUTHENTICATION_REQUIREMENTS.code(), 0x03);
}

#[test]
fn debug_output_leaves_the_keys_out() {
    let bond = Bonded {
        #[cfg(feature = "passkey")]
        authenticated: true,
        identity: Some(Identity { address: IdentityAddress::valid(Peer::new([1; 6], false)), irk: [0xEE; 16] }),
        ltk: [0xDD; 16],
    };
    let written = std::format!("{:?}", Outcome::Bonded(bond));
    assert!(written.contains("address"), "{written}");
    assert!(!written.contains("221") && !written.contains("238"), "{written}");
}

/// A keyboard's security manager, after the Pairing Request of a central
/// with IO capability `io` and its public key: our public key is queued and
/// sent, the key pair made before.
#[cfg(feature = "passkey")]
fn passkey_pairing(io: u8) -> (Responder, Device, Central) {
    let local = local_rpa();
    let mut responder = Responder::with_security(KEYBOARD);
    responder.set_identity(OUR_IRK, OUR_ADDRESS);
    responder.set_pairable(true);
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local));
    let mut device = Device(0x5555_AAAA_0F0F_F0F0);
    responder.prepare_key_pair();
    run_jobs(&mut responder, &mut device);
    let mut central = Central::new(request_with_io(io), local);
    assert_eq!(responder.receive(&mut device, &central.request, false, at(START)), Some(Outcome::Started));
    // A keyboard: IO capability 0x02, `AuthReq` with MITM.
    assert_eq!(out(&mut responder, at(START)).0.bytes(), &[0x02, 0x02, 0x00, 0x0D, 0x10, 0x02, 0x02]);
    // Our public key alone, and the passkey is asked for.
    let outcome = responder.receive(&mut device, &central.public_key(), false, at(START + 10));
    assert_eq!(outcome, Some(Outcome::PasskeyRequested));
    assert!(responder.awaits_passkey());
    let (public_key, _) = out(&mut responder, at(START + 20));
    central.take_public_key(public_key.bytes());
    assert!(!responder.has_output());
    // The Diffie-Hellman job starts at once, while the user types.
    assert!(responder.has_job());
    (responder, device, central)
}

/// Runs the rounds `from..20` of Passkey Entry with the central's
/// `central_key` and returns the outcome of the round that failed, if one
/// did, with its number.
#[cfg(feature = "passkey")]
fn rounds(
    responder: &mut Responder,
    device: &mut Device,
    central: &mut Central,
    from: u8,
    central_key: u32,
) -> Option<(u8, Option<Outcome>)> {
    for round in from..20 {
        if round > from {
            assert_eq!(responder.receive(device, &central.round_confirm(round, central_key), false, at(START)), None);
        }
        let (confirm, _) = out(responder, at(START));
        central.take_confirm(confirm.bytes());
        let outcome = responder.receive(device, &central.random(), false, at(START));
        if outcome.is_some() {
            return Some((round, outcome));
        }
        let (random, _) = out(responder, at(START));
        central.take_round_random(random.bytes(), round, central_key);
        assert!(!responder.has_output());
    }
    None
}

/// Pairs with Passkey Entry and `passkey` to the end, the central's
/// `DHKey` check, ours and the bond included, and returns the bond, `None`
/// if there is none, which fails the assertion before.
#[cfg(feature = "passkey")]
fn pair_with_passkey(io: u8, passkey: u32, passkey_first: bool) -> Option<Bonded> {
    let (mut responder, mut device, plain) = passkey_pairing(io);
    let mut central = plain.with_passkey(passkey);
    run_jobs(&mut responder, &mut device);
    if passkey_first {
        assert_eq!(responder.passkey(&mut device, Some(passkey), at(START + 30)), Ok(None));
        assert!(!responder.has_output(), "Cb1 waits for Ca1");
        assert_eq!(responder.receive(&mut device, &central.round_confirm(0, passkey), false, at(START + 40)), None);
    } else {
        // The central's first confirm value before the user typed.
        assert_eq!(responder.receive(&mut device, &central.round_confirm(0, passkey), false, at(START + 30)), None);
        assert!(!responder.has_output());
        assert!(responder.awaits_passkey());
        assert_eq!(responder.passkey(&mut device, Some(passkey), at(START + 40)), Ok(None));
    }
    assert!(!responder.awaits_passkey());
    assert_eq!(rounds(&mut responder, &mut device, &mut central, 0, passkey), None);
    // The checks of f6 with R the passkey and both IO capabilities.
    let check = central.check();
    assert_eq!(responder.receive(&mut device, &check, false, at(START + 50)), None);
    let (our_check, _) = out(&mut responder, at(START + 60));
    assert_eq!(our_check.bytes(), &central.expected_check());
    assert_eq!(responder.ltk_request(0, [0; 8]), Some(reversed(&central.ltk)));
    assert!(responder.is_authenticating());
    assert_eq!(responder.encryption_changed(true, at(START + 75)), None);
    out(&mut responder, at(START + 70));
    out(&mut responder, at(START + 70));
    responder.receive(&mut device, &pdu::<17>(IDENTITY_INFORMATION, &CENTRAL_IRK), true, at(START + 80));
    let mut address = [IDENTITY_ADDRESS_INFORMATION, 0x00, 0, 0, 0, 0, 0, 0];
    address[2..].copy_from_slice(&CENTRAL_IDENTITY);
    let Some(Outcome::Bonded(bond)) = ({
        let value = responder.receive(&mut device, &address, true, at(START + 80));
        assert!(matches!(value, Some(Outcome::Bonded(_))), "no bond");
        value
    }) else {
        return None;
    };
    assert_eq!(bond.ltk, reversed(&central.ltk));
    assert!(!responder.is_authenticating());
    // No digit of the passkey stays.
    assert_eq!(responder.passkey, super::NO_PASSKEY);
    Some(bond)
}

#[cfg(feature = "passkey")]
#[test]
fn passkey_entry_pairs_in_twenty_rounds_and_bonds_authenticated() {
    // KeyboardDisplay (Linux), DisplayOnly, DisplayYesNo and KeyboardOnly
    // centrals; the passkey before and after the first confirm value; the
    // smallest, largest and an ordinary passkey.
    for (io, passkey, first) in
        [(0x04, 123_456, false), (0x04, 123_456, true), (0x00, 0, false), (0x01, 999_999, true), (0x02, 654_321, false)]
    {
        let bond = assert_some!(pair_with_passkey(io, passkey, first));
        assert!(bond.authenticated, "io {io}, passkey {passkey}");
    }
}

#[cfg(feature = "passkey")]
#[test]
fn a_wrong_passkey_fails_with_confirm_value_failed_in_the_round_of_its_bit() {
    for bit in [0_u8, 7, 19] {
        let passkey = 123_456;
        let wrong = passkey ^ 1_u32.unbounded_shl(u32::from(bit));
        let (mut responder, mut device, mut central) = passkey_pairing(0x04);
        run_jobs(&mut responder, &mut device);
        assert_eq!(responder.passkey(&mut device, Some(passkey), at(START + 30)), Ok(None));
        responder.receive(&mut device, &central.round_confirm(0, wrong), false, at(START + 30));
        let failed = rounds(&mut responder, &mut device, &mut central, 0, wrong);
        assert_eq!(
            failed,
            Some((bit, Some(Outcome::Failed { by_central: false, reason: Reason::CONFIRM_VALUE_FAILED }))),
            "bit {bit}"
        );
        assert_eq!(out(&mut responder, at(START)).0.bytes(), &[PAIRING_FAILED, 0x04]);
        assert!(!responder.is_pairing());
        assert!(!responder.has_output());
        assert_eq!(responder.ltk_request(0, [0; 8]), None);
        assert_eq!(responder.passkey, super::NO_PASSKEY);
    }
}

#[cfg(feature = "passkey")]
#[test]
fn no_passkey_fails_with_passkey_entry_failed() {
    for early in [false, true] {
        let (mut responder, mut device, mut central) = passkey_pairing(0x04);
        if early {
            responder.receive(&mut device, &central.round_confirm(0, 1), false, at(START + 30));
        }
        let outcome = responder.passkey(&mut device, None, at(START + 40));
        assert_eq!(outcome, Ok(Some(Outcome::Failed { by_central: false, reason: Reason::PASSKEY_ENTRY_FAILED })));
        assert_eq!(out(&mut responder, at(START + 40)).0.bytes(), &[PAIRING_FAILED, 0x01]);
        assert!(!responder.is_pairing());
        assert_eq!(responder.passkey(&mut device, Some(1), at(START + 50)), Err(PasskeyError::NotWaiting));
    }
}

#[cfg(feature = "passkey")]
#[test]
fn a_passkey_is_taken_once_with_six_digits_and_only_when_asked_for() {
    let (mut responder, mut device, _) = passkey_pairing(0x04);
    assert_eq!(responder.passkey(&mut device, Some(1_000_000), at(START)), Err(PasskeyError::Invalid));
    assert!(responder.awaits_passkey());
    assert_eq!(responder.passkey(&mut device, Some(999_999), at(START)), Ok(None));
    assert_eq!(responder.passkey(&mut device, Some(1), at(START)), Err(PasskeyError::NotWaiting));
    // Not without a pairing, nor in Just Works.
    let mut idle = Responder::with_security(KEYBOARD);
    assert_eq!(idle.passkey(&mut device, Some(1), at(START)), Err(PasskeyError::NotWaiting));
    let (mut just_works, mut just_works_device, _) = pairing_at(1);
    assert_eq!(just_works.passkey(&mut just_works_device, Some(1), at(START)), Err(PasskeyError::NotWaiting));
    assert!(!just_works.is_authenticating());
}

#[cfg(feature = "passkey")]
#[test]
fn a_central_without_input_or_output_is_refused_or_pairs_just_works() {
    // Refused when protection against a man in the middle is required.
    let mut responder = Responder::with_security(KEYBOARD);
    responder.set_pairable(true);
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
    let (outcome, answer) = refused(&mut responder, &pdu::<7>(PAIRING_REQUEST, &request_with_io(0x03)));
    assert_eq!(outcome, Some(Outcome::Refused(Reason::AUTHENTICATION_REQUIREMENTS)));
    assert_eq!(answer.bytes(), &[PAIRING_FAILED, 0x03]);
    assert!(!responder.has_job());

    // Just Works otherwise, with our keyboard's IOcap in Eb, unauthenticated.
    let local = local_rpa();
    responder = Responder::with_security(Security::new(IoCapability::KeyboardOnly, false));
    responder.set_identity(OUR_IRK, OUR_ADDRESS);
    responder.set_pairable(true);
    responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local));
    let mut device = Device(21);
    let mut central = Central::new(request_with_io(0x03), local);
    central.io_cap_b = [0x0D, 0x00, 0x02];
    responder.prepare_key_pair();
    run_jobs(&mut responder, &mut device);
    responder.receive(&mut device, &central.request, false, at(0));
    assert_eq!(out(&mut responder, at(0)).0.bytes(), &[0x02, 0x02, 0x00, 0x0D, 0x10, 0x02, 0x02]);
    assert_eq!(responder.receive(&mut device, &central.public_key(), false, at(0)), None);
    central.take_public_key(out(&mut responder, at(0)).0.bytes());
    central.take_confirm(out(&mut responder, at(0)).0.bytes());
    run_jobs(&mut responder, &mut device);
    responder.receive(&mut device, &central.random(), false, at(0));
    central.take_random(out(&mut responder, at(0)).0.bytes());
    responder.receive(&mut device, &central.check(), false, at(0));
    assert_eq!(out(&mut responder, at(0)).0.bytes(), &central.expected_check());
    assert!(!responder.is_authenticating());
    assert!(responder.ltk_request(0, [0; 8]).is_some());
    responder.encryption_changed(true, at(START + 75));
    out(&mut responder, at(0));
    out(&mut responder, at(0));
    responder.receive(&mut device, &pdu::<17>(IDENTITY_INFORMATION, &CENTRAL_IRK), true, at(0));
    let mut address = [IDENTITY_ADDRESS_INFORMATION, 0x00, 0, 0, 0, 0, 0, 0];
    address[2..].copy_from_slice(&CENTRAL_IDENTITY);
    let Some(Outcome::Bonded(bond)) = ({
        let value = responder.receive(&mut device, &address, true, at(0));
        assert!(matches!(value, Some(Outcome::Bonded(_))), "no bond");
        value
    }) else {
        return;
    };
    assert!(!bond.authenticated);
    // Its keys refuse another Just Works pairing on the link, and give way
    // to Passkey Entry.
    let again = responder.receive(&mut device, &central.request, true, at(1));
    assert_eq!(again, Some(Outcome::Refused(Reason::AUTHENTICATION_REQUIREMENTS)));
    assert_eq!(out(&mut responder, at(1)).0.bytes(), &[PAIRING_FAILED, 0x03]);
    let display = Central::new(request_with_io(0x04), local);
    assert_eq!(responder.receive(&mut device, &display.request, true, at(2)), Some(Outcome::Started));
}

#[cfg(feature = "passkey")]
#[test]
fn the_timer_runs_while_the_user_types() {
    // Our public key went out at START + 20: the user has 30 s from it, on
    // a link already encrypted too, where no security deadline runs.
    let (mut responder, mut device, mut central) = passkey_pairing(0x02);
    assert_eq!(responder.deadline(), Some(at(START + 30_020)));
    // The central's first confirm value is received, not queued: the timer
    // goes on.
    responder.receive(&mut device, &central.round_confirm(0, 42), false, at(START + 10_000));
    assert_eq!(responder.deadline(), Some(at(START + 30_020)));
    assert_eq!(responder.on_time(at(START + 30_019)), None);
    assert_eq!(responder.on_time(at(START + 30_020)), Some(Outcome::TimedOut));
    assert!(!responder.is_pairing());
    assert_eq!(responder.passkey(&mut device, Some(42), at(START + 30_021)), Err(PasskeyError::NotWaiting));

    // Nor does the passkey restart it; our confirm value queued does, as
    // each PDU queued does.
    (responder, device, central) = passkey_pairing(0x04);
    assert_eq!(responder.passkey(&mut device, Some(42), at(START + 5_000)), Ok(None));
    assert_eq!(responder.deadline(), Some(at(START + 30_020)));
    responder.receive(&mut device, &central.round_confirm(0, 42), false, at(START + 6_000));
    out(&mut responder, at(START + 7_000));
    assert_eq!(responder.deadline(), Some(at(START + 37_000)));
}

#[cfg(feature = "passkey")]
#[test]
fn passkey_entry_pdus_out_of_turn_fail_the_pairing() {
    // A confirm value of the next round before our nonce went out.
    let (mut responder, mut device, mut central) = passkey_pairing(0x04);
    run_jobs(&mut responder, &mut device);
    assert_ok!(responder.passkey(&mut device, Some(5), at(START)));
    responder.receive(&mut device, &central.round_confirm(0, 5), false, at(START));
    central.take_confirm(out(&mut responder, at(START)).0.bytes());
    assert_eq!(responder.receive(&mut device, &central.random(), false, at(START)), None);
    let mut outcome = responder.receive(&mut device, &central.round_confirm(1, 5), false, at(START));
    assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::UNSPECIFIED }));
    // The Pairing Failed replaces our nonce, which was still queued.
    assert_eq!(out(&mut responder, at(START)).0.bytes(), &[PAIRING_FAILED, 0x08]);
    assert!(!responder.has_output());

    // A nonce before our confirm value, and a `DHKey` check in the rounds.
    (responder, device, central) = passkey_pairing(0x04);
    outcome = responder.receive(&mut device, &central.random(), false, at(START));
    assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::UNSPECIFIED }));
    (responder, device, _) = passkey_pairing(0x04);
    outcome = responder.receive(&mut device, &pdu::<17>(PAIRING_DHKEY_CHECK, &[0; 16]), false, at(START));
    assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::UNSPECIFIED }));
    // A confirm value of the wrong length.
    (responder, device, _) = passkey_pairing(0x04);
    outcome = responder.receive(&mut device, &[PAIRING_CONFIRM; 16], false, at(START));
    assert_eq!(outcome, Some(Outcome::Failed { by_central: false, reason: Reason::INVALID_PARAMETERS }));
}

#[cfg(feature = "passkey")]
#[test]
fn keypress_notifications_of_the_central_are_ignored_during_passkey_entry() {
    let (mut responder, mut device, mut central) = passkey_pairing(0x02);
    for kind in 0..=4 {
        assert_eq!(responder.receive(&mut device, &[KEYPRESS_NOTIFICATION, kind], false, at(START)), None);
    }
    assert!(!responder.has_output());
    assert!(responder.awaits_passkey());
    responder.receive(&mut device, &central.round_confirm(0, 7), false, at(START));
    assert_eq!(responder.receive(&mut device, &[KEYPRESS_NOTIFICATION, 4], false, at(START)), None);
    assert!(responder.awaits_passkey());
}

#[cfg(feature = "passkey")]
#[test]
fn a_just_works_responder_with_the_feature_answers_as_without_it() {
    // The default security: the response and checks of Just Works.
    let (.., bond) = assert_some!(pair(BOTH_WAYS));
    assert!(!bond.authenticated);
}

/// The attempts a central gets in `minutes`, trying once a second with the
/// first of `pool` addresses whose request is taken, and a new address when
/// none is.
fn attempts_in(minutes: u64, pool: u8) -> u64 {
    let mut attempts = Attempts::new();
    let mut taken = 0_u64;
    let mut fresh = 0_u64;
    for second in 0..minutes.strict_mul(60) {
        let now = at(second.strict_mul(1_000));
        let known = (0..pool).map(|n| Peer::new([n, 0, 0, 0, 0, 0x40], true)).find(|&peer| attempts.admits(peer, now));
        let peer = known.unwrap_or_else(|| {
            fresh = fresh.strict_add(1);
            let octets = fresh.to_le_bytes();
            Peer::new([octets[0], octets[1], octets[2], 1, 0, 0x40], true)
        });
        if attempts.admits(peer, now) {
            attempts.failed(peer, now);
            taken = taken.strict_add(1);
        }
    }
    taken
}

/// However a central picks its addresses, the attempts it gets stay bounded
/// by the intervals: about one a minute from new addresses, and about one a
/// minute more for each entry of the table it fills.
#[test]
fn the_attempts_of_a_central_that_changes_its_address_stay_bounded() {
    // New addresses only: six in the first minute, then one a minute.
    assert_eq!(attempts_in(1, 0), 6);
    assert!(attempts_in(60, 0) <= 66, "{}", attempts_in(60, 0));
    // Addresses kept in the table too: one a minute for each entry more.
    let entries = u64::try_from(OFFENDERS).unwrap_or(u64::MAX);
    for pool in [1, 4, 16] {
        let hour = attempts_in(60, pool);
        let bound = entries.min(u64::from(pool)).strict_add(1).strict_mul(60).strict_add(entries.strict_mul(6));
        assert!(hour <= bound, "pool {pool}: {hour} > {bound}");
    }
}

/// A full table gives the entry whose interval ended first to the next
/// central that fails; the central it held waits for the interval of the
/// centrals not in the table from then on.
#[test]
fn a_full_table_gives_up_the_entry_whose_interval_ends_first() {
    let mut attempts = Attempts::new();
    let peer = |n| Peer::new([n, 0, 0, 0, 0, 0x40], true);
    // 16 s from 0 s, 8 s from 1 s, 16 s from 2 s and from 3 s.
    for (n, failures) in [(1_u8, 4_u8), (2, 3), (3, 3), (4, 2)] {
        for _ in 0..failures {
            attempts.failed(peer(n), at(u64::from(n).strict_sub(1).strict_mul(1_000)));
        }
    }
    assert!(attempts.admits(peer(2), at(9_000)));
    // A fifth central takes the entry of the second, whose interval ends
    // first, and waits as the others do: 16 s, their fifth failure.
    attempts.failed(peer(5), at(4_000));
    for (n, until) in [(1_u8, 16_000_u64), (2, 20_000), (3, 18_000), (4, 19_000), (5, 20_000)] {
        assert!(!attempts.admits(peer(n), at(until.strict_sub(1))), "central {n}");
        assert!(attempts.admits(peer(n), at(until)), "central {n}");
    }
}

/// The waiting intervals of Repeated Attempts take 16 octets for each
/// central of the table and 16 for the others.
#[test]
fn the_waiting_intervals_take_80_octets() {
    assert_eq!(size_of::<Attempts>(), 16_usize.strict_mul(OFFENDERS).strict_add(16));
    assert_eq!(size_of::<Attempts>(), 80);
}

/// The attempts a central gets in `minutes`, trying once a second with the
/// first of its last `kept` addresses whose request is taken, and a new
/// address when none is and `spacing` seconds have passed since its last new
/// one.
fn paced_attempts_in(minutes: u64, spacing: u64, kept: u64) -> u64 {
    let mut attempts = Attempts::new();
    let peer = |n: u64| {
        let octets = n.to_le_bytes();
        Peer::new([octets[0], octets[1], 0, 0, 0, 0x40], true)
    };
    let (mut taken, mut used, mut last_new) = (0_u64, 0_u64, None::<u64>);
    for second in 0..minutes.strict_mul(60) {
        let now = at(second.strict_mul(1_000));
        let known = (used.saturating_sub(kept)..used).map(peer).find(|&old| attempts.admits(old, now));
        let fresh = || last_new.is_none_or(|last| second.strict_sub(last) >= spacing);
        let chosen = match known {
            Some(old) => old,
            None if fresh() => {
                last_new = Some(second);
                used = used.strict_add(1);
                peer(used.strict_sub(1))
            },
            None => continue,
        };
        if attempts.admits(chosen, now) {
            attempts.failed(chosen, now);
            taken = taken.strict_add(1);
        }
    }
    taken
}

/// A central that brings in a new address about once a minute, as the
/// interval of the centrals not in the table decays, and reuses every
/// address the table admits, still gets about one attempt a minute for each
/// entry and one for the others: the entry the new address takes keeps the
/// interval it had backed off to.
#[test]
fn a_new_address_a_minute_gains_no_attempts_from_the_entry_it_takes() {
    let entries = u64::try_from(OFFENDERS).unwrap_or(u64::MAX);
    let bound = entries.strict_add(1).strict_mul(60).strict_add(entries.strict_mul(6));
    for kept in [entries, entries.strict_add(1), 64] {
        for spacing in [1, 10, 30, 55, 58, 60, 61, 62, 63, 65, 70, 90, 120] {
            let hour = paced_attempts_in(60, spacing, kept);
            assert!(hour <= bound, "a new address every {spacing} s, {kept} kept: {hour} > {bound}");
        }
    }
}
