//! A central that pairs as the specification says but for random PDUs,
//! mutations and events at random points: the PDUs of the pairing, cut,
//! changed or replaced, encryption changes, key requests, the timer, and
//! the link's end and a new one. The security manager must never panic,
//! overflow or hang, whatever it receives in whatever state.

extern crate alloc;

use super::*;
use crate::test_rng::Rng;
use alloc::{vec, vec::Vec};

/// Seeds of the run from scratch.
const SEEDS: u64 = 16;
/// Seeds of the run from every stage of a valid pairing in every variant.
const STAGE_SEEDS: u64 = 2;
/// Random actions of each run.
const ACTIONS: usize = 60;
/// The longest the security manager's output may run without an end.
const OUTPUT_MAX: u32 = 100;

/// The run of random actions against a security manager and the central
/// that pairs with it.
struct Chaos<'rng> {
    /// The central.
    central:     Central,
    /// The random source of the security manager.
    device:      Device,
    /// Whether the central took our public key.
    have_key:    bool,
    /// Whether the central took our nonce.
    have_random: bool,
    /// The time.
    now:         u64,
    /// The security manager.
    responder:   Responder,
    /// The random actions.
    rng:         &'rng mut Rng,
    /// The step of the pairing the central's next valid PDU is for: the
    /// request, its public key, its nonce, its `DHKey` check, its identity
    /// information and its identity address.
    stage:       u8,
}

impl Chaos<'_> {
    /// Sends the PDUs the security manager has, the central taking those of
    /// the pairing.
    fn drain(&mut self) {
        let mut sent: u32 = 0;
        while let Some(output) = self.responder.next_pdu() {
            let bytes = output.bytes();
            match (bytes.first(), bytes.len()) {
                (Some(&PAIRING_PUBLIC_KEY), 65) => {
                    self.central.take_public_key(bytes);
                    self.have_key = true;
                },
                (Some(&PAIRING_CONFIRM), 17) => self.central.take_confirm(bytes),
                (Some(&PAIRING_RANDOM), 17) if self.have_key => {
                    self.central.take_random(bytes);
                    self.have_random = true;
                },
                _ => {},
            }
            _ = self.responder.pdu_sent(at(self.now));
            sent = sent.saturating_add(1);
            assert!(sent < OUTPUT_MAX, "the security manager's output never ends");
        }
    }

    /// A key request with EDIV 0 and Rand 0 or random ones, and the
    /// encryption after the keys.
    fn key_request(&mut self) {
        let mut rand = [0; 8];
        if self.rng.one_in(2) {
            for octet in &mut rand {
                *octet = self.rng.byte();
            }
        }
        let ediv = if self.rng.one_in(2) { 0 } else { self.rng.word() };
        _ = self.responder.ltk_request(ediv, rand);
        if self.stage >= 4 {
            _ = self.responder.encryption_changed(true, at(self.now));
        }
    }

    /// Runs `ACTIONS` random actions.
    fn run(mut self) {
        for _ in 0..ACTIONS {
            let wait = u64::try_from(self.rng.below(3000)).unwrap_or(0);
            self.now = self.now.saturating_add(wait);
            let choice = if self.rng.one_in(4) { self.rng.below(10) } else { self.rng.pick(&[0, 5, 6, 7]) };
            match choice {
                0..=3 => self.send_valid(),
                4 => {
                    let pdu = random_pdu(self.rng);
                    let encrypted = self.rng.one_in(2);
                    _ = self.responder.receive(&mut self.device, &pdu, encrypted, at(self.now));
                },
                5 => self.run_jobs(),
                6 => self.drain(),
                7 => {
                    let on = self.rng.one_in(2);
                    _ = self.responder.encryption_changed(on, at(self.now));
                },
                8 => self.key_request(),
                _ => self.time_and_links(),
            }
        }
    }

    /// Runs the jobs the security manager hands out.
    fn run_jobs(&mut self) {
        while let Some(job) = self.responder.take_job() {
            let result = job.run(&mut self.device.clone(), || ());
            _ = self.responder.job_done(&mut self.device, result, at(self.now));
        }
    }

    /// Sends the central's PDU of the stage, mutated now and then, and moves
    /// on to the next stage.
    fn send_valid(&mut self) {
        let valid: Vec<u8> = match self.stage {
            0 => self.central.request.to_vec(),
            1 => self.central.public_key().to_vec(),
            3 if self.have_key && self.have_random => self.central.check().to_vec(),
            2 | 3 => self.central.random().to_vec(),
            4 => pdu::<17>(IDENTITY_INFORMATION, &CENTRAL_IRK).to_vec(),
            _ => {
                let mut address = vec![IDENTITY_ADDRESS_INFORMATION, 0x00];
                address.extend_from_slice(&CENTRAL_IDENTITY);
                address
            },
        };
        let pdu = if self.rng.one_in(4) { mutate(self.rng, &valid) } else { valid };
        let encrypted = self.stage >= 4 || self.rng.one_in(8);
        _ = self.responder.receive(&mut self.device, &pdu, encrypted, at(self.now));
        if self.stage != 3 || (self.have_key && self.have_random) {
            self.stage = self.stage.saturating_add(1).min(5);
        }
        if self.rng.one_in(10) {
            self.stage = 0;
        }
    }

    /// The timer, a 31 s jump now and then, and the link's end and a new
    /// one.
    fn time_and_links(&mut self) {
        if self.rng.one_in(3) {
            self.now = self.now.saturating_add(31_000);
        }
        _ = self.responder.on_time(at(self.now));
        if self.rng.one_in(20) {
            self.responder.disconnected(at(self.now));
            self.responder.connected(&info(Peer::new(CENTRAL_ADDRESS, false), local_rpa()));
            self.stage = 0;
        }
    }
}

/// `seed` cut, changed in one octet, lengthened, given an edge value in a
/// parameter, or replaced by random octets.
fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut pdu = seed.to_vec();
    match rng.below(5) {
        0 => {
            let at = rng.below(pdu.len());
            let changed = rng.byte();
            if let Some(octet) = pdu.get_mut(at) {
                *octet = changed;
            }
        },
        1 => pdu.truncate(rng.below(pdu.len().saturating_add(1))),
        2 => pdu.push(rng.byte()),
        3 => {
            let at = rng.below(pdu.len().saturating_sub(1)).saturating_add(1);
            let edge = rng.pick(&[0, 0xFF, 0x10, 0x07, 0x05]);
            if let Some(octet) = pdu.get_mut(at) {
                *octet = edge;
            }
        },
        _ => {
            let len = rng.below(70);
            pdu = rng.bytes(len);
        },
    }
    pdu
}

/// A PDU of a random code, mostly one the security manager knows, of a
/// length around those of its PDUs.
fn random_pdu(rng: &mut Rng) -> Vec<u8> {
    let code = if rng.one_in(4) { rng.byte() } else { rng.byte() & 0x0F };
    let len = rng.pick(&[0_usize, 1, 2, 6, 7, 8, 11, 16, 17, 33, 64, 65, 66]);
    let mut pdu = Vec::from([code]);
    pdu.extend(rng.bytes(len.saturating_sub(1)));
    pdu
}

/// Runs random actions with `rng` against `responder`, of the random
/// source `device`, and `central`, which has taken our public key and nonce
/// if `have`, from the stage `stage`.
fn chaos(rng: &mut Rng, responder: Responder, device: Device, central: Central, (have, stage): (bool, u8)) {
    let now = START.saturating_add(100);
    Chaos { central, device, have_key: have, have_random: have, now, responder, rng, stage }.run();
}

/// Random actions against a new security manager, its key pair made ahead
/// now and then, and a central of random identity keys.
#[test]
fn random_actions_from_scratch_keep_the_security_manager_sound() {
    for seed in 1..=SEEDS {
        let mut rng = Rng::seeded(seed);
        let local = local_rpa();
        let mut responder = responder(local);
        let central = Central::new(linux_request(rng.one_in(2), rng.one_in(2)), local);
        if rng.one_in(3) {
            responder.prepare_key_pair();
        }
        let device = Device(rng.next());
        let chaos = Chaos {
            central,
            device,
            have_key: false,
            have_random: false,
            now: START.saturating_add(100),
            responder,
            rng: &mut rng,
            stage: 0,
        };
        chaos.run();
    }
}

/// Random actions after each stage of a valid pairing in every variant:
/// after the Pairing Response, before the encryption, and after the bond.
#[test]
fn random_actions_after_every_stage_keep_the_security_manager_sound() {
    for seed in 1..=STAGE_SEEDS {
        let mut rng = Rng::seeded(seed.wrapping_add(0x5EED));
        for central_id in [false, true] {
            for our_id in [false, true] {
                for check in [CheckAt::AfterDhKey, CheckAt::BeforeDhKey] {
                    for key_pair in [KeyPairAt::BeforePairing, KeyPairAt::OnDemand] {
                        let variant = Variant { central_id, check, key_pair, our_id };
                        let (responder, device, central, _) = start_pairing(variant);
                        chaos(&mut rng, responder, device, central, (false, 1));
                        let (paired, keyed, sending) = pair_up_to_encryption(variant);
                        chaos(&mut rng, paired, keyed, sending, (true, 4));
                        if let Some((bonded, bonding, bonder, _)) = pair(variant) {
                            chaos(&mut rng, bonded, bonding, bonder, (true, 0));
                        }
                    }
                }
            }
        }
    }
}
