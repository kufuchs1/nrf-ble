//! Random and mutated requests from a client against the ATT server: every
//! opcode, well formed most of the time, cut, changed or lengthened up to the
//! longest PDU the host takes, with handles in, at the edges of and outside
//! each table, at every security level, on one server that keeps its state
//! from request to request. The fixed channel's answer must agree with the
//! twin's of `handle_on` ([`super::exchange`]), and an enhanced bearer's
//! must fit its ATT MTU.

extern crate alloc;

use super::*;
use crate::{host::l2cap::RX_MAX, test_rng::Rng};
use alloc::vec::Vec;

/// Seeds of the run, each of [`REQUESTS`] requests on each table.
const SEEDS: u64 = 6;
/// Requests of each seed on each table.
const REQUESTS: usize = 3000;
/// The opcodes the server knows, and a few it does not serve.
const KNOWN: [u8; 20] = [
    0x01, 0x02, 0x03, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0E, 0x10, 0x12, 0x16, 0x18, 0x1B, 0x1D, 0x1E, 0x20, 0x52, 0xD2,
    0x23,
];
/// The UUIDs of 2 octets the tables use: the declarations, the client
/// characteristic configuration, the Database Hash, the Battery Level and
/// the Report.
const UUIDS: [[u8; 2]; 7] =
    [[0x00, 0x28], [0x01, 0x28], [0x03, 0x28], [0x02, 0x29], [0x2A, 0x2B], [0x19, 0x2A], [0x4D, 0x2A]];
/// The security levels.
const LEVELS: [Sec; 3] = [Sec::Open, Sec::Encrypted, Sec::Authenticated];

/// A security level at random.
fn random_level(rng: &mut Rng) -> Sec { LEVELS.get(rng.below(LEVELS.len())).copied().unwrap_or(Sec::Open) }

/// A handle in or near the table of `count` attributes, or an edge value.
fn handle(rng: &mut Rng, count: usize) -> u16 {
    let last = u16::try_from(count).unwrap_or(u16::MAX);
    match rng.below(4) {
        0 => rng.pick(&[0, 1, 0xFFFF, 0xFFFE, last, last.saturating_add(1)]),
        1 => rng.word(),
        _ => u16::try_from(rng.below(count.saturating_add(3))).unwrap_or(0),
    }
}

/// Appends a UUID of 2 or 16 octets the tables use, or a random one.
fn uuid(rng: &mut Rng, pdu: &mut Vec<u8>) {
    match rng.below(9) {
        0 => pdu.extend_from_slice(&LONG_CHAR),
        1 => pdu.extend_from_slice(&LONG_SERVICE),
        2 => pdu.extend_from_slice(&rng.word().to_le_bytes()),
        _ => pdu.extend_from_slice(&rng.pick(&UUIDS)),
    }
}

/// Appends a value of a length around the limits.
fn value(rng: &mut Rng, pdu: &mut Vec<u8>) {
    let len = rng.pick(&[0, 1, 2, 4, 5, 18, 22, 60, 64]);
    pdu.extend(rng.bytes(len));
}

/// Appends a random offset of a blob read or prepared write.
fn offset(rng: &mut Rng, pdu: &mut Vec<u8>) {
    pdu.extend_from_slice(&u16::try_from(rng.below(70)).unwrap_or(0).to_le_bytes());
}

/// A well-formed request with the opcode `opcode` on a table of `count`
/// attributes most of the time, cut, changed or lengthened at random.
fn request(rng: &mut Rng, opcode: u8, count: usize) -> Vec<u8> {
    let mut pdu = Vec::from([opcode]);
    let handle_into =
        |random: &mut Rng, into: &mut Vec<u8>| into.extend_from_slice(&handle(random, count).to_le_bytes());
    match opcode {
        0x02 => pdu.extend_from_slice(&rng.pick(&[[0x17, 0], [0x41, 0], [0x05, 0x02], [0, 0], [0xFF, 0xFF]])),
        0x04 => {
            handle_into(rng, &mut pdu);
            handle_into(rng, &mut pdu);
        },
        0x06 | 0x08 | 0x10 => {
            handle_into(rng, &mut pdu);
            handle_into(rng, &mut pdu);
            uuid(rng, &mut pdu);
            if opcode == 0x06 {
                uuid(rng, &mut pdu);
            }
        },
        0x0A => handle_into(rng, &mut pdu),
        0x0C => {
            handle_into(rng, &mut pdu);
            offset(rng, &mut pdu);
        },
        0x0E | 0x20 => {
            for _ in 0..rng.below(12) {
                handle_into(rng, &mut pdu);
            }
        },
        0x12 | 0x52 | 0xD2 => {
            handle_into(rng, &mut pdu);
            value(rng, &mut pdu);
        },
        0x16 => {
            handle_into(rng, &mut pdu);
            offset(rng, &mut pdu);
            value(rng, &mut pdu);
        },
        0x18 => pdu.push(rng.pick(&[0, 1, 2, 0xFF])),
        _ => value(rng, &mut pdu),
    }
    if rng.one_in(8) {
        pdu.truncate(rng.below(pdu.len().saturating_add(1)));
    }
    if rng.one_in(8) {
        let at = rng.below(pdu.len());
        let changed = rng.byte();
        if let Some(octet) = pdu.get_mut(at) {
            *octet = changed;
        }
    }
    if rng.one_in(10) {
        let extra = rng.below(RX_MAX);
        pdu.extend(rng.bytes(extra));
    }
    pdu.truncate(RX_MAX);
    pdu
}

/// The opcode of the next request: a known one most of the time.
fn opcode(rng: &mut Rng) -> u8 { if rng.one_in(4) { rng.byte() } else { rng.pick(&KNOWN) } }

/// Random and mutated requests on four tables, the example's with Robust
/// Caching and the enhanced bearers among them, at random security levels:
/// the fixed channel's answer is never empty and fits [`ATT_MAX`], and with
/// `eatt` an enhanced bearer's fits its ATT MTU of any size.
#[test]
fn random_requests_get_answers_that_fit() {
    let app = App::new();
    for seed in 1..=SEEDS {
        let mut rng = Rng::seeded(seed);
        for db in [&DB, &TEST_DB, &SILENT_DB, &example::DB] {
            let count = db.attrs().len();
            let mut server = Server::new(db);
            for _ in 0..REQUESTS {
                let level = random_level(&mut rng);
                let code = opcode(&mut rng);
                let pdu = request(&mut rng, code, count);
                if let Some(response) = exchange(&mut server, &app, &pdu, level) {
                    assert!(response.len() <= ATT_MAX, "seed {seed}, request {pdu:02X?}");
                    assert!(!response.is_empty(), "seed {seed}, request {pdu:02X?}");
                }
                #[cfg(feature = "eatt")]
                {
                    let mtu = rng.pick(&[0_usize, 1, 22, 23, 64, 65, 66, 517, usize::MAX]);
                    let mut slot = [0_u8; 2 * ATT_MAX];
                    let enhanced = random_level(&mut rng);
                    if let Some(len) = server.handle_on(
                        Bearer::Enhanced { bearer: BearerId::FIRST, mtu },
                        &pdu,
                        enhanced,
                        &app,
                        &mut slot,
                    ) {
                        assert!(len <= mtu.clamp(MTU, ATT_MAX), "seed {seed}, request {pdu:02X?} on mtu {mtu}");
                    }
                }
                if rng.one_in(200) {
                    server = Server::new(db);
                }
            }
        }
    }
}
