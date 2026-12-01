//! Random and mutated PDUs from the air against the whole host engine:
//! L2CAP reassembly, ATT on CID 4 and on the enhanced bearers, SMP and the
//! signalling channel, with link events, time and output drained in
//! between; and against the parsers below it: the advertising PDUs, the
//! signalling commands, the L2CAP reassembly and the SDUs of the enhanced
//! bearers. Nothing a central sends may panic, overflow or hang the engine.

extern crate alloc;

use super::*;
#[cfg(feature = "eatt")]
use crate::host::{
    att::ATT_MAX,
    ecfc::{BEARERS, BearerId, FIRST_CID},
    l2cap::SduRx,
};
use crate::{
    host::{l2cap::RX_MAX, signal::Signalling},
    link::{ACL_MAX, ParamRange},
    test_rng::Rng,
};
use alloc::{vec, vec::Vec};

/// Seeds of the engine's runs, unpaired and paired, each of [`STEPS`] PDUs.
const SEEDS: u64 = 4;
/// PDUs of each run of the engine.
const STEPS: usize = 3000;
/// Inputs into each parser below the engine.
const PARSER_INPUTS: usize = 200_000;
/// The most fragments, commands or events one drain may take before the
/// engine counts as stuck.
const DRAIN_MAX: u32 = 10_000;
/// Interesting values for a mutated octet.
const EDGES: [u8; 9] = [0, 1, 2, 0x7F, 0x80, 0xFE, 0xFF, 0x17, 0x40];
/// The CIDs PDUs go to: the fixed channels more often, and some the host does
/// not serve.
const FIXED_CIDS: [u16; 11] = [4, 5, 6, 4, 5, 6, 0, 1, 7, 0x3F, 0xFFFF];

/// The engine under random input from the air, and what it needs besides.
struct Air {
    /// The random source of the engine's jobs.
    device: Device,
    /// The engine.
    engine: Engine,
    /// The time.
    now:    Instant,
    /// The random input.
    rng:    Rng,
}

impl Air {
    /// The CIDs PDUs go to: the fixed ones and, with `eatt`, every bearer's
    /// and the one after the last.
    fn cids() -> Vec<u16> { [FIXED_CIDS.as_slice(), &bearer_cids()].concat() }

    /// A random link layer event: an encryption change, a key request, an
    /// update of the parameters, the link's end and a new one, or the time.
    fn event(&mut self) {
        let now = self.now;
        match self.rng.below(6) {
            0 => {
                let (on, refresh, status) =
                    (self.rng.one_in(2), self.rng.one_in(2), self.rng.byte().checked_rem(3).unwrap_or(0));
                self.engine.on_event(&Event::Encryption { on, refresh, status }, now);
            },
            1 => {
                let mut rand = [0; 8];
                for octet in &mut rand {
                    *octet = self.rng.byte();
                }
                let ediv = self.rng.word();
                self.engine.on_event(&Event::LtkRequest { ediv, rand }, now);
            },
            2 => {
                let interval = u16::try_from(self.rng.below(3000)).unwrap_or(0).saturating_add(6);
                let params = ConnectionParams::new(interval, 0, 3200);
                self.engine.on_event(&Event::ParamsUpdated { params, status: 0 }, now);
            },
            3 => {
                self.engine.on_event(&Event::Disconnected(0x13), now);
                self.engine.connected(&info(Peer::new(CENTRAL_ADDRESS, false), None), now);
            },
            _ => self.engine.on_time(now),
        }
    }

    /// Drives the engine with everything but the air between two PDUs: its
    /// fragments, commands and events taken, a passkey and a notification
    /// now and then, a job run, and its deadline.
    fn housekeeping(&mut self) {
        let now = self.now;
        let mut taken: u32 = 0;
        while self.engine.next_fragment(self.rng.below(ACL_MAX).saturating_add(1)).is_some() {
            self.engine.fragment_sent(now);
            taken = taken.saturating_add(1);
            assert!(taken < DRAIN_MAX, "the engine's output never ends");
            if self.rng.one_in(20) {
                break;
            }
        }
        taken = 0;
        // Up to three fragments in flight, or a link the link layer ended.
        while self.engine.take_command(Some(self.rng.below(5)).filter(|&count| count < 4), now).is_some() {
            taken = taken.saturating_add(1);
            assert!(taken < DRAIN_MAX, "the engine's commands never end");
        }
        if let Some(epoch) = self.engine.epoch() {
            self.link_calls(epoch);
        }
        #[cfg(feature = "passkey")]
        self.engine.take_passkey(&mut self.device, now);
        if self.rng.one_in(3)
            && let Some(job) = self.engine.take_job()
        {
            let result = job.run(&mut self.device.clone(), || ());
            self.engine.job_done(&mut self.device, result, now);
        }
        if self.engine.next_deadline().is_some_and(|deadline| deadline <= now) {
            self.engine.on_time(now);
        }
    }

    /// The application's calls on the link `epoch`: its events taken, up to
    /// a link's end, which the engine reports on every call after it, and
    /// now and then a passkey and a notification.
    fn link_calls(&mut self, epoch: Epoch) {
        let mut taken: u32 = 0;
        while let Some(event) = self.engine.take_event(epoch) {
            if matches!(event, ConnEvent::Disconnected(_)) {
                break;
            }
            taken = taken.saturating_add(1);
            assert!(taken < DRAIN_MAX, "the engine's events never end");
        }
        #[cfg(feature = "passkey")]
        if self.rng.one_in(30) {
            let passkey = u32::try_from(self.rng.next().checked_rem(1_000_000).unwrap_or(0)).unwrap_or(0);
            _ = self.engine.enter_passkey(epoch, Some(passkey));
        }
        if self.rng.one_in(10) {
            let level = self.rng.byte();
            _ = self.engine.notification(epoch, example::BATTERY_LEVEL, &[level]);
        }
    }

    /// A link to the engine: paired, its enhanced bearers asked for, or
    /// pairable and connected.
    fn new(seed: u64, paired: bool) -> Self {
        let rng = Rng::seeded(seed);
        let mut device = Device(seed);
        let mut engine = Engine::new(&example::DB, example::CONFIG);
        let now = at(0);
        if paired {
            _ = pair(&mut engine, &mut device, &identity(), Peer::new(CENTRAL_ADDRESS, false), true);
        } else {
            engine.advertise(true, &identity(), None, Duration::from_secs(60));
            if let Some(job) = engine.take_job() {
                let result = job.run(&mut device.clone(), || ());
                engine.job_done(&mut device, result, now);
            }
            engine.connected(&info(Peer::new(CENTRAL_ADDRESS, false), None), now);
        }
        let mut air = Self { device, engine, now, rng };
        if paired {
            // Enhanced bearers first, so that their K-frames meet open
            // channels.
            let request = signalling_seeds().get(4).cloned().unwrap_or_default();
            receive_as(&mut air.engine, &mut air.device, 5, &request, true, now);
            air.housekeeping();
        }
        air
    }

    /// Sends `STEPS` random or mutated PDUs to random CIDs, with the
    /// engine driven and a random event now and then between them.
    fn run(mut self) {
        let cids = Self::cids();
        for _ in 0..STEPS {
            let cid = self.rng.pick(&cids);
            let seeds = seeds(cid);
            let seed = seeds.get(self.rng.below(seeds.len())).cloned().unwrap_or_default();
            let payload = if self.rng.one_in(6) { seed } else { mutate(&mut self.rng, &seed) };
            self.send(cid, &payload);
            self.housekeeping();
            if self.rng.one_in(12) {
                self.event();
            }
            let millis = if self.rng.one_in(50) { 31_000 } else { u64::try_from(self.rng.below(200)).unwrap_or(0) };
            self.now = self.now.checked_add(Duration::from_millis(millis)).unwrap_or(self.now);
        }
    }

    /// Sends `payload` on `cid` in random fragments, with a wrong length in
    /// the header, a wrong start flag or a fragment missing now and then.
    fn send(&mut self, cid: u16, payload: &[u8]) {
        let len = if self.rng.one_in(8) { self.rng.word() } else { u16::try_from(payload.len()).unwrap_or(u16::MAX) };
        let frame = [&len.to_le_bytes()[..], &cid.to_le_bytes(), payload].concat();
        let encrypted = self.rng.one_in(2);
        let mut rest = frame.as_slice();
        let mut first = true;
        loop {
            let size = if self.rng.one_in(3) { ACL_MAX } else { self.rng.below(ACL_MAX).saturating_add(1) };
            let (chunk, tail) = rest.split_at(size.min(rest.len()));
            let start = if self.rng.one_in(16) { !first } else { first };
            self.engine.on_acl(&mut self.device, &App, &AclIn::for_test(start, u32::from(encrypted), chunk), self.now);
            first = false;
            rest = tail;
            if rest.is_empty() || self.rng.one_in(64) {
                break;
            }
        }
    }
}

/// The CIDs of every enhanced bearer and the one after the last.
#[cfg(feature = "eatt")]
fn bearer_cids() -> Vec<u16> {
    (0..=BEARERS)
        .filter_map(|bearer| u16::try_from(bearer).ok().map(|offset| FIRST_CID.saturating_add(offset)))
        .collect()
}

/// No enhanced bearers without the feature `eatt`.
#[cfg(not(feature = "eatt"))]
const fn bearer_cids() -> Vec<u16> { Vec::new() }

/// Valid PDUs of the security manager: those of a Linux central's pairing
/// and one of each other code.
fn smp_seeds() -> Vec<Vec<u8>> {
    let central = Central::new(linux_request(true, true), local_rpa());
    vec![
        central.request.to_vec(),
        central.public_key().to_vec(),
        central.random().to_vec(),
        vec![0x03; 17],
        vec![0x05, 0x08],
        vec![0x0B, 0x2D],
        vec![0x06; 17],
        vec![0x07; 11],
        vec![0x08; 17],
        vec![0x09; 8],
        vec![0x0A; 17],
        vec![0x0D; 17],
        vec![0x0E, 0, 0, 0, 0, 0],
    ]
}

/// Valid signalling commands: responses, rejections, the credit based
/// connection requests of one and of five channels, credits, a
/// reconfiguration and a disconnection.
fn signalling_seeds() -> Vec<Vec<u8>> {
    vec![
        vec![0x13, 1, 2, 0, 0, 0],
        vec![0x01, 1, 2, 0, 0, 0],
        vec![0x06, 2, 4, 0, 0x40, 0, 0x40, 0],
        vec![0x17, 3, 10, 0, 0x27, 0, 64, 0, 64, 0, 5, 0, 0x40, 0],
        vec![0x17, 3, 18, 0, 0x27, 0, 64, 0, 64, 0, 5, 0, 0x40, 0, 0x41, 0, 0x42, 0, 0x43, 0, 0x44, 0],
        vec![0x19, 4, 6, 0, 0x00, 0x01, 0x40, 0, 0x40, 0],
        vec![0x16, 5, 4, 0, 0x40, 0, 0xFF, 0xFF],
        vec![0x12, 6, 8, 0, 6, 0, 12, 0, 0, 0, 0xC8, 0],
        vec![0x14, 7, 10, 0, 0x80, 0, 0x40, 0, 64, 0, 64, 0, 5, 0],
        vec![0x0A, 8, 2, 0, 2, 0],
    ]
}

/// Valid ATT requests and commands of each opcode the server knows.
fn att_seeds() -> Vec<Vec<u8>> {
    vec![
        vec![0x02, 0xF7, 0x00],
        vec![0x04, 1, 0, 0xFF, 0xFF],
        vec![0x06, 1, 0, 0xFF, 0xFF, 0x00, 0x28, 0x12, 0x18],
        vec![0x08, 1, 0, 0xFF, 0xFF, 0x03, 0x28],
        vec![0x08, 1, 0, 0xFF, 0xFF, 0x2A, 0x2B],
        vec![0x0A, 3, 0],
        vec![0x0C, 3, 0, 1, 0],
        vec![0x0E, 3, 0, 5, 0],
        vec![0x10, 1, 0, 0xFF, 0xFF, 0x00, 0x28],
        vec![0x12, 14, 0, 1, 0],
        vec![0x52, 14, 0, 1, 0],
        vec![0x16, 14, 0, 0, 0, 1, 0],
        vec![0x18, 1],
        vec![0x18, 0],
        vec![0x1E],
        vec![0x20, 3, 0, 5, 0],
        vec![0xD2, 14, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ]
}

/// The valid PDUs of the channel `cid`: ATT's for any but signalling and the
/// security manager.
fn seeds(cid: u16) -> Vec<Vec<u8>> {
    match cid {
        5 => signalling_seeds(),
        6 => smp_seeds(),
        _ => att_seeds(),
    }
}

/// Sets the octet at a random place of `pdu` to `value`.
fn set_random(rng: &mut Rng, pdu: &mut [u8], value: u8) {
    let at = rng.below(pdu.len());
    if let Some(octet) = pdu.get_mut(at) {
        *octet = value;
    }
}

/// One to four mutations of `seed`: octets changed, set to edge values,
/// cut, lengthened, replaced, or grown to beyond the reassembly buffer.
fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut pdu = seed.to_vec();
    for _ in 0..=rng.below(4) {
        match rng.below(8) {
            0 => {},
            1 | 2 => {
                let value = rng.byte();
                set_random(rng, &mut pdu, value);
            },
            3 => {
                let value = rng.pick(&EDGES);
                set_random(rng, &mut pdu, value);
            },
            4 => pdu.truncate(rng.below(pdu.len().saturating_add(1))),
            5 => {
                let extra = rng.below(40);
                pdu.extend(rng.bytes(extra));
            },
            6 => {
                let len = rng.below(70);
                pdu = rng.bytes(len);
            },
            _ => {
                let extra = rng.below(600);
                pdu.extend(rng.bytes(extra));
            },
        }
    }
    pdu
}

/// Random and mutated PDUs on every CID to a pairable engine.
#[test]
fn random_pdus_keep_an_unpaired_engine_sound() {
    for seed in 1..=SEEDS {
        Air::new(seed, false).run();
    }
}

/// Random and mutated PDUs on every CID to an engine paired with the
/// central, its enhanced bearers asked for first.
#[test]
fn random_pdus_keep_a_paired_engine_sound() {
    for seed in 1..=SEEDS {
        Air::new(seed.wrapping_add(0x5EED), true).run();
    }
}

/// Random and mutated octets into the advertising PDU parsers: none may
/// panic, and a connection request that parses builds a connection that may
/// not either.
#[test]
fn random_advertising_pdus_keep_the_parsers_sound() {
    #[cfg(not(feature = "extended-advertising"))]
    use crate::pdu::scan_request;
    use crate::{advertiser::Setup, connection::Connection, pdu::ConnectInd};
    let advertiser = Peer::new([0xC0, 1, 2, 3, 4, 0xC5], true);
    // A valid CONNECT_IND to the advertiser, and a SCAN_REQ.
    let valid = [
        &[0x05 | 0x80, 34][..],
        &[1; 6],
        &[0xC0, 1, 2, 3, 4, 0xC5],
        &0x9A32_8370_u32.to_le_bytes(),
        &[1, 2, 3],
        &[1, 0, 0, 12, 0, 0, 0, 0x58, 0x02],
        &[0xFF, 0xFF, 0xFF, 0xFF, 0x1F],
        &[5],
    ]
    .concat();
    let scan = [&[0x03 | 0x80, 12][..], &[0; 6], &[0xC0, 1, 2, 3, 4, 0xC5]].concat();
    let mut rng = Rng::seeded(0x0123_4567);
    for _ in 0..PARSER_INPUTS {
        let base = if rng.one_in(3) { &scan } else { &valid };
        let pdu = mutate(&mut rng, base);
        #[cfg(not(feature = "extended-advertising"))]
        let request = ConnectInd::parse(&pdu, advertiser);
        #[cfg(feature = "extended-advertising")]
        let request = ConnectInd::parse_aux(&pdu, advertiser);
        if let Some(parsed) = request {
            let end = u32::try_from(rng.next().checked_rem(u64::from(u32::MAX)).unwrap_or(0)).unwrap_or(0);
            _ = critical_section::with(|_| Connection::new(&parsed, end, Setup::LEGACY));
        }
        #[cfg(not(feature = "extended-advertising"))]
        let _scanner = scan_request(&pdu, advertiser);
    }
}

/// Random and mutated signalling commands into the signalling channel, with
/// and without our parameter request waiting, the length field mostly
/// right.
#[test]
fn random_signalling_commands_keep_the_channel_sound() {
    let mut rng = Rng::seeded(0xFEED);
    let mut signalling = Signalling::new();
    let all = signalling_seeds();
    for _ in 0..PARSER_INPUTS {
        if rng.one_in(10) {
            _ = signalling.request_params(ParamRange::new(6, 12, 0, 300));
        }
        if rng.one_in(50) {
            signalling.cancel();
        }
        let seed = all.get(rng.below(all.len())).cloned().unwrap_or_default();
        let mut pdu = mutate(&mut rng, &seed);
        let len = u16::try_from(pdu.len().saturating_sub(4)).unwrap_or(u16::MAX);
        if rng.one_in(2)
            && let Some(field) = pdu.get_mut(2..4)
        {
            field.copy_from_slice(&len.to_le_bytes());
        }
        _ = signalling.receive(&pdu);
    }
}

/// Random fragments into the L2CAP reassembly, with headers of random
/// lengths on the CIDs the host serves now and then: a completed PDU never
/// exceeds the buffer.
#[test]
fn random_fragments_keep_the_reassembly_sound() {
    let mut rng = Rng::seeded(0xABCD);
    let mut reassembly = Reassembly::new();
    for _ in 0..PARSER_INPUTS {
        let len = if rng.one_in(3) { rng.below(ACL_MAX.saturating_add(1)) } else { rng.below(12) };
        let mut fragment = rng.bytes(len);
        let announced = u16::try_from(rng.below(80)).unwrap_or(0);
        let cid = rng.pick(&[[4, 0], [5, 0], [6, 0], [0x40, 0], [0x41, 0]]);
        if rng.one_in(2)
            && let Some(header) = fragment.get_mut(..4)
        {
            header.copy_from_slice(&[announced.to_le_bytes(), cid].concat());
        }
        let (start, encrypted) = (rng.one_in(2), rng.one_in(2));
        if let Some(pdu) = reassembly.push(start, encrypted, &fragment) {
            assert!(pdu.payload.len() <= RX_MAX);
        }
        #[cfg(feature = "eatt")]
        let _overlong = reassembly.take_overlong();
        if rng.one_in(100) {
            reassembly.wipe();
        }
    }
}

/// Random K-frames into the SDU reassembly of the enhanced bearers, the
/// SDU length mostly near the limits: a completed SDU never exceeds the ATT
/// MTU.
#[cfg(feature = "eatt")]
#[test]
fn random_kframes_keep_the_sdu_reassembly_sound() {
    let mut rng = Rng::seeded(0x1357);
    let mut sdu = SduRx::new();
    for _ in 0..PARSER_INPUTS {
        let bearer = BearerId::all().nth(rng.below(BEARERS)).unwrap_or(BearerId::FIRST);
        let len = rng.below(90);
        let mut kframe = rng.bytes(len);
        let total = u16::try_from(rng.below(140)).unwrap_or(0);
        if rng.one_in(2)
            && let Some(field) = kframe.get_mut(..2)
        {
            field.copy_from_slice(&total.to_le_bytes());
        }
        let encrypted = rng.one_in(2);
        if let Ok(Some((payload, _))) = sdu.push(bearer, &kframe, encrypted) {
            assert!(payload.len() <= ATT_MAX);
        }
        if rng.one_in(50) {
            sdu.release(bearer);
        }
    }
}
