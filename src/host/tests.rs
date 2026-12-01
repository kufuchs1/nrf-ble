//! Tests of the host's async glue and its engine over a stand-in link layer
//! ([`MockLink`]): a first connection with `BlueZ`'s pairing and discovery, a
//! reconnection with the bond's key, the pacing of notifications, the
//! deadlines, the wake-up on room, an advertising call dropped while a
//! central connects, and the order of the events.

extern crate alloc;

extern crate std;

/// A keyboard's table for the Passkey Entry tests: an input report that
/// needs an authenticated link.
#[cfg(feature = "passkey")]
mod keyboard;

#[cfg(feature = "directed-advertising")]
use super::adv::{Advertising, DIRECTED_MAX, Phase, Schedule};
use super::{
    AdvertiseError,
    Aes as _,
    Conn,
    ConnEvent,
    Host,
    NotifyError,
    Port,
    adv::{Call, Control, Mode},
    bond::Bond,
    engine::{Config, Unclaimed},
    example,
    gatt::{AttError, Char, Handler, ValueId},
    identity::{self, DeviceSecret, Variant},
    l2cap::{CID_ATT, CID_SECURITY_MANAGER, CID_SIGNALLING, Channel, Reassembly},
    smp::tests::{CENTRAL_ADDRESS, CENTRAL_IDENTITY, CENTRAL_IRK, Central, Device, linux_request, local_rpa, pdu},
    test_aes::Software,
};
#[cfg(feature = "directed-advertising")]
use crate::advertiser::{self, Settings};
use crate::{
    link::{self, AclIn, ConnectionParams, Epoch, Event, Info, Rx},
    pdu::{IdentityAddress, Peer},
};
use alloc::{boxed::Box, collections::VecDeque, vec, vec::Vec};
use core::{
    future::{Future, poll_fn},
    mem,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use embassy_time::Instant;
use nrf_ll::testing::set_connected;
#[cfg(feature = "directed-advertising")]
use nrf_ll::testing::{self, resolvable_address_with, resolves_with};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Sets up the host's tasks as `$tasks`, with a watchdog hook counting its
/// calls in `$count`.
macro_rules! tasks {
    ($host:expr, $tasks:ident, $count:ident) => {
        let $count = SyncCell::new(0_u32);
        let mut run_device = Device(0x0123_4567_89AB_CDEF);
        let mut crypto_device = Device(0x0F1E_2D3C_4B5A_6978);
        let run = pin!($host.run(&App, &mut run_device));
        let crypto = pin!($host.crypto(&mut crypto_device, || $count.set($count.get().strict_add(1))));
        let mut $tasks = Tasks { crypto, run };
    };
}

/// Polls `$future` once and returns its output, which must be ready.
macro_rules! ready {
    ($future:expr) => {
        assert_some!(ready_output($future), "the future is not ready")
    };
}

/// The event that waits for `conn`'s application.
macro_rules! next {
    ($conn:expr) => {
        ready!(pin!($conn.next()))
    };
}

/// Sets up a reconnection of the bonded central, encrypted with the bond's
/// key, and returns the link.
macro_rules! reconnected {
    ($host:expr, $link:expr, $tasks:ident, $conn:ident) => {
        let identity = identity(1);
        let bond = bond(&identity);
        let advertising = assert_ok!(example::advertising(Mode::Reconnect(&bond), None));
        let mut advertise = pin!($host.advertise(&advertising, &identity));
        // No key pair for a reconnection.
        assert!(poll(advertise.as_mut()).is_pending());
        $tasks.step();
        assert!(poll(advertise.as_mut()).is_pending());
        let calls = $link.calls();
        assert!(calls.contains(&Seen::AcceptListAdd(bond.peer.peer())));
        assert_eq!(calls.last(), Some(&Seen::Advertise(32, 3)));
        // The central connects from a private address the link layer
        // resolved.
        $link.connect(Peer::new([1, 2, 3, 4, 5, 0x45], true), Some(bond.peer.peer()), local_rpa());
        $tasks.step();
        let $conn = assert_ok!(ready!(advertise.as_mut()));
        assert_eq!($link.calls(), [Seen::Hold(true)]);
        $link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
        $tasks.step();
        assert_eq!($link.calls(), [Seen::Ltk(Some(bond.ltk))]);
        $link.event(Event::Encryption { on: true, refresh: false, status: 0 });
        $tasks.step();
        assert_eq!(next!($conn), ConnEvent::Encrypted { bonded: true });
    };
}

/// A directed phase, then the example's first phase.
#[cfg(feature = "directed-advertising")]
static DIRECTED_FIRST: [Phase; 2] = [Phase::directed(DIRECTED_MAX), example::PHASES[0]];

/// A schedule that starts with [`DIRECTED_FIRST`]'s directed phase.
#[cfg(feature = "directed-advertising")]
static DIRECTED_SCHEDULE: Schedule = Schedule::new(&DIRECTED_FIRST, embassy_time::Duration::from_secs(20));

/// A directed phase, then the example's first two phases.
#[cfg(feature = "directed-advertising")]
static DIRECTED_THEN_TWO: [Phase; 3] = [Phase::directed(DIRECTED_MAX), example::PHASES[0], example::PHASES[1]];

/// A schedule that starts with [`DIRECTED_THEN_TWO`]'s directed phase.
#[cfg(feature = "directed-advertising")]
static DIRECTED_THEN_TWO_SCHEDULE: Schedule = Schedule::new(&DIRECTED_THEN_TWO, embassy_time::Duration::from_secs(20));

/// Two directed phases, then the example's first phase: directed advertising
/// for longer than the link layer's 1.28 s.
#[cfg(feature = "directed-advertising")]
static TWO_DIRECTED: [Phase; 3] = [Phase::directed(DIRECTED_MAX), Phase::directed(DIRECTED_MAX), example::PHASES[0]];

/// A schedule of [`TWO_DIRECTED`].
#[cfg(feature = "directed-advertising")]
static TWO_DIRECTED_SCHEDULE: Schedule = Schedule::new(&TWO_DIRECTED, embassy_time::Duration::from_secs(20));

/// The fallback range of the parameter request tests: 11.25 to 15 ms, a
/// latency of 30 events, 6 s.
#[cfg(feature = "param-requests")]
const FALLBACK: link::ParamRange = link::ParamRange::new(9, 12, 30, 600);

/// A cell the host's tasks may share, as [`Port`] and the hook of
/// [`Host::crypto`] require: [`core::cell::Cell`] and
/// [`core::cell::RefCell`] behind a mutex.
struct SyncCell<T>(Mutex<T>);

impl<T> SyncCell<T> {
    /// The value, borrowed.
    fn borrow(&self) -> MutexGuard<'_, T> { self.0.lock().unwrap_or_else(PoisonError::into_inner) }

    /// The value, borrowed mutably.
    fn borrow_mut(&self) -> MutexGuard<'_, T> { self.0.lock().unwrap_or_else(PoisonError::into_inner) }

    /// A cell holding `value`.
    const fn new(value: T) -> Self { Self(Mutex::new(value)) }

    /// Replaces the value and returns the old one.
    fn replace(&self, value: T) -> T { mem::replace(&mut *self.borrow_mut(), value) }

    /// Sets the value.
    fn set(&self, value: T) { *self.borrow_mut() = value; }
}

impl<T: Copy> SyncCell<T> {
    /// A copy of the value.
    fn get(&self) -> T { *self.borrow() }
}

/// A call of the link layer as the stand-in records it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Seen {
    /// [`link::Link::accept_list_add`].
    AcceptListAdd(Peer),
    /// [`link::Link::advertise`]: its interval and filter policy.
    Advertise(u16, u8),
    /// [`link::Link::advertise`], high duty cycle directed: the target.
    Directed(Peer),
    /// [`link::Link::disconnect`]: the reason.
    Disconnect(u8),
    /// [`link::Link::hold_latency`].
    Hold(bool),
    /// [`link::Link::ltk_reply`].
    Ltk(Option<[u8; 16]>),
    /// Another setup call of advertising.
    Setup,
    /// [`link::Link::stop_advertising`].
    StopAdvertising,
}

/// The link layer and the time, as the host's tasks see them: what the
/// central sends waits in `rx`, what the host queues in `queue` until the
/// test takes it for the air.
struct MockLink {
    /// The link layer's own state, which every call also reaches while
    /// [`Self::mirror`] is set, with the RNG and the ECB in software: the
    /// advertising settings the link layer would put on air.
    #[cfg(feature = "directed-advertising")]
    air:       link::Shared,
    /// The calls of the link layer so far.
    calls:     SyncCell<Vec<Seen>>,
    /// Places in the link layer's queue.
    capacity:  SyncCell<usize>,
    /// Whether a link exists.
    connected: SyncCell<bool>,
    /// Whether the advertising that runs is directed, which a connection
    /// then answers.
    directing: SyncCell<bool>,
    /// Random bytes drawn for [`Self::air`] so far: each draw fills its
    /// bytes with their number.
    #[cfg(feature = "directed-advertising")]
    draws:     SyncCell<u8>,
    /// The current link.
    epoch:     SyncCell<u32>,
    /// The link's information.
    info:      SyncCell<Option<Info>>,
    /// Whether the calls also reach [`Self::air`].
    #[cfg(feature = "directed-advertising")]
    mirror:    SyncCell<bool>,
    /// The time in milliseconds.
    now:       SyncCell<u64>,
    /// The fragments queued and not yet taken for the air.
    queue:     SyncCell<VecDeque<(bool, Vec<u8>)>>,
    /// Room returned since [`Port::queue_room_returned`] last returned.
    room:      SyncCell<bool>,
    /// The events and fragments for the host.
    rx:        SyncCell<VecDeque<Queued>>,
    /// The fragments taken for the air and not yet acknowledged.
    unacked:   SyncCell<usize>,
}

/// What the link layer holds for the host, as [`Link::next`] hands it out.
enum Queued {
    /// A received fragment.
    Acl(Box<AclIn>),
    /// An event.
    Event(Event),
}

/// How the Passkey Entry pairing on a link with a Just Works bond ends in
/// [`passkey_entry_replaces_a_just_works_bond_only_with_its_own_key`].
#[cfg(feature = "passkey")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refresh {
    /// The refresh, started before our check, gets the bond's key, and the
    /// central's identity keys follow.
    BondThenKeys,
    /// The refresh gets the bond's key, and nothing follows.
    BondThenNothing,
    /// The central's key refresh, started after our `DHKey` check, gets the
    /// pairing's key.
    Pairing,
}

impl MockLink {
    /// Acknowledges every fragment on the air.
    fn ack(&self) {
        self.unacked.set(0);
        self.room.set(true);
    }

    /// The time passes by `millis`.
    fn advance(&self, millis: u64) { self.now.set(self.now.get().strict_add(millis)); }

    /// The calls so far, forgotten.
    fn calls(&self) -> Vec<Seen> { mem::take(&mut *self.calls.borrow_mut()) }

    /// A central connects from `peer`, resolved to `identity`, to our
    /// address `local`, answering the advertising that runs, directed or
    /// not.
    fn connect(&self, peer: Peer, identity: Option<Peer>, local: Peer) -> Epoch {
        let epoch = Epoch::for_test(self.epoch.get().strict_add(1));
        self.epoch.set(self.epoch.get().strict_add(1));
        self.connected.set(true);
        let mut info = Info::for_test(epoch, peer, identity, local, ConnectionParams::new(24, 0, 72));
        info.directed = self.directing.get();
        self.info.set(Some(info));
        self.event(Event::Connected(epoch));
        epoch
    }

    /// The central receives what was queued, acknowledges it and returns
    /// the PDUs it makes.
    fn deliver(&self) -> Vec<(Channel, Vec<u8>)> {
        let mut reassembly = Reassembly::new();
        let mut pdus = Vec::new();
        for (start, fragment) in self.transmit() {
            if let Some(pdu) = reassembly.push(start, false, &fragment) {
                pdus.push((pdu.channel, pdu.payload.to_vec()));
            }
        }
        self.ack();
        pdus
    }

    /// The link ends for `reason`.
    fn disconnect_link(&self, reason: u8) {
        self.connected.set(false);
        self.info.set(None);
        self.queue.borrow_mut().clear();
        self.unacked.set(0);
        self.room.set(true);
        self.event(Event::Disconnected(reason));
    }

    /// The link layer reports `event`.
    fn event(&self, event: Event) { self.rx.borrow_mut().push_back(Queued::Event(event)); }

    /// Makes `call`, recorded as `seen`, of [`Self::air`] too, which must
    /// take it.
    #[cfg(feature = "directed-advertising")]
    fn mirror_call(&self, call: Call<'_>, seen: Seen) {
        let air = link::Link::new(&self.air);
        let result = match call {
            Call::Advertise { adv, params, scan } => {
                let fill = |bytes: &mut [u8]| {
                    self.draws.set(self.draws.get().strict_add(1));
                    bytes.fill(self.draws.get());
                };
                air.advertise_drawn(&params, (adv, scan), fill, software)
            },
            other @ (Call::AcceptListAdd(_)
            | Call::AcceptListClear
            | Call::AddPeer { identity: _, local_irk: _, peer_irk: _ }
            | Call::ClearPeers
            | Call::SetAddressResolution(_)
            | Call::SetIdentity(_)
            | Call::SetPrivacyMode { device: _, identity: _ }
            | Call::SetRpaTimeout(_)
            | Call::StopAdvertising) => air.call(other),
        };
        assert_eq!(result, Ok(()), "the link layer refused {seen:?}");
    }

    /// A link layer with four places and no link.
    fn new() -> Self {
        Self {
            calls: SyncCell::new(Vec::new()),
            capacity: SyncCell::new(4),
            connected: SyncCell::new(false),
            #[cfg(feature = "directed-advertising")]
            air: link::Shared::new(),
            #[cfg(feature = "directed-advertising")]
            draws: SyncCell::new(0),
            #[cfg(feature = "directed-advertising")]
            mirror: SyncCell::new(false),
            directing: SyncCell::new(false),
            epoch: SyncCell::new(0),
            info: SyncCell::new(None),
            now: SyncCell::new(1_000),
            queue: SyncCell::new(VecDeque::new()),
            room: SyncCell::new(false),
            rx: SyncCell::new(VecDeque::new()),
            unacked: SyncCell::new(0),
        }
    }

    /// The central sends `payload` on the channel `cid`, in fragments of 27
    /// octets, `encrypted` or not.
    fn send(&self, cid: u16, payload: &[u8], encrypted: bool) {
        let mut pdu = Vec::new();
        pdu.extend_from_slice(&assert_ok!(u16::try_from(payload.len())).to_le_bytes());
        pdu.extend_from_slice(&cid.to_le_bytes());
        pdu.extend_from_slice(payload);
        for (index, chunk) in pdu.chunks(27).enumerate() {
            self.rx.borrow_mut().push_back(Queued::Acl(Box::new(AclIn::for_test(
                index == 0,
                u32::from(encrypted),
                chunk,
            ))));
        }
    }

    /// The central sends `payload` on the security manager channel and
    /// receives what the host answers.
    #[cfg(feature = "passkey")]
    fn send_and_deliver<R, K>(&self, payload: &[u8], tasks: &mut Tasks<'_, R, K>) -> Vec<(Channel, Vec<u8>)>
    where
        R: Future,
        K: Future,
    {
        self.send(CID_SECURITY_MANAGER, payload, false);
        tasks.step();
        self.deliver()
    }

    /// The link layer takes every queued fragment for the air.
    fn transmit(&self) -> Vec<(bool, Vec<u8>)> {
        let taken: Vec<_> = self.queue.borrow_mut().drain(..).collect();
        self.unacked.set(self.unacked.get().strict_add(taken.len()));
        if !taken.is_empty() {
            self.room.set(true);
        }
        taken
    }
}

impl Control for MockLink {
    fn call(&self, call: Call<'_>) -> Result<(), link::Error> {
        let seen = match call {
            Call::AcceptListAdd(peer) => Seen::AcceptListAdd(peer),
            Call::Advertise { params, adv: _, scan: _ } => {
                if self.connected.get() {
                    return Err(link::Error::Disallowed);
                }
                self.directing.set(params.kind.is_directed());
                if params.kind.is_directed() {
                    Seen::Directed(params.peer)
                } else {
                    Seen::Advertise(params.interval, params.filter_policy)
                }
            },
            Call::StopAdvertising => {
                self.directing.set(false);
                Seen::StopAdvertising
            },
            Call::AcceptListClear
            | Call::AddPeer { identity: _, local_irk: _, peer_irk: _ }
            | Call::ClearPeers
            | Call::SetAddressResolution(_)
            | Call::SetIdentity(_)
            | Call::SetPrivacyMode { device: _, identity: _ }
            | Call::SetRpaTimeout(_) => Seen::Setup,
        };
        #[cfg(feature = "directed-advertising")]
        if self.mirror.get() {
            self.mirror_call(call, seen);
        }
        self.calls.borrow_mut().push(seen);
        Ok(())
    }
}

impl Port for MockLink {
    fn answer_ltk(&self, _epoch: Epoch, key: Option<[u8; 16]>) -> Result<(), link::Error> {
        self.calls.borrow_mut().push(Seen::Ltk(key));
        Ok(())
    }

    fn end_link(&self, epoch: Epoch, reason: u8) -> Result<(), link::Error> {
        if !self.connected.get() || self.info.get().is_none_or(|info| info.epoch != epoch) {
            return Err(link::Error::Gone);
        }
        self.calls.borrow_mut().push(Seen::Disconnect(reason));
        Ok(())
    }

    fn fragments_in_flight(&self, epoch: Epoch) -> Option<usize> {
        (self.connected.get() && self.info.get().is_some_and(|info| info.epoch == epoch))
            .then(|| self.queue.borrow().len().strict_add(self.unacked.get()))
    }

    fn link_info(&self) -> Option<Info> { self.info.get() }

    fn now(&self) -> Instant { Instant::from_millis(self.now.get()) }

    fn queue_room(&self) -> usize { self.capacity.get().strict_sub(self.queue.borrow().len()) }

    fn queue_room_returned(&self) -> impl Future<Output = ()> {
        poll_fn(|_| if self.room.replace(false) { Poll::Ready(()) } else { Poll::Pending })
    }

    fn receive(&self, acl: &mut AclIn) -> impl Future<Output = Rx> {
        poll_fn(move |_| {
            let next = self.rx.borrow_mut().pop_front();
            match next {
                Some(Queued::Acl(fragment)) => {
                    *acl = *fragment;
                    Poll::Ready(Rx::Acl)
                },
                Some(Queued::Event(event)) => Poll::Ready(Rx::Event(event)),
                None => Poll::Pending,
            }
        })
    }

    fn send_fragment(&self, epoch: Epoch, start: bool, fragment: &[u8]) -> Result<(), link::Error> {
        if !self.connected.get() || self.info.get().is_none_or(|info| info.epoch != epoch) {
            return Err(link::Error::Gone);
        }
        let mut queue = self.queue.borrow_mut();
        if queue.len() >= self.capacity.get() {
            return Err(link::Error::Full);
        }
        queue.push_back((start, fragment.to_vec()));
        drop(queue);
        Ok(())
    }

    fn set_latency_hold(&self, hold: bool) { self.calls.borrow_mut().push(Seen::Hold(hold)); }

    fn sleep_until(&self, deadline: Instant) -> impl Future<Output = ()> {
        poll_fn(move |_| if self.now() >= deadline { Poll::Ready(()) } else { Poll::Pending })
    }
}

/// The application's side of the table: a battery level of 90 %.
struct App;

impl Handler for App {
    fn read(&self, id: ValueId, out: &mut [u8]) -> Result<usize, AttError> {
        *out.first_mut().ok_or(AttError::UNLIKELY_ERROR)? = battery_level(id);
        Ok(1)
    }

    fn write(&self, _id: ValueId, _data: &[u8], _with_response: bool) -> Result<(), AttError> {
        Err(AttError::WRITE_NOT_PERMITTED)
    }
}

/// An application whose read of a dynamic value asks its [`Conn`] for the
/// link's information, against the contract of [`Handler`]: the host runs
/// it while it holds its own state.
struct Reentrant<'conn>(Conn<'conn, MockLink>);

impl Handler for Reentrant<'_> {
    fn read(&self, id: ValueId, out: &mut [u8]) -> Result<usize, AttError> {
        let _info = self.0.info();
        App.read(id, out)
    }

    fn write(&self, id: ValueId, data: &[u8], with_response: bool) -> Result<(), AttError> {
        App.write(id, data, with_response)
    }
}

/// The host's two tasks, polled by hand.
struct Tasks<'future, R, K> {
    /// [`Host::crypto`].
    crypto: Pin<&'future mut K>,
    /// [`Host::run`].
    run:    Pin<&'future mut R>,
}

impl<R: Future, K: Future> Tasks<'_, R, K> {
    /// Runs both tasks until neither has anything left to do.
    fn step(&mut self) {
        for _ in 0_i32..4_i32 {
            assert!(poll(self.run.as_mut()).is_pending());
            assert!(poll(self.crypto.as_mut()).is_pending());
        }
    }
}

/// Software AES-128 in place of the ECB.
#[cfg(feature = "directed-advertising")]
fn software(key: [u8; 16], block: [u8; 16]) -> [u8; 16] { Software.encrypt(key, block) }

/// The battery level, 90 %, the value `id` the host reads must be.
fn battery_level(id: ValueId) -> u8 {
    assert_eq!(id, example::BATTERY_LEVEL_VALUE);
    90
}

/// Polls `future` once.
fn poll<F>(future: Pin<&mut F>) -> Poll<F::Output>
where
    F: Future,
{
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Polls `future` once: its output, `None` if it is not ready.
fn ready_output<F>(future: Pin<&mut F>) -> Option<F::Output>
where
    F: Future,
{
    match poll(future) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// The host over a stand-in link layer, with the example table.
fn host(unclaimed: Unclaimed) -> Host<MockLink> {
    Host::new(MockLink::new(), &example::DB, Config::new(Some(example::PARAMS), unclaimed))
}

/// Our identity in generation `generation`.
fn identity(generation: u32) -> identity::Local {
    identity::Local::derive(&Software, &DeviceSecret::new([0x11; 16], [0x22; 16]), Variant::new(0, generation))
}

/// A bond with the central of the SMP tests, made under `identity`, with
/// the battery's and the keyboard's notifications on.
fn bond(identity: &identity::Local) -> Bond {
    let mut bond = Bond::new(
        IdentityAddress::valid(Peer::new(CENTRAL_IDENTITY, false)),
        Some(CENTRAL_IRK),
        [0x5C; 16],
        identity.variant(),
        &example::DB,
    );
    bond.cccd = 0b0101;
    bond
}

/// One ATT request, encrypted, and its response.
fn request<R, K>(link: &MockLink, tasks: &mut Tasks<'_, R, K>, pdu: &[u8]) -> Vec<u8>
where
    R: Future,
    K: Future,
{
    link.send(CID_ATT, pdu, true);
    tasks.step();
    let mut pdus = link.deliver();
    assert_eq!(pdus.len(), 1, "one response");
    let (channel, response) = pdus.remove(0);
    assert_eq!(channel, Channel::Att);
    response
}

/// A Read Request for `handle`.
fn read(handle: u16) -> [u8; 3] {
    let [handle0, handle1] = handle.to_le_bytes();
    [0x0A, handle0, handle1]
}

/// The Write Request that enables the notifications of `characteristic`,
/// whose configuration descriptor follows its value.
fn enable(characteristic: Char) -> [u8; 5] {
    let [handle0, handle1] = characteristic.handle().strict_add(1).to_le_bytes();
    [0x12, handle0, handle1, 0x01, 0x00]
}

/// One PDU of the security manager from the central, and ours in answer.
fn smp<R, K>(link: &MockLink, tasks: &mut Tasks<'_, R, K>, pdu: &[u8], encrypted: bool) -> Vec<Vec<u8>>
where
    R: Future,
    K: Future,
{
    link.send(CID_SECURITY_MANAGER, pdu, encrypted);
    tasks.step();
    link.deliver()
        .into_iter()
        .map(|(channel, payload)| {
            assert_eq!(channel, Channel::SecurityManager);
            payload
        })
        .collect()
}

/// Discovery of the example table as `BlueZ` runs it on an encrypted link,
/// each answer compared octet for octet, up to the configuration of the
/// battery and of the first two reports.
fn discover<R, K>(link: &MockLink, tasks: &mut Tasks<'_, R, K>)
where
    R: Future,
    K: Future,
{
    // Discovery as BlueZ runs it, encrypted. With `att-mtu` the ATT MTU
    // becomes 65.
    #[cfg(not(feature = "att-mtu"))]
    assert_eq!(request(link, tasks, &[0x02, 0x05, 0x02]), [0x03, 0x17, 0x00]);
    #[cfg(feature = "att-mtu")]
    assert_eq!(request(link, tasks, &[0x02, 0x05, 0x02]), [0x03, 0x41, 0x00]);
    // The Server Supported Features: none, or with `eatt` EATT at handle
    // 14.
    #[cfg(not(feature = "eatt"))]
    assert_eq!(request(link, tasks, &[0x08, 0x01, 0x00, 0xFF, 0xFF, 0x3A, 0x2B]), [0x01, 0x08, 0x01, 0x00, 0x0A]);
    #[cfg(feature = "eatt")]
    assert_eq!(request(link, tasks, &[0x08, 0x01, 0x00, 0xFF, 0xFF, 0x3A, 0x2B]), [0x09, 0x03, 0x0E, 0x00, 0x01]);
    // The primary services: three, or with `att-mtu` all five, in two
    // fragments.
    let mut services = vec![0x11, 0x06];
    let shift = example::EATT_SHIFT;
    let groups = [
        (1, 7, 0x1800_u16),
        (8, 10 + shift, 0x1801),
        (11 + shift, 14 + shift, 0x180F),
        (15 + shift, 17 + shift, 0x180A),
        (18 + shift, 36 + shift, 0x1812),
    ];
    for &(start, end, uuid) in groups.get(..if cfg!(feature = "att-mtu") { 5 } else { 3 }).unwrap_or_default() {
        services.extend([start.to_le_bytes(), end.to_le_bytes(), uuid.to_le_bytes()].concat());
    }
    assert_eq!(request(link, tasks, &[0x10, 0x01, 0x00, 0xFF, 0xFF, 0x00, 0x28]), services);
    assert_eq!(request(link, tasks, &read(example::BATTERY_LEVEL.handle())), [0x0B, 90]);
    #[cfg(not(feature = "att-mtu"))]
    let report_map = request(link, tasks, &read(22 + shift));
    #[cfg(not(feature = "att-mtu"))]
    assert_eq!(report_map.get(1..), Some(&example::REPORT_MAP[..22]));
    // With `att-mtu` the Read Response holds 64 octets of the Report Map:
    // with the L2CAP header, three fragments of 27, 27 and 15 octets, or with
    // `data-length` one of 69.
    #[cfg(feature = "att-mtu")]
    let pdu: Vec<u8> = {
        link.send(CID_ATT, &read(22 + shift), true);
        tasks.step();
        let fragments = link.transmit();
        link.ack();
        let lengths: Vec<_> = fragments.iter().map(|entry| (entry.0, entry.1.len())).collect();
        let split: &[(bool, usize)] =
            if cfg!(feature = "data-length") { &[(true, 69)] } else { &[(true, 27), (false, 27), (false, 15)] };
        assert_eq!(lengths, split);
        fragments.into_iter().flat_map(|(_, fragment)| fragment).collect()
    };
    #[cfg(feature = "att-mtu")]
    assert_eq!(pdu, [&[65, 0x00, 0x04, 0x00, 0x0B][..], &example::REPORT_MAP[..64]].concat());
    // The input reports need the encryption, which the request had.
    assert_eq!(request(link, tasks, &read(example::KEYBOARD.handle())), [0x0B, 0, 0, 0, 0, 0, 0, 0, 0]);
    // The configuration of the battery and of the three reports: the bond
    // takes it.
    for characteristic in [example::BATTERY_LEVEL, example::KEYBOARD, example::CONSUMER] {
        assert_eq!(request(link, tasks, &enable(characteristic)), [0x13]);
    }
}

/// The Just Works pairing of a Linux central with the host of `link` on
/// its first connection, to our address `local`, octet for octet up to our
/// `DHKey` check: the central, with the keys.
fn pair_first<R, K>(
    link: &MockLink,
    tasks: &mut Tasks<'_, R, K>,
    multiplications: &SyncCell<u32>,
    local: Peer,
) -> Central
where
    R: Future,
    K: Future,
{
    let mut central = Central::new(linux_request(true, true), local);
    let response = smp(link, tasks, &central.request, false);
    assert_eq!(response, [vec![0x02, 0x03, 0x00, 0x09, 0x10, 0x02, 0x02]]);
    let answer = smp(link, tasks, &central.public_key(), false);
    assert_eq!(answer.len(), 2);
    central.take_public_key(answer.first().map_or(&[][..], Vec::as_slice));
    central.take_confirm(answer.get(1).map_or(&[][..], Vec::as_slice));
    // The Diffie-Hellman job ran once both went out.
    assert_eq!(multiplications.get(), 2);
    let random = smp(link, tasks, &central.random(), false);
    central.take_random(random.first().map_or(&[][..], Vec::as_slice));
    let check = central.check();
    assert_eq!(smp(link, tasks, &check, false), [central.expected_check().to_vec()]);
    central
}

#[test]
fn a_first_connection_pairs_discovers_and_asks_for_the_parameters() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));

    // Pairable advertising waits for the key pair, made at once.
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), []);
    tasks.step();
    assert_eq!(multiplications.get(), 1);
    assert!(poll(advertise.as_mut()).is_pending());
    let calls = link.calls();
    assert_eq!(calls.first(), Some(&Seen::StopAdvertising));
    assert_eq!(calls.last(), Some(&Seen::Advertise(32, 0)));

    // A Linux central connects from its public address to our private one.
    let local = local_rpa();
    let epoch = link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    assert_eq!(conn.epoch(), epoch);
    assert_eq!(link.calls(), [Seen::Hold(true)]);
    assert_eq!(conn.security(), Some(super::gatt::Sec::Open));

    // The pairing, against the reference central, octet for octet.
    let central = pair_first(link, &mut tasks, &multiplications, local);

    // The link layer asks for the key: the pairing's, least significant
    // octet first.
    let mut ltk = central.ltk;
    ltk.reverse();
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(Some(ltk))]);

    // Encrypted: our identity keys go out, then the central's arrive.
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    let keys = link.deliver();
    let mut info = vec![0x08];
    info.extend_from_slice(&identity.irk());
    let mut address = vec![0x09, 0x01];
    address.extend_from_slice(&identity.address());
    assert_eq!(keys, [(Channel::SecurityManager, info), (Channel::SecurityManager, address)]);
    assert_eq!(smp(link, &mut tasks, &pdu::<17>(0x08, &CENTRAL_IRK), true), Vec::<Vec<u8>>::new());
    let mut central_identity = [0x09, 0x00, 0, 0, 0, 0, 0, 0];
    central_identity[2..].copy_from_slice(&CENTRAL_IDENTITY);
    assert_eq!(smp(link, &mut tasks, &central_identity, true), Vec::<Vec<u8>>::new());

    assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: false });
    let ConnEvent::Bonded(bond) = ({
        let value = next!(conn);
        assert!(matches!(value, ConnEvent::Bonded(_)), "no bond");
        value
    }) else {
        return;
    };
    assert_eq!(bond.peer.peer(), Peer::new(CENTRAL_IDENTITY, false));
    assert_eq!(bond.peer_irk, Some(CENTRAL_IRK));
    assert_eq!(bond.ltk, ltk);
    assert_eq!(bond.local, identity.variant());
    assert_eq!(bond.cccd, 0);
    // The stored form gives the same bond back.
    assert!(Bond::from_bytes(&bond.to_bytes()) == Some(bond));
    assert!(poll(pin!(conn.next())).is_pending());

    discover(link, &mut tasks);
    // The last input report's: its Write Response goes on the air, and
    // the central does not acknowledge it yet.
    link.send(CID_ATT, &enable(example::MOUSE), true);
    tasks.step();
    assert_eq!(link.transmit().len(), 1);
    let ConnEvent::BondUpdated(updated) = ({
        let value = next!(conn);
        assert!(matches!(value, ConnEvent::BondUpdated(_)), "no update");
        value
    }) else {
        return;
    };
    assert_eq!(updated.cccd, 0b0101_0101);
    assert!(poll(pin!(conn.next())).is_pending());

    // The latency is held until the central has that response and ATT has
    // been idle for 100 ms since it was queued.
    link.advance(200);
    tasks.step();
    assert_eq!(link.calls(), []);
    link.ack();
    tasks.step();
    assert_eq!(link.calls(), [Seen::Hold(false)]);
    assert_eq!(next!(conn), ConnEvent::Ready);

    // The parameters are asked for once ATT has been idle for 1.5 s: the
    // same as the table's preferred ones.
    link.advance(1299);
    tasks.step();
    assert_eq!(link.deliver(), []);
    link.advance(1);
    tasks.step();
    let request = link.deliver();
    assert_eq!(request, [(Channel::Signalling, vec![0x12, 0x01, 0x08, 0x00, 12, 0, 12, 0, 30, 0, 0x58, 0x02])]);
    link.send(CID_SIGNALLING, &[0x13, 0x01, 0x02, 0x00, 0x00, 0x00], false);
    link.event(Event::ParamsUpdated { params: ConnectionParams::new(12, 30, 600), status: 0 });
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::ParamsUpdated(ConnectionParams::new(12, 30, 600)));
    link.advance(60_000);
    tasks.step();
    assert!(link.deliver().is_empty(), "asked once per link");

    // A report goes out as one fragment.
    let report = [0, 0, 0x4B, 0, 0, 0, 0, 0];
    assert_eq!(ready!(pin!(conn.notify(example::KEYBOARD, &report))), Ok(()));
    let mut notification = vec![0x1B];
    notification.extend_from_slice(&example::KEYBOARD.handle().to_le_bytes());
    notification.extend_from_slice(&report);
    assert_eq!(link.deliver(), [(Channel::Att, notification)]);

    // The end of the link.
    link.disconnect_link(0x13);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x13));
    assert_eq!(link.calls(), [Seen::Hold(false)]);
    assert_eq!(ready!(pin!(conn.notify(example::KEYBOARD, &report))), Err(NotifyError::Disconnected));
    assert_eq!(multiplications.get(), 2);
}

#[test]
fn a_reconnection_encrypts_with_the_bond_and_restores_its_subscriptions() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let bond = bond(&identity);
    let advertising = assert_ok!(example::advertising(Mode::Reconnect(&bond), None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(multiplications.get(), 0, "a reconnection never makes a key pair");
    let calls = link.calls();
    assert!(calls.contains(&Seen::AcceptListAdd(bond.peer.peer())));
    assert_eq!(calls.last(), Some(&Seen::Advertise(32, 3)));
    link.connect(Peer::new([1, 2, 3, 4, 5, 0x45], true), Some(bond.peer.peer()), local_rpa());
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    assert_eq!(link.calls(), [Seen::Hold(true)]);

    // Before the encryption the bond's subscriptions are not the link's:
    // nothing is notified.
    assert!(!conn.is_subscribed(example::BATTERY_LEVEL));
    assert!(!conn.is_subscribed(example::KEYBOARD));
    assert_eq!(conn.try_notify(example::BATTERY_LEVEL, &[50]), Err(NotifyError::NotSubscribed));
    assert!(conn.try_notify(example::KEYBOARD, &[0; 8]).is_err());
    assert_eq!(link.deliver(), []);

    // Only EDIV 0 and Rand 0 get the bond's key. Another request gets
    // none, which with the feature `key-missing` ends the link instead
    // (a_reconnection_without_the_bond_s_key_ends_at_once).
    #[cfg(not(feature = "key-missing"))]
    for rand in [[0; 8], [0, 0, 0, 0, 0, 0, 0, 1]] {
        let ediv = if rand == [0; 8] { 0x1234 } else { 0 };
        link.event(Event::LtkRequest { ediv, rand });
        tasks.step();
        assert_eq!(link.calls(), [Seen::Ltk(None)]);
    }
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(Some(bond.ltk))]);

    // An encrypted request that overtakes the encryption event is served
    // as encrypted, with the bond's subscriptions restored.
    assert_eq!(request(link, &mut tasks, &read(example::KEYBOARD.handle().strict_add(1))), [0x0B, 0x01, 0x00]);
    assert_eq!(request(link, &mut tasks, &read(example::BATTERY_LEVEL.handle().strict_add(1))), [0x0B, 0x01, 0x00]);
    assert!(conn.is_subscribed(example::KEYBOARD));
    assert!(!conn.is_subscribed(example::MOUSE));
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: true });

    // BlueZ writes the same configuration again: the bond keeps it, and the
    // application has nothing to store.
    for characteristic in [example::BATTERY_LEVEL, example::KEYBOARD] {
        assert_eq!(request(link, &mut tasks, &enable(characteristic)), [0x13]);
    }
    assert!(poll(pin!(conn.next())).is_pending());
    // A report on the restored subscription.
    assert_eq!(conn.try_notify(example::KEYBOARD, &[0; 8]), Ok(()));
    assert_eq!(conn.try_notify(example::MOUSE, &[0; 5]), Err(NotifyError::NotSubscribed));
    assert_eq!(link.deliver().len(), 1);
}

#[test]
fn only_the_bonded_central_gets_the_bond_s_key() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let bond = bond(&identity);
    let advertising = assert_ok!(example::advertising(Mode::Reconnect(&bond), None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    link.calls();
    // Another central, which the link layer did not resolve.
    link.connect(Peer::new([9, 9, 9, 9, 9, 0xC9], true), None, local_rpa());
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    tasks.step();
    #[cfg(not(feature = "key-missing"))]
    assert_eq!(link.calls(), [Seen::Hold(true), Seen::Ltk(None)]);
    #[cfg(feature = "key-missing")]
    assert_eq!(link.calls(), [Seen::Hold(true), Seen::Ltk(None), Seen::Disconnect(0x05)]);
    #[cfg(feature = "key-missing")]
    assert_eq!(next!(conn), ConnEvent::KeyMissing);
    // Its encrypted requests are not served as encrypted, as no key of
    // ours made them.
    let keyboard = example::KEYBOARD.handle().to_le_bytes();
    assert_eq!(request(link, &mut tasks, &read(example::KEYBOARD.handle())), [
        0x01,
        0x0A,
        keyboard[0],
        keyboard[1],
        0x0F
    ]);
    // The bonded central, connected from its identity address in device
    // privacy, does get it.
    link.disconnect_link(0x13);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x13));
    let mut readvertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(readvertise.as_mut()).is_pending());
    link.connect(bond.peer.peer(), None, local_rpa());
    tasks.step();
    let _conn = assert_ok!(ready!(readvertise.as_mut()));
    link.calls();
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(Some(bond.ltk))]);
    assert_eq!(multiplications.get(), 0);
}

#[test]
fn notifications_keep_two_in_flight_and_one_place_free() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);

    // Two may be in flight, no third.
    assert_eq!(conn.try_notify(example::KEYBOARD, &[1; 8]), Ok(()));
    assert_eq!(conn.try_notify(example::KEYBOARD, &[2; 8]), Ok(()));
    assert_eq!(conn.try_notify(example::KEYBOARD, &[3; 8]), Err(NotifyError::Busy));
    // On the air, still unacknowledged: still two in flight.
    assert_eq!(link.transmit().len(), 2);
    assert_eq!(conn.try_notify(example::KEYBOARD, &[3; 8]), Err(NotifyError::Busy));

    // A waiting notification goes out when the acknowledgement returns
    // room, which wakes the run task.
    let mut notify = pin!(conn.notify(example::KEYBOARD, &[3; 8]));
    assert!(poll(notify.as_mut()).is_pending());
    tasks.step();
    assert!(poll(notify.as_mut()).is_pending());
    link.ack();
    tasks.step();
    assert_eq!(ready!(notify.as_mut()), Ok(()));
    assert_eq!(link.deliver().len(), 1);

    // One place of the link layer's queue stays for the responses: with
    // one free, a notification waits even with nothing in flight.
    link.capacity.set(2);
    link.queue.borrow_mut().push_back((true, vec![0; 4]));
    link.unacked.set(0);
    assert_eq!(link.fragments_in_flight(conn.epoch()), Some(1));
    assert_eq!(conn.try_notify(example::KEYBOARD, &[4; 8]), Err(NotifyError::Busy));
    // An ATT response still takes that place.
    assert_eq!(request_queued(link, &mut tasks, &[0x0A, 0x0D, 0x00]), 2);
    link.deliver();
    assert_eq!(conn.try_notify(example::KEYBOARD, &[4; 8]), Ok(()));
    assert_eq!(multiplications.get(), 0);
}

#[test]
fn a_depth_of_three_queues_a_third_notification() {
    let host = Host::new(
        MockLink::new(),
        &example::DB,
        Config::new(Some(example::PARAMS), Unclaimed::Keep).with_notify_depth(3),
    );
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    // Two movement reports wait for the event; the key report is queued
    // behind them (on the nRF52 chips it can go out in the same event).
    assert_eq!(conn.try_notify(example::KEYBOARD, &[1; 8]), Ok(()));
    assert_eq!(conn.try_notify(example::KEYBOARD, &[2; 8]), Ok(()));
    assert_eq!(conn.try_notify(example::KEYBOARD, &[3; 8]), Ok(()));
    assert_eq!(conn.try_notify(example::KEYBOARD, &[4; 8]), Err(NotifyError::Busy));
    // One place of the four stays free for an ATT response.
    assert_eq!(link.queue_room(), 1);
    assert_eq!(request_queued(link, &mut tasks, &[0x0A, 0x0D, 0x00]), 4);
    assert_eq!(link.deliver().len(), 4);
    // A smaller queue bounds the depth too: one place stays free.
    link.capacity.set(2);
    assert_eq!(conn.try_notify(example::KEYBOARD, &[5; 8]), Ok(()));
    assert_eq!(conn.try_notify(example::KEYBOARD, &[6; 8]), Err(NotifyError::Busy));
    assert_eq!(multiplications.get(), 0);
}

#[test]
fn a_depth_of_zero_is_one() {
    assert_eq!(Config::new(None, Unclaimed::Keep).notify_depth, super::engine::NOTIFY_DEPTH);
    assert_eq!(Config::new(None, Unclaimed::Keep).with_notify_depth(0).notify_depth, 1);
    // A depth set to zero in the field still lets one notification go out.
    let mut config = Config::new(Some(example::PARAMS), Unclaimed::Keep);
    config.notify_depth = 0;
    let host = Host::new(MockLink::new(), &example::DB, config);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    assert_eq!(conn.try_notify(example::KEYBOARD, &[1; 8]), Ok(()));
    assert_eq!(conn.try_notify(example::KEYBOARD, &[2; 8]), Err(NotifyError::Busy));
    assert_eq!(multiplications.get(), 0);
}

/// Sends an ATT request and returns how many fragments the link layer's
/// queue then holds.
fn request_queued<R, K>(link: &MockLink, tasks: &mut Tasks<'_, R, K>, pdu: &[u8]) -> usize
where
    R: Future,
    K: Future,
{
    link.send(CID_ATT, pdu, true);
    tasks.step();
    link.queue.borrow().len()
}

#[test]
fn a_received_fragment_is_overwritten_once_taken() {
    let host = host(Unclaimed::Keep);
    let mut device = Device(0x0123_4567_89AB_CDEF);
    // A Pairing Request, whole in one fragment.
    let mut fragment = vec![7, 0, 6, 0, 0x01];
    fragment.extend_from_slice(&linux_request(true, true));
    let mut acl = AclIn::for_test(true, 1, &fragment);
    host.receive(Rx::Acl, &mut acl, &App, &mut device);
    assert_eq!(acl.payload(), &[0_u8; 0]);
    assert!(!acl.start());
    assert!(!acl.encrypted());
}

#[test]
#[should_panic(expected = "locked from multiple contexts")]
fn a_handler_that_calls_into_the_host_panics_rather_than_borrowing_the_state_twice() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    let mut device = Device(0x0123_4567_89AB_CDEF);
    let epoch = link.connect(Peer::new(CENTRAL_ADDRESS, true), None, local_rpa());
    let app = Reentrant(Conn { epoch, host: &host });
    let mut acl = AclIn::EMPTY;
    host.receive(Rx::Event(Event::Connected(epoch)), &mut acl, &app, &mut device);
    let [handle0, handle1] = example::BATTERY_LEVEL.handle().to_le_bytes();
    let mut request = AclIn::for_test(true, 0, &[3, 0, 4, 0, 0x0A, handle0, handle1]);
    host.receive(Rx::Acl, &mut request, &app, &mut device);
}

#[test]
fn output_waiting_for_room_goes_out_when_the_link_layer_takes_a_fragment() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    let local = local_rpa();
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let _conn = assert_ok!(ready!(advertise.as_mut()));
    let mut central = Central::new(linux_request(true, true), local);
    smp(link, &mut tasks, &central.request, false);

    // Our public key and confirm value take four fragments, or with
    // `data-length` two; half of them fit.
    let half = if cfg!(feature = "data-length") { 1 } else { 2 };
    link.capacity.set(half);
    link.send(CID_SECURITY_MANAGER, &central.public_key(), false);
    tasks.step();
    assert_eq!(link.queue.borrow().len(), half);
    // Nothing arrives from the central: only the room the link layer
    // returns wakes the run task, which queues the rest.
    let first = link.transmit();
    tasks.step();
    let second = link.transmit();
    assert_eq!((first.len(), second.len()), (half, half));
    link.ack();
    let mut reassembly = Reassembly::new();
    let pdus: Vec<Vec<u8>> = first
        .iter()
        .chain(&second)
        .filter_map(|entry| reassembly.push(entry.0, false, &entry.1).map(|pdu| pdu.payload.to_vec()))
        .collect();
    assert_eq!(pdus.len(), 2);
    central.take_public_key(assert_some!(pdus.first()));
    central.take_confirm(assert_some!(pdus.get(1)));
    assert_eq!(multiplications.get(), 2);
}

#[test]
fn a_link_not_encrypted_in_time_ends_with_an_authentication_failure() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let bond = bond(&identity);
    let advertising = assert_ok!(example::advertising(Mode::Reconnect(&bond), None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    link.connect(Peer::new([1, 2, 3, 4, 5, 0x45], true), Some(bond.peer.peer()), local_rpa());
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    // The reconnection schedule gives the central 20 s.
    link.advance(19_999);
    tasks.step();
    assert_eq!(link.calls(), []);
    link.advance(1);
    tasks.step();
    assert_eq!(link.calls(), [Seen::Disconnect(0x05)]);
    // The latency is never released by discovery: the end of the link does.
    link.disconnect_link(0x16);
    tasks.step();
    assert_eq!(link.calls(), [Seen::Hold(false)]);
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x16));
    assert_eq!(multiplications.get(), 0);
}

#[test]
fn a_pairing_that_stalls_times_out_and_a_failed_one_ends_once_flushed() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let local = local_rpa();

    // A central that stops after the Pairing Request: 30 s later the
    // pairing times out and the link ends.
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    let central = Central::new(linux_request(true, true), local);
    assert_eq!(smp(link, &mut tasks, &central.request, false).len(), 1);
    link.advance(29_999);
    tasks.step();
    assert_eq!(link.calls(), []);
    link.advance(1);
    tasks.step();
    assert_eq!(link.calls(), [Seen::Disconnect(0x13)]);
    link.disconnect_link(0x16);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x16));
    // The waiting interval of Repeated Attempts passes.
    link.advance(2_000);

    // A central whose request lacks Secure Connections: our Pairing Failed
    // goes out, and the link ends once it was acknowledged.
    let mut refused_call = pin!(host.advertise(&advertising, &identity));
    assert!(poll(refused_call.as_mut()).is_pending());
    tasks.step();
    assert!(poll(refused_call.as_mut()).is_pending());
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let refused_conn = assert_ok!(ready!(refused_call.as_mut()));
    link.calls();
    link.send(CID_SECURITY_MANAGER, &[0x01, 0x04, 0x00, 0x05, 0x10, 0x07, 0x07], false);
    tasks.step();
    assert!(link.calls().is_empty(), "not before the Pairing Failed was acknowledged");
    let failed = link.deliver();
    assert_eq!(failed, [(Channel::SecurityManager, vec![0x05, 0x03])]);
    tasks.step();
    assert_eq!(link.calls(), [Seen::Disconnect(0x05)]);
    assert_eq!(next!(refused_conn), ConnEvent::PairingFailed(super::smp::Reason::AUTHENTICATION_REQUIREMENTS));
    // One key pair served both links: the first pairing never used it.
    assert_eq!(multiplications.get(), 1);
}

#[test]
fn a_pairing_failed_that_is_never_acknowledged_ends_the_link_after_a_second() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local_rpa());
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    // A request without Secure Connections; our Pairing Failed goes on the
    // air and the central never acknowledges it.
    link.send(CID_SECURITY_MANAGER, &[0x01, 0x04, 0x00, 0x05, 0x10, 0x07, 0x07], false);
    tasks.step();
    assert_eq!(link.transmit(), [(true, vec![2, 0, 6, 0, 0x05, 0x03])]);
    link.advance(999);
    tasks.step();
    assert_eq!(link.calls(), []);
    link.advance(1);
    tasks.step();
    assert_eq!(link.calls(), [Seen::Disconnect(0x05)]);
    assert_eq!(next!(conn), ConnEvent::PairingFailed(super::smp::Reason::AUTHENTICATION_REQUIREMENTS));
    assert_eq!(multiplications.get(), 1);
}

#[test]
fn a_pairing_failed_from_the_central_ends_the_link_at_once() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    let local = local_rpa();
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    let central = Central::new(linux_request(true, true), local);
    assert_eq!(smp(link, &mut tasks, &central.request, false).len(), 1);
    // The central gives up: never answered, and the link ends.
    assert_eq!(smp(link, &mut tasks, &[0x05, 0x08], false), Vec::<Vec<u8>>::new());
    assert_eq!(link.calls(), [Seen::Disconnect(0x05)]);
    assert_eq!(next!(conn), ConnEvent::PairingFailed(super::smp::Reason::UNSPECIFIED));
    assert_eq!(multiplications.get(), 1);
}

#[test]
fn a_pairing_request_soon_after_a_failed_pairing_gets_repeated_attempts() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let local = local_rpa();
    let central = Central::new(linux_request(true, true), local);
    // The first attempt fails after the public keys, the user mistyped; the
    // second, 1.5 s later on a new link, comes within the waiting interval;
    // the third after it.
    for (attempt, answer) in [(0_u8, 0x02_u8), (1, 0x05), (2, 0x02)] {
        let mut advertise = pin!(host.advertise(&advertising, &identity));
        assert!(poll(advertise.as_mut()).is_pending());
        tasks.step();
        assert!(poll(advertise.as_mut()).is_pending());
        link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
        tasks.step();
        let conn = assert_ok!(ready!(advertise.as_mut()));
        link.calls();
        let response = smp(link, &mut tasks, &central.request, false);
        assert_eq!(response.first().and_then(|pdu| pdu.first()), Some(&answer), "attempt {attempt}");
        if answer == 0x02 {
            let keys = smp(link, &mut tasks, &central.public_key(), false);
            assert_eq!(keys.first().and_then(|pdu| pdu.first()), Some(&0x0C), "attempt {attempt}");
            assert_eq!(smp(link, &mut tasks, &[0x05, 0x04], false), Vec::<Vec<u8>>::new());
            assert_eq!(next!(conn), ConnEvent::PairingFailed(super::smp::Reason::CONFIRM_VALUE_FAILED));
        } else {
            assert_eq!(response, [vec![0x05, 0x09]]);
            tasks.step();
            assert_eq!(next!(conn), ConnEvent::PairingFailed(super::smp::Reason::REPEATED_ATTEMPTS));
        }
        assert_eq!(link.calls(), [Seen::Disconnect(0x05)]);
        link.disconnect_link(0x16);
        tasks.step();
        assert_eq!(next!(conn), ConnEvent::Disconnected(0x16));
        link.advance(if attempt == 0 { 1_500 } else { 500 });
    }
    // The first key pair, and for each pairing that showed its public key
    // the Diffie-Hellman key and the refill.
    assert_eq!(multiplications.get(), 5);
}

#[test]
fn a_pairing_request_while_reconnecting_is_refused_and_ends_the_link() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let bond = bond(&identity);
    let advertising = assert_ok!(example::advertising(Mode::Reconnect(&bond), None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    link.connect(Peer::new([1, 2, 3, 4, 5, 0x45], true), Some(bond.peer.peer()), local_rpa());
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    // The bonded central lost its keys and pairs again: the slot is taken.
    let central = Central::new(linux_request(true, true), local_rpa());
    assert_eq!(smp(link, &mut tasks, &central.request, false), [vec![0x05, 0x05]]);
    tasks.step();
    assert_eq!(link.calls(), [Seen::Disconnect(0x05)]);
    assert_eq!(next!(conn), ConnEvent::PairingFailed(super::smp::Reason::PAIRING_NOT_SUPPORTED));
    link.disconnect_link(0x16);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x16));
    assert_eq!(multiplications.get(), 0);
}

#[test]
fn a_rejected_parameter_request_is_not_repeated() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    // Without input report writes, discovery is over after a second of
    // idle ATT, and the request follows half a second later.
    link.advance(1000);
    tasks.step();
    assert_eq!(link.calls(), [Seen::Hold(false)]);
    assert_eq!(next!(conn), ConnEvent::Ready);
    link.advance(500);
    tasks.step();
    let request = link.deliver();
    assert_eq!(request, [(Channel::Signalling, vec![0x12, 0x01, 0x08, 0x00, 12, 0, 12, 0, 30, 0, 0x58, 0x02])]);
    // The central refuses: the link keeps its parameters and goes on.
    link.send(CID_SIGNALLING, &[0x13, 0x01, 0x02, 0x00, 0x01, 0x00], false);
    tasks.step();
    link.advance(60_000);
    tasks.step();
    assert_eq!(link.deliver(), []);
    assert_eq!(link.calls(), []);
    #[cfg(feature = "param-requests")]
    assert_eq!(next!(conn), ConnEvent::ParamsRejected);
    assert!(poll(pin!(conn.next())).is_pending());
    assert_eq!(conn.try_notify(example::KEYBOARD, &[0; 8]), Ok(()));
    assert_eq!(multiplications.get(), 0);
}

#[test]
fn a_bond_is_reported_only_once_the_central_has_our_identity() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let local = local_rpa();
    // Acknowledged, ended, or ended while a request of the central still
    // waits for the host, which runs before the end comes.
    for (acknowledged, waiting) in [(false, false), (false, true), (true, false)] {
        let mut advertise = pin!(host.advertise(&advertising, &identity));
        assert!(poll(advertise.as_mut()).is_pending());
        tasks.step();
        assert!(poll(advertise.as_mut()).is_pending());
        link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
        tasks.step();
        let conn = assert_ok!(ready!(advertise.as_mut()));
        // BlueZ's default: the central distributes no identity of its own.
        let mut central = Central::new(linux_request(false, true), local);
        smp(link, &mut tasks, &central.request, false);
        let answer = smp(link, &mut tasks, &central.public_key(), false);
        central.take_public_key(assert_some!(answer.first()));
        central.take_confirm(assert_some!(answer.get(1)));
        let random = smp(link, &mut tasks, &central.random(), false);
        central.take_random(assert_some!(random.first()));
        smp(link, &mut tasks, &central.check(), false);
        link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
        link.event(Event::Encryption { on: true, refresh: false, status: 0 });
        tasks.step();
        // Our identity keys are on the air, not yet acknowledged.
        assert_eq!(link.transmit().len(), 2);
        assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: false });
        assert!(poll(pin!(conn.next())).is_pending());
        if acknowledged {
            link.ack();
            tasks.step();
            let ConnEvent::Bonded(bond) = ({
                let value = next!(conn);
                assert!(matches!(value, ConnEvent::Bonded(_)), "no bond");
                value
            }) else {
                return;
            };
            assert_eq!(bond.peer.peer(), Peer::new(CENTRAL_ADDRESS, false));
        } else {
            // The link ends first: the central may never have learned our
            // identity, and nothing is to be stored. A link the link layer
            // ended has nothing in flight, which acknowledges nothing, also
            // while the engine still holds it.
            if waiting {
                link.send(CID_ATT, &read(example::BATTERY_LEVEL.handle()), true);
            }
            link.disconnect_link(0x08);
            tasks.step();
            assert_eq!(next!(conn), ConnEvent::Disconnected(0x08));
        }
        link.disconnect_link(0x13);
        tasks.step();
        link.calls();
    }
    assert_eq!(multiplications.get(), 6);
}

/// The link layer counts nothing in flight on a link that ended: its
/// [`Port`] reports the link gone, which acknowledges nothing.
#[test]
fn the_link_layer_s_count_of_a_link_that_ended_is_none() {
    let shared = link::Shared::new();
    let air = link::Link::new(&shared);
    set_connected(&shared, true);
    let epoch = Epoch::for_test(1);
    assert_eq!(Port::fragments_in_flight(&air, epoch), Some(0));
    assert_eq!(Port::fragments_in_flight(&air, Epoch::for_test(2)), None);
    set_connected(&shared, false);
    assert_eq!(Port::fragments_in_flight(&air, epoch), None);
}

/// Runs a Just Works pairing of a Linux central that sends its identity,
/// its PDUs `encrypted` or not, up to our `DHKey` check, and returns the
/// long term key, least significant octet first.
fn pair_just_works<R, K>(link: &MockLink, tasks: &mut Tasks<'_, R, K>, encrypted: bool) -> [u8; 16]
where
    R: Future,
    K: Future,
{
    let mut central = Central::new(linux_request(true, true), local_rpa());
    assert_eq!(smp(link, tasks, &central.request, encrypted).len(), 1);
    let answer = smp(link, tasks, &central.public_key(), encrypted);
    assert_eq!(answer.len(), 2);
    central.take_public_key(answer.first().map_or(&[][..], Vec::as_slice));
    central.take_confirm(answer.get(1).map_or(&[][..], Vec::as_slice));
    let random = smp(link, tasks, &central.random(), encrypted);
    central.take_random(random.first().map_or(&[][..], Vec::as_slice));
    let check = central.check();
    assert_eq!(smp(link, tasks, &check, encrypted), [central.expected_check().to_vec()]);
    let mut ltk = central.ltk;
    ltk.reverse();
    ltk
}

/// Takes our identity keys and sends the central's, as the end of
/// [`pair_just_works`]'s pairing once the link is encrypted with its key.
fn exchange_identities<R, K>(link: &MockLink, tasks: &mut Tasks<'_, R, K>, identity: &identity::Local)
where
    R: Future,
    K: Future,
{
    let mut info = vec![0x08];
    info.extend_from_slice(&identity.irk());
    let mut address = vec![0x09, 0x01];
    address.extend_from_slice(&identity.address());
    assert_eq!(link.deliver(), [(Channel::SecurityManager, info), (Channel::SecurityManager, address)]);
    assert_eq!(smp(link, tasks, &pdu::<17>(0x08, &CENTRAL_IRK), true), Vec::<Vec<u8>>::new());
    let mut central_identity = [0x09, 0x00, 0, 0, 0, 0, 0, 0];
    central_identity[2..].copy_from_slice(&CENTRAL_IDENTITY);
    assert_eq!(smp(link, tasks, &central_identity, true), Vec::<Vec<u8>>::new());
}

#[test]
fn a_just_works_pairing_on_the_link_that_bonded_is_refused() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local_rpa());
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    let first = pair_just_works(link, &mut tasks, false);
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(Some(first))]);
    exchange_identities(link, &mut tasks, &identity);
    assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: false });
    assert!(matches!(next!(conn), ConnEvent::Bonded(_)), "no bond");

    // The central pairs again on the link with Just Works: the firmware may
    // have stored the first bond, or refused it, and a second key would
    // differ from the one the central then keeps.
    // The link goes on with the bond's key.
    let central = Central::new(linux_request(true, true), local_rpa());
    assert_eq!(smp(link, &mut tasks, &central.request, true), [vec![0x05, 0x03]]);
    tasks.step();
    assert_eq!(link.calls(), []);
    assert!(poll(pin!(conn.next())).is_pending(), "no second bond");
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: true, status: 0 });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(Some(first))]);
    assert_eq!(multiplications.get(), 2, "nothing is computed for the refused request");
}

#[test]
fn a_pairing_request_refused_on_an_encrypted_link_keeps_it() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    // The bonded central asks to pair on the link encrypted with the bond's
    // key: refused, as reconnection mode takes no Pairing Request, and the
    // link goes on with its key, as Zephyr's smp_error keeps it.
    let central = Central::new(linux_request(true, true), local_rpa());
    assert_eq!(smp(link, &mut tasks, &central.request, true), [vec![0x05, 0x05]]);
    link.ack();
    link.advance(super::engine::FLUSH_TIMEOUT.as_millis());
    tasks.step();
    assert!(!link.calls().iter().any(|call| matches!(call, Seen::Disconnect(_))));
    while let Poll::Ready(event) = poll(pin!(conn.next())) {
        assert!(!matches!(event, ConnEvent::PairingFailed(_) | ConnEvent::Disconnected(_)), "{event:?}");
    }
    assert_eq!(conn.try_notify(example::KEYBOARD, &[0; 8]), Ok(()));
    assert_eq!(multiplications.get(), 0);
}

#[test]
fn a_call_waits_for_a_link_the_run_task_has_not_taken_yet() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let pairing = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut dropped_call = Box::pin(host.advertise(&pairing, &identity));
    assert!(poll(dropped_call.as_mut()).is_pending());
    tasks.step();
    assert!(poll(dropped_call.as_mut()).is_pending());
    drop(dropped_call);
    link.calls();
    // A central connected to the dropped call; the run task has not read
    // the event when the application asks for reconnection.
    let epoch = link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local_rpa());
    let bond = bond(&identity);
    let reconnect = assert_ok!(example::advertising(Mode::Reconnect(&bond), None));
    let mut advertise = pin!(host.advertise(&reconnect, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    // The link from the pairing call comes back, and nothing was set up
    // for the new call under it.
    let conn = assert_ok!(ready!(advertise.as_mut()));
    assert_eq!(conn.epoch(), epoch);
    assert_eq!(link.calls(), [Seen::Hold(true)]);
    assert_eq!(multiplications.get(), 1);
}

#[test]
fn advertising_starts_again_when_a_link_ends_before_the_host_took_it() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls().last(), Some(&Seen::Advertise(32, 0)));
    // The link layer stopped advertising for a connection that failed to
    // be established before the run task read it.
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local_rpa());
    link.disconnect_link(0x3E);
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), [Seen::Advertise(32, 0)]);
    // The next central is served.
    let epoch = link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local_rpa());
    tasks.step();
    assert_eq!(assert_ok!(ready!(advertise.as_mut())).epoch(), epoch);
    assert_eq!(multiplications.get(), 1);
}

#[test]
fn a_central_that_connects_after_the_advertising_call_was_dropped_is_kept() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut dropped_call = Box::pin(host.advertise(&advertising, &identity));
    assert!(poll(dropped_call.as_mut()).is_pending());
    tasks.step();
    assert!(poll(dropped_call.as_mut()).is_pending());
    assert!(link.calls().contains(&Seen::Advertise(32, 0)));
    drop(dropped_call);
    // The dropped call stopped advertising, but a central had connected.
    assert_eq!(link.calls(), [Seen::StopAdvertising]);
    let epoch = link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local_rpa());
    tasks.step();
    assert_eq!(link.calls(), [Seen::Hold(true)]);
    // The next call returns it without advertising.
    let conn = assert_ok!(ready!(pin!(host.advertise(&advertising, &identity))));
    assert_eq!(conn.epoch(), epoch);
    assert_eq!(link.calls(), []);
    // A second call while it exists is refused.
    assert!(matches!(ready!(pin!(host.advertise(&advertising, &identity))), Err(AdvertiseError::Connected)));

    // A link that arrived for a call that was dropped before it took it is
    // kept too.
    link.disconnect_link(0x13);
    tasks.step();
    let mut second_call = Box::pin(host.advertise(&advertising, &identity));
    assert!(poll(second_call.as_mut()).is_pending());
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local_rpa());
    tasks.step();
    drop(second_call);
    let calls = link.calls();
    assert!(!calls.iter().any(|call| matches!(call, Seen::Disconnect(_))));
    assert_eq!(ready!(pin!(host.advertise(&advertising, &identity))).err(), None);
    assert_eq!(multiplications.get(), 1);
}

#[test]
fn a_central_that_connects_after_the_advertising_call_was_dropped_can_be_ended() {
    let host = host(Unclaimed::Disconnect);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut dropped_call = Box::pin(host.advertise(&advertising, &identity));
    assert!(poll(dropped_call.as_mut()).is_pending());
    tasks.step();
    assert!(poll(dropped_call.as_mut()).is_pending());
    drop(dropped_call);
    link.calls();
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local_rpa());
    tasks.step();
    assert_eq!(link.calls(), [Seen::Hold(true), Seen::Disconnect(0x13)]);
    // The link is nobody's: the next call waits for its end, then
    // advertises.
    let mut waiting_call = Box::pin(host.advertise(&advertising, &identity));
    assert!(poll(waiting_call.as_mut()).is_pending());
    assert_eq!(link.calls(), []);
    link.disconnect_link(0x16);
    tasks.step();
    assert!(poll(waiting_call.as_mut()).is_pending());
    assert_eq!(link.calls().last(), Some(&Seen::Advertise(32, 0)));
    drop(waiting_call);
    link.calls();

    // The same when the link arrived before the call's future was dropped.
    let mut late_call = Box::pin(host.advertise(&advertising, &identity));
    assert!(poll(late_call.as_mut()).is_pending());
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local_rpa());
    tasks.step();
    drop(late_call);
    tasks.step();
    let calls = link.calls();
    assert!(calls.contains(&Seen::Disconnect(0x13)), "{calls:?}");
    assert_eq!(multiplications.get(), 1);
}

#[test]
fn advertising_runs_its_phases_and_then_times_out() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls().last(), Some(&Seen::Advertise(32, 0)));
    link.advance(3_000);
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), [Seen::Advertise(80, 0)]);
    link.advance(12_000);
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), [Seen::Advertise(640, 0)]);
    link.advance(45_000);
    assert!(matches!(ready!(advertise.as_mut()), Err(AdvertiseError::Timeout)));
    assert_eq!(link.calls(), [Seen::StopAdvertising]);
    assert_eq!(multiplications.get(), 1);
}

#[cfg(feature = "directed-advertising")]
#[test]
fn a_reconnection_advertises_directed_to_the_bonded_central_first() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    // A central without host privacy, which sent no key.
    let mut bond = bond(&identity);
    bond.peer_irk = None;
    let advertising = assert_ok!(Advertising::new(Mode::Reconnect(&bond), &DIRECTED_SCHEDULE, &example::CONTENT));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert_eq!(link.calls().last(), Some(&Seen::Directed(bond.peer.peer())));
    link.advance(1_279);
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), []);
    // The link layer ends it; the undirected phase follows (1.28 s is a
    // tick more in the 32 768 Hz ticks of the time).
    link.event(Event::AdvertisingTimeout);
    link.advance(2);
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), [Seen::Advertise(32, 3)]);
    link.advance(3_000);
    assert!(matches!(ready!(advertise.as_mut()), Err(AdvertiseError::Timeout)));
    // The central connects during the directed phase of the next call.
    let mut next_call = pin!(host.advertise(&advertising, &identity));
    assert!(poll(next_call.as_mut()).is_pending());
    assert_eq!(link.calls().last(), Some(&Seen::Directed(bond.peer.peer())));
    link.advance(10);
    link.connect(bond.peer.peer(), None, local_rpa());
    tasks.step();
    let _conn = assert_ok!(ready!(next_call.as_mut()));
    assert_eq!(multiplications.get(), 0);
}

/// Runs a reconnection of `bond` on [`DIRECTED_THEN_TWO_SCHEDULE`] whose
/// central connects from a private address of its key `phase` phases after
/// the directed one, which goes unanswered, and encrypts with the bond's key;
/// returns the bond the host reported to store, if any.
#[cfg(feature = "directed-advertising")]
fn reconnect_after_directed(bond: &Bond, phase: usize) -> Option<Bond> {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let built = Advertising::new(Mode::Reconnect(bond), &DIRECTED_THEN_TWO_SCHEDULE, &example::CONTENT).ok();
    assert!(built.is_some(), "the advertising fits");
    let advertising = built?;
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    // Directed to its identity: the link layer puts a private address made
    // with the key of its resolving list entry on air.
    assert_eq!(link.calls().last(), Some(&Seen::Directed(bond.peer.peer())));
    if phase > 0 {
        link.advance(1_279);
        link.event(Event::AdvertisingTimeout);
        link.advance(2);
        tasks.step();
        assert!(poll(advertise.as_mut()).is_pending());
        assert_eq!(link.calls(), [Seen::Advertise(32, 3)]);
    }
    if phase > 1 {
        link.advance(3_000);
        assert!(poll(advertise.as_mut()).is_pending());
        assert_eq!(link.calls(), [Seen::Advertise(80, 3)]);
    }
    link.advance(10);
    link.connect(Peer::new([1, 2, 3, 4, 5, 0x45], true), Some(bond.peer.peer()), local_rpa());
    tasks.step();
    let connected = ready_output(advertise.as_mut()).and_then(Result::ok);
    assert!(connected.is_some(), "connected");
    let conn = connected?;
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Hold(true), Seen::Ltk(Some(bond.ltk))]);
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(ready_output(pin!(conn.next())), Some(ConnEvent::Encrypted { bonded: true }));
    assert_eq!(multiplications.get(), 0);
    let event = poll(pin!(conn.next()));
    assert!(matches!(event, Poll::Ready(ConnEvent::BondUpdated(_)) | Poll::Pending), "unexpected event {event:?}");
    match event {
        Poll::Ready(ConnEvent::BondUpdated(updated)) => Some(updated),
        Poll::Ready(_) | Poll::Pending => None,
    }
}

#[cfg(feature = "directed-advertising")]
#[test]
fn a_central_that_sent_its_key_is_directed_to() {
    // BlueZ with any Privacy value but off sends its key.
    let identity = identity(1);
    let bond = bond(&identity);
    assert!(bond.peer_irk.is_some() && bond.directed_works);
    // It connects during the directed phase: directed advertising works,
    // and the bond stays as it is.
    assert!(reconnect_after_directed(&bond, 0).is_none());
}

#[cfg(feature = "directed-advertising")]
#[test]
fn a_central_that_connects_right_after_an_unanswered_directed_phase_is_no_longer_directed_to() {
    let identity = identity(1);
    let bond = bond(&identity);
    // Its controller does not resolve the target: it connects to the
    // undirected advertising right after the directed phase, and the host
    // reports the bond to store with directed advertising off.
    let updated = assert_some!(reconnect_after_directed(&bond, 1));
    assert!(!updated.directed_works);
    assert!(updated.ltk == bond.ltk && updated.peer.peer() == bond.peer.peer() && updated.cccd == bond.cccd);
    let stored = assert_some!(Bond::from_bytes(&updated.to_bytes()));
    assert!(!stored.directed_works);
    // Its next reconnection skips the directed phase: it starts with the
    // undirected phase after it, from the accept list, and goes on to the
    // next one 3 s later, not 1.28 s more.
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let advertising =
        assert_ok!(Advertising::new(Mode::Reconnect(&stored), &DIRECTED_THEN_TWO_SCHEDULE, &example::CONTENT));
    assert!(advertising.mode().skips(assert_some!(DIRECTED_THEN_TWO.first())));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert_eq!(link.calls().last(), Some(&Seen::Advertise(32, 3)));
    link.advance(1_281);
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), []);
    link.advance(1_719);
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), [Seen::Advertise(80, 3)]);
    // It connects then: no directed phase ran, and there is nothing to
    // report.
    link.connect(Peer::new([1, 2, 3, 4, 5, 0x45], true), Some(stored.peer.peer()), local_rpa());
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: true });
    assert!(poll(pin!(conn.next())).is_pending());
    assert_eq!(multiplications.get(), 0);
}

#[cfg(feature = "directed-advertising")]
#[test]
fn a_late_answer_to_the_directed_phase_keeps_directed_advertising() {
    // The central answers the directed advertising just before the phase
    // ends, and the run task hands the link over only after it: the next
    // phase finds the link layer connected, and the link arrives in it.
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let bond = bond(&identity);
    let advertising =
        assert_ok!(Advertising::new(Mode::Reconnect(&bond), &DIRECTED_THEN_TWO_SCHEDULE, &example::CONTENT));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert_eq!(link.calls().last(), Some(&Seen::Directed(bond.peer.peer())));
    link.advance(1_279);
    link.connect(Peer::new([1, 2, 3, 4, 5, 0x45], true), Some(bond.peer.peer()), local_rpa());
    link.advance(2);
    // The link layer refuses the next phase: it is connected.
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), []);
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    assert!(conn.info().is_some_and(|info| info.directed));
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: true });
    // The request answered the directed advertising: nothing to report.
    assert!(poll(pin!(conn.next())).is_pending());
    assert!(host.with(|state| state.engine.bond().is_some_and(|kept| kept.directed_works)));
    assert_eq!(multiplications.get(), 0);
}

/// Runs a reconnection of a bond on [`TWO_DIRECTED_SCHEDULE`] whose central
/// connects during the second directed phase if `second`, otherwise in the
/// undirected phase after it, and encrypts with the bond's key; returns the
/// bond the host reported to store, if any.
#[cfg(feature = "directed-advertising")]
fn reconnect_after_two_directed(second: bool) -> Option<Bond> {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let bond = bond(&identity);
    let built = Advertising::new(Mode::Reconnect(&bond), &TWO_DIRECTED_SCHEDULE, &example::CONTENT).ok();
    assert!(built.is_some(), "the advertising fits");
    let advertising = built?;
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert_eq!(link.calls().last(), Some(&Seen::Directed(bond.peer.peer())));
    let mut expected = [Seen::Directed(bond.peer.peer()), Seen::Advertise(32, 3)].into_iter();
    for _ in 0_i32..if second { 1_i32 } else { 2_i32 } {
        link.advance(1_279);
        link.event(Event::AdvertisingTimeout);
        link.advance(2);
        tasks.step();
        assert!(poll(advertise.as_mut()).is_pending());
        let next = expected.next();
        assert!(next.is_some(), "a call to expect");
        assert_eq!(link.calls(), [next?]);
    }
    link.advance(10);
    link.connect(Peer::new([1, 2, 3, 4, 5, 0x45], true), Some(bond.peer.peer()), local_rpa());
    tasks.step();
    let connected = ready_output(advertise.as_mut()).and_then(Result::ok);
    assert!(connected.is_some(), "connected");
    let conn = connected?;
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(ready_output(pin!(conn.next())), Some(ConnEvent::Encrypted { bonded: true }));
    assert_eq!(multiplications.get(), 0);
    let event = poll(pin!(conn.next()));
    assert!(matches!(event, Poll::Ready(ConnEvent::BondUpdated(_)) | Poll::Pending), "unexpected event {event:?}");
    match event {
        Poll::Ready(ConnEvent::BondUpdated(updated)) => Some(updated),
        Poll::Ready(_) | Poll::Pending => None,
    }
}

#[cfg(feature = "directed-advertising")]
#[test]
fn an_answer_to_a_second_directed_phase_keeps_directed_advertising() {
    // The first directed phase went unanswered, but the central answered
    // the second.
    assert!(reconnect_after_two_directed(true).is_none());
    // Only the undirected phase after both counts against it.
    assert!(reconnect_after_two_directed(false).is_some_and(|updated| !updated.directed_works));
}

#[cfg(feature = "directed-advertising")]
#[test]
fn a_central_that_connects_later_keeps_directed_advertising() {
    // It was not there during the directed phase and the one after it, as
    // when it was asleep: that says nothing about directed advertising.
    let identity = identity(1);
    let bond = bond(&identity);
    assert!(reconnect_after_directed(&bond, 2).is_none());
}

#[cfg(feature = "directed-advertising")]
#[test]
fn an_unanswered_directed_phase_needs_the_bond_s_key_to_count() {
    // A device that took the central's address but has no key of the bond
    // cannot turn directed advertising off.
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let bond = bond(&identity);
    let advertising =
        assert_ok!(Advertising::new(Mode::Reconnect(&bond), &DIRECTED_THEN_TWO_SCHEDULE, &example::CONTENT));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    link.advance(1_281);
    assert!(poll(advertise.as_mut()).is_pending());
    link.calls();
    link.connect(bond.peer.peer(), None, local_rpa());
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.event(Event::LtkRequest { ediv: 0, rand: [1; 8] });
    tasks.step();
    #[cfg(not(feature = "key-missing"))]
    assert_eq!(link.calls(), [Seen::Hold(true), Seen::Ltk(None)]);
    #[cfg(feature = "key-missing")]
    assert_eq!(link.calls(), [Seen::Hold(true), Seen::Ltk(None), Seen::Disconnect(0x05)]);
    #[cfg(feature = "key-missing")]
    assert_eq!(next!(conn), ConnEvent::KeyMissing);
    assert!(poll(pin!(conn.next())).is_pending());
    assert!(host.with(|state| state.engine.bond().is_some_and(|kept| kept.directed_works)));
    assert_eq!(multiplications.get(), 0);
}

#[cfg(feature = "directed-advertising")]
#[test]
fn pairing_advertises_a_directed_phase_undirected_at_20_ms() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(Advertising::new(Mode::Pairing, &DIRECTED_SCHEDULE, &example::CONTENT));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls().last(), Some(&Seen::Advertise(32, 0)));
    link.advance(1_279);
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), []);
    // The directed phase's time is over: the next phase, also at 20 ms.
    link.advance(2);
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), [Seen::Advertise(32, 0)]);
    link.advance(2_998);
    assert!(poll(advertise.as_mut()).is_pending());
    link.advance(2);
    assert!(matches!(ready!(advertise.as_mut()), Err(AdvertiseError::Timeout)));
    assert_eq!(multiplications.get(), 1);
}

/// A resolvable private address of `irk` from `prand`, in software.
#[cfg(feature = "directed-advertising")]
fn rpa(irk: [u8; 16], prand: [u8; 3]) -> Peer { Peer::new(resolvable_address_with(irk, prand, software), true) }

/// Whether `address` resolves with `irk`, in software.
#[cfg(feature = "directed-advertising")]
fn resolves(irk: [u8; 16], address: [u8; 6]) -> bool { resolves_with(irk, address, software) }

/// Whether the advertising of `settings` accepts a connection request
/// from `central`, as the advertising event parses and checks it, resolving
/// in software: an `AUX_CONNECT_REQ`, or a `CONNECT_IND` without the feature
/// `extended-advertising`.
#[cfg(feature = "directed-advertising")]
fn accepts(settings: &Settings, central: Peer) -> bool {
    #[cfg(not(feature = "extended-advertising"))]
    use crate::pdu::ConnectInd;

    let mut request = [0; 36];
    // ChSel set, as a CONNECT_IND of BlueZ has it; reserved and ignored in an
    // AUX_CONNECT_REQ.
    request[0] = 0x05 | 0x20 | if central.random { 0x40 } else { 0 } | if settings.own.random { 0x80 } else { 0 };
    request[1] = 34;
    request[2..8].copy_from_slice(&central.address);
    request[8..14].copy_from_slice(&settings.own.address);
    request[14..18].copy_from_slice(&0x9A32_8370_u32.to_le_bytes());
    request[21] = 1;
    request[24] = 12;
    request[28..30].copy_from_slice(&600_u16.to_le_bytes());
    request[30..35].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0x1F]);
    request[35] = 5;
    #[cfg(feature = "extended-advertising")]
    let accepted = testing::accepted_request_with(settings, &request, |candidate| {
        testing::accepts_connection_with(settings, candidate, resolves)
    });
    #[cfg(not(feature = "extended-advertising"))]
    let accepted = ConnectInd::parse(&request, settings.own)
        .filter(|parsed| testing::accepts_connection_with(settings, parsed.central(), resolves));
    accepted.is_some_and(|parsed| parsed.central() == central)
}

/// The directed PDU of `settings` as it goes on air: its header's first
/// octet, our address and the target; `None` if it is too short. An
/// `AUX_ADV_IND` with `AdvA`, `TargetA` and the ADI, connectable, or without
/// the feature `extended-advertising` an `ADV_DIRECT_IND`.
#[cfg(feature = "directed-advertising")]
fn directed_pdu(settings: &Settings) -> Option<(u8, [u8; 6], [u8; 6])> {
    #[cfg(feature = "extended-advertising")]
    let (pdu, ext_header) = {
        let pdu = advertiser::extended::auxiliary(settings);
        let bytes = pdu.as_bytes();
        // Extended header of 15 octets, AdvMode connectable; AdvA, TargetA
        // and the ADI; the ADI, then the data.
        assert_eq!(bytes.get(2..4), Some(&[0x4F, 0x0B][..]));
        assert_eq!(bytes.get(16..18), Some(&settings.adi.to_bytes()[..]));
        (pdu, 4)
    };
    #[cfg(not(feature = "extended-advertising"))]
    let (pdu, ext_header) = (advertiser::legacy::pdus(settings).0, 2);
    let bytes = pdu.as_bytes();
    let field = |at: usize| bytes.get(at..at.strict_add(6))?.try_into().ok();
    Some((*bytes.first()?, field(ext_header)?, field(ext_header.strict_add(6))?))
}

/// The advertising of `air` once the link layer task renewed it before an
/// event, from random octets that are the same each renewal; the renewal
/// must not wait.
#[cfg(all(feature = "directed-advertising", feature = "extended-advertising"))]
fn renewed(air: &link::Shared) -> Option<Settings> {
    let renewal = ready_output(pin!(testing::renewed_advertising_with(air, async |bytes: &mut [u8]| bytes.fill(0x5A))));
    assert!(renewal.is_some(), "the renewal waits");
    renewal.flatten()
}

/// A reconnection of a bond whose central sent its key: the directed phase
/// puts a directed `AUX_ADV_IND` on air every 20 ms, to a new resolvable
/// private address of the central's key, which only the central answers;
/// then undirected advertising from the accept list. A central whose
/// controller does not resolve the target connects to that, and its next
/// reconnection advertises undirected from the start.
#[cfg(feature = "directed-advertising")]
#[test]
fn a_reconnection_targets_a_private_address_of_the_central_s_key_until_it_goes_unanswered() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    link.mirror.set(true);
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let bond = bond(&identity);
    assert!(bond.peer_irk == Some(CENTRAL_IRK) && bond.directed_works);
    let advertising =
        assert_ok!(Advertising::new(Mode::Reconnect(&bond), &DIRECTED_THEN_TWO_SCHEDULE, &example::CONTENT));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert_eq!(link.calls().last(), Some(&Seen::Directed(bond.peer.peer())));
    let directed = assert_some!(testing::advertising(&link.air));
    assert!(directed.kind.is_directed() && directed.peer == bond.peer.peer());
    // Low duty cycle at the phase's 20 ms with extended advertising; the
    // link layer's 3.75 ms of high duty cycle without.
    #[cfg(feature = "extended-advertising")]
    assert!(directed.kind == advertiser::Kind::DirectedLowDuty && directed.interval == 20_000);
    #[cfg(not(feature = "extended-advertising"))]
    assert!(directed.kind.is_high_duty());
    // On air: from our private address to a private address of the
    // central's key (RxAdd), not its identity, each made from random bytes
    // this call drew: our address from the first draw, the target from the
    // second, so a new directed phase targets a new address.
    let (header, adv_a, target_a) = assert_some!(directed_pdu(&directed));
    #[cfg(feature = "extended-advertising")]
    assert_eq!(header, 0x07 | 0x40 | 0x80);
    // ADV_DIRECT_IND with ChSel, channel selection algorithm 2.
    #[cfg(not(feature = "extended-advertising"))]
    assert_eq!(header, 0x01 | 0x20 | 0x40 | 0x80);
    assert!(adv_a == directed.own.address && resolves(identity.irk(), adv_a));
    assert!(target_a == directed.target.address && directed.target.random);
    assert!(resolves(CENTRAL_IRK, target_a) && !resolves(identity.irk(), target_a));
    assert_ne!(target_a, CENTRAL_IDENTITY);
    assert_eq!(link.draws.get(), 2);
    assert!(adv_a == rpa(identity.irk(), [1; 3]).address && target_a == rpa(CENTRAL_IRK, [2; 3]).address);
    // The link layer task renews the advertising set before the first
    // event, from random octets that are the same each renewal here.
    #[cfg(feature = "extended-advertising")]
    let directed_adi = {
        let renewed = renewed(&link.air);
        assert!(renewed.is_some_and(|fresh| !fresh.stale) && !assert_some!(testing::advertising(&link.air)).stale);
        assert_some!(testing::advertising(&link.air)).adi
    };
    // Only the central connects: from another private address of its key,
    // as Linux initiates, or from its identity (device privacy mode); not
    // from another key's or another device's address.
    assert!(accepts(&directed, rpa(CENTRAL_IRK, [0x12, 0x34, 0x56])));
    assert!(accepts(&directed, bond.peer.peer()));
    assert!(!accepts(&directed, rpa([0x77; 16], [0x12, 0x34, 0x56])));
    assert!(!accepts(&directed, Peer::new([9; 6], false)));
    // The central does not answer. The phase ends after 1.28 s (and the link
    // layer's high duty cycle advertising with it); undirected advertising
    // at 20 ms from the accept list follows, from the same kind of address,
    // with the central's private addresses resolved.
    link.advance(1_279);
    #[cfg(not(feature = "extended-advertising"))]
    link.event(Event::AdvertisingTimeout);
    link.advance(2);
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    assert_eq!(link.calls(), [Seen::Advertise(32, 3)]);
    let undirected = assert_some!(testing::advertising(&link.air));
    assert!(!undirected.kind.is_directed() && undirected.interval == 20_000 && undirected.filter_policy == 0x03);
    assert!(undirected.own.random && resolves(identity.irk(), undirected.own.address));
    // AdvA and the ADI, no TargetA; the set waits for its renewal, which
    // gives it a new advertising data ID even from the same random octets.
    #[cfg(feature = "extended-advertising")]
    let undirected_pdu = advertiser::extended::auxiliary(&undirected);
    #[cfg(feature = "extended-advertising")]
    assert_eq!(
        undirected_pdu.as_bytes().get(..4),
        Some(&[0x47, *assert_some!(undirected_pdu.as_bytes().get(1)), 0x49, 0x09][..])
    );
    #[cfg(feature = "extended-advertising")]
    assert!(undirected.stale);
    #[cfg(feature = "extended-advertising")]
    let undirected_renewed = renewed(&link.air);
    #[cfg(feature = "extended-advertising")]
    assert!(undirected_renewed.is_some_and(|renewed| !renewed.stale && renewed.adi.did() != directed_adi.did()));
    assert!(accepts(&undirected, rpa(CENTRAL_IRK, [0x12, 0x34, 0x56])));
    assert!(!accepts(&undirected, rpa([0x77; 16], [0x12, 0x34, 0x56])));
    // It connects to that from a private address and encrypts with the
    // bond's key: the host reports the bond to store, directed advertising
    // off.
    link.advance(10);
    link.connect(rpa(CENTRAL_IRK, [0x12, 0x34, 0x56]), Some(bond.peer.peer()), local_rpa());
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    assert!(conn.info().is_some_and(|info| !info.directed));
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: true });
    let Poll::Ready(ConnEvent::BondUpdated(updated)) = ({
        let value = poll(pin!(conn.next()));
        assert!(matches!(value, Poll::Ready(ConnEvent::BondUpdated(_))), "no bond to store");
        value
    }) else {
        return;
    };
    let stored = assert_some!(Bond::from_bytes(&updated.to_bytes()));
    assert!(!stored.directed_works && stored.peer_irk == Some(CENTRAL_IRK));
    assert_eq!(multiplications.get(), 0);
    // The next reconnection skips the directed phase: undirected advertising
    // from the start, and nothing directed on air.
    let next_host = self::host(Unclaimed::Keep);
    let next_link = next_host.port();
    next_link.mirror.set(true);
    tasks!(next_host, tasks, multiplications);
    let skipping =
        assert_ok!(Advertising::new(Mode::Reconnect(&stored), &DIRECTED_THEN_TWO_SCHEDULE, &example::CONTENT));
    let mut next_call = pin!(next_host.advertise(&skipping, &identity));
    assert!(poll(next_call.as_mut()).is_pending());
    tasks.step();
    assert!(poll(next_call.as_mut()).is_pending());
    let calls = next_link.calls();
    assert!(!calls.iter().any(|call| matches!(call, Seen::Directed(_))), "{calls:?}");
    assert_eq!(calls.last(), Some(&Seen::Advertise(32, 3)));
    let skipped = assert_some!(testing::advertising(&next_link.air));
    assert!(!skipped.kind.is_directed() && skipped.filter_policy == 0x03);
    assert_eq!(multiplications.get(), 0);
}

/// A bond whose central sent no key, as `BlueZ` with `Privacy = off`: the
/// directed phase targets its identity, which it scans from.
#[cfg(feature = "directed-advertising")]
#[test]
fn a_reconnection_targets_the_identity_of_a_central_without_a_key() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    link.mirror.set(true);
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let mut bond = bond(&identity);
    bond.peer_irk = None;
    let advertising =
        assert_ok!(Advertising::new(Mode::Reconnect(&bond), &DIRECTED_THEN_TWO_SCHEDULE, &example::CONTENT));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert_eq!(link.calls().last(), Some(&Seen::Directed(bond.peer.peer())));
    let directed = assert_some!(testing::advertising(&link.air));
    let (header, adv_a, target_a) = assert_some!(directed_pdu(&directed));
    // TxAdd for our private address, no RxAdd: the public identity.
    assert_eq!(header & 0xC0, 0x40);
    assert!(resolves(identity.irk(), adv_a) && target_a == CENTRAL_IDENTITY && directed.target == bond.peer.peer());
    assert!(accepts(&directed, bond.peer.peer()));
    assert!(!accepts(&directed, Peer::new([9; 6], false)));
    // No random bytes for the target: only our own address took a draw.
    assert_eq!(link.draws.get(), 1);
    assert_eq!(multiplications.get(), 0);
}

#[test]
fn disconnected_comes_after_every_other_event_of_its_link() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    // Events pile up while the application does not read them, and the
    // link ends meanwhile.
    link.event(Event::ParamsUpdated { params: ConnectionParams::new(6, 0, 100), status: 0 });
    link.event(Event::ParamsUpdated { params: ConnectionParams::new(12, 30, 600), status: 0 });
    link.advance(1000);
    tasks.step();
    link.disconnect_link(0x08);
    tasks.step();
    // They coalesce and come in order, the end last, and again after that.
    assert_eq!(next!(conn), ConnEvent::ParamsUpdated(ConnectionParams::new(12, 30, 600)));
    assert_eq!(next!(conn), ConnEvent::Ready);
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x08));
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x08));
    // A link that ended before the next one still tells its reason.
    let identity = identity(1);
    let bond = bond(&identity);
    let advertising = assert_ok!(example::advertising(Mode::Reconnect(&bond), None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    link.connect(bond.peer.peer(), None, local_rpa());
    tasks.step();
    let next = assert_ok!(ready!(advertise.as_mut()));
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x08));
    assert!(poll(pin!(next.next())).is_pending());
    assert_eq!(conn.try_notify(example::KEYBOARD, &[0; 8]), Err(NotifyError::Disconnected));
    link.disconnect_link(0x13);
    tasks.step();
    assert_eq!(next!(next), ConnEvent::Disconnected(0x13));
    // One the host no longer knows ended for a reason it forgot.
    assert_eq!(next!(conn), ConnEvent::Disconnected(0));
    assert_eq!(multiplications.get(), 0);
}

#[test]
fn the_battery_level_is_notified_when_it_changes() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    let battery = super::Battery::new(example::BATTERY_LEVEL, 90);
    let mut out = [0; 2];
    assert_eq!(battery.read(&mut out), Ok(1));
    assert_eq!(out[0], 90);
    assert_eq!(ready!(pin!(battery.update(&conn, 90))), Ok(()));
    assert_eq!(link.deliver(), []);
    assert_eq!(ready!(pin!(battery.update(&conn, 89))), Ok(()));
    let [handle0, handle1] = example::BATTERY_LEVEL.handle().to_le_bytes();
    assert_eq!(link.deliver(), [(Channel::Att, vec![0x1B, handle0, handle1, 89])]);
    assert_eq!(battery.level(), 89);
    assert_eq!(multiplications.get(), 0);
}

/// With `eatt` several values go out in one Multiple Handle Value
/// Notification, once the client said it takes them.
#[cfg(feature = "eatt")]
#[test]
fn several_values_go_out_in_one_multiple_notification() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    let values: [(Char, &[u8]); 2] = [(example::BATTERY_LEVEL, &[80]), (example::KEYBOARD, &[0; 8])];
    assert_eq!(ready!(pin!(conn.notify_multiple(&values))), Err(NotifyError::Unsupported));
    assert_eq!(conn.try_notify(example::BATTERY_LEVEL, &[80]), Ok(()));
    assert_eq!(link.deliver().len(), 1);
    let [handle0, handle1] = example::CLIENT_FEATURES.to_le_bytes();
    assert_eq!(request(link, &mut tasks, &[0x12, handle0, handle1, 0x04]), [0x13]);
    let ConnEvent::BondUpdated(bond) = ({
        let value = next!(conn);
        assert!(matches!(value, ConnEvent::BondUpdated(_)), "no update");
        value
    }) else {
        return;
    };
    assert_eq!(bond.client_features, 0x04);
    assert_eq!(ready!(pin!(conn.notify_multiple(&values))), Ok(()));
    let mut expected = vec![0x23];
    expected.extend_from_slice(&example::BATTERY_LEVEL.handle().to_le_bytes());
    expected.extend_from_slice(&[0x01, 0x00, 80]);
    expected.extend_from_slice(&example::KEYBOARD.handle().to_le_bytes());
    expected.extend_from_slice(&[0x08, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(link.deliver(), [(Channel::Att, expected)]);
    // The mouse's notifications are off.
    let unsubscribed: [(Char, &[u8]); 2] = [(example::BATTERY_LEVEL, &[80]), (example::MOUSE, &[0; 5])];
    assert_eq!(ready!(pin!(conn.notify_multiple(&unsubscribed))), Err(NotifyError::NotSubscribed));
    assert_eq!(link.deliver(), []);
    assert_eq!(multiplications.get(), 0);
}

/// With `eatt` an Execute Write that leaves every input report's
/// configuration written counts as the Write Request that does: discovery is
/// over 100 ms after the central has its response.
#[cfg(feature = "eatt")]
#[test]
fn an_execute_write_of_the_last_input_configuration_ends_discovery() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    for characteristic in [example::KEYBOARD, example::CONSUMER] {
        assert_eq!(request(link, &mut tasks, &enable(characteristic)), [0x13]);
    }
    // The mouse's configuration as a long write in two parts.
    let [handle0, handle1] = example::MOUSE.handle().strict_add(1).to_le_bytes();
    for (offset, part) in [(0x00, 0x01), (0x01, 0x00)] {
        let prepare = [0x16, handle0, handle1, offset, 0x00, part];
        let mut response = prepare.to_vec();
        *assert_some!(response.first_mut()) = 0x17;
        assert_eq!(request(link, &mut tasks, &prepare), response);
    }
    link.send(CID_ATT, &[0x18, 0x01], true);
    tasks.step();
    assert_eq!(link.transmit().len(), 1);
    let ConnEvent::BondUpdated(updated) = ({
        let value = next!(conn);
        assert!(matches!(value, ConnEvent::BondUpdated(_)), "no update");
        value
    }) else {
        return;
    };
    assert_eq!(updated.cccd, 0b0101_0101);
    // The latency goes once the central has the Execute Write Response and
    // ATT has been idle for 100 ms, not after the fallback of 1 s.
    link.advance(200);
    tasks.step();
    assert_eq!(link.calls(), []);
    link.ack();
    tasks.step();
    assert_eq!(link.calls(), [Seen::Hold(false)]);
    assert_eq!(next!(conn), ConnEvent::Ready);
    assert_eq!(multiplications.get(), 0);
}

#[test]
fn signalling_requests_get_a_command_reject() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    link.send(CID_SIGNALLING, &[0x0A, 0x07, 0x02, 0x00, 0x01, 0x00], false);
    tasks.step();
    assert_eq!(link.deliver(), [(Channel::Signalling, vec![0x01, 0x07, 0x02, 0x00, 0x00, 0x00])]);
    assert_eq!(conn.security(), Some(super::gatt::Sec::Encrypted));
    assert_eq!(multiplications.get(), 0);
}

/// The software stand-in gives the AES-128 example of FIPS-197 appendix
/// C.1.
#[test]
fn software_aes_matches_fips_197() {
    let key = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F];
    let plain = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let cipher = [0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30, 0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4, 0xC5, 0x5A];
    assert_eq!(Software.encrypt(key, plain), cipher);
}

#[cfg(feature = "param-requests")]
#[test]
fn the_application_asks_for_parameters_and_learns_of_a_rejection() {
    use super::RequestError;
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    // A request goes out at once as a signalling PDU, with the first
    // identifier of the link.
    assert_eq!(conn.request_params(FALLBACK), Ok(()));
    tasks.step();
    assert_eq!(link.deliver(), [(Channel::Signalling, vec![0x12, 0x01, 0x08, 0x00, 9, 0, 12, 0, 30, 0, 0x58, 0x02])]);
    // One at a time: a second waits for the response to the first.
    assert_eq!(conn.request_params(example::PARAMS), Err(RequestError::Busy));
    // The central refuses it: the application learns it.
    link.send(CID_SIGNALLING, &[0x13, 0x01, 0x02, 0x00, 0x01, 0x00], false);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::ParamsRejected);
    assert!(poll(pin!(conn.next())).is_pending());
    // The next request has a fresh identifier; a Command Reject of it
    // rejects it too.
    assert_eq!(conn.request_params(FALLBACK), Ok(()));
    tasks.step();
    assert_eq!(link.deliver(), [(Channel::Signalling, vec![0x12, 0x02, 0x08, 0x00, 9, 0, 12, 0, 30, 0, 0x58, 0x02])]);
    link.send(CID_SIGNALLING, &[0x01, 0x02, 0x02, 0x00, 0x00, 0x00], false);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::ParamsRejected);
    // An accepted request has no event of its own: the update follows.
    assert_eq!(conn.request_params(FALLBACK), Ok(()));
    tasks.step();
    assert_eq!(link.deliver().len(), 1);
    link.send(CID_SIGNALLING, &[0x13, 0x03, 0x02, 0x00, 0x00, 0x00], false);
    tasks.step();
    assert!(poll(pin!(conn.next())).is_pending());
    link.event(Event::ParamsUpdated { params: ConnectionParams::new(12, 30, 600), status: 0 });
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::ParamsUpdated(ConnectionParams::new(12, 30, 600)));
    // The engine's own request is not made after the application's.
    link.advance(1000);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Ready);
    link.advance(60_000);
    tasks.step();
    assert!(link.deliver().is_empty(), "no automatic request after a manual one");
    // A range out of the specification's is refused.
    assert_eq!(conn.request_params(link::ParamRange::new(12, 9, 30, 600)), Err(RequestError::Invalid));
    assert_eq!(conn.request_params(link::ParamRange::new(5, 12, 30, 600)), Err(RequestError::Invalid));
    assert_eq!(conn.request_params(link::ParamRange::new(12, 12, 30, 10)), Err(RequestError::Invalid));
    assert_eq!(link.deliver(), []);
    assert_eq!(multiplications.get(), 0);
}

#[cfg(feature = "param-requests")]
#[test]
fn the_end_of_the_link_clears_a_pending_parameter_request() {
    use super::RequestError;
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    assert_eq!(conn.request_params(FALLBACK), Ok(()));
    tasks.step();
    assert_eq!(link.deliver().len(), 1);
    link.disconnect_link(0x13);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x13));
    assert_eq!(conn.request_params(FALLBACK), Err(RequestError::Gone));
    // The next link asks again from the first identifier; a late response
    // of the old link's request would be dropped.
    let identity = identity(1);
    let bond = bond(&identity);
    let advertising = assert_ok!(example::advertising(Mode::Reconnect(&bond), None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    link.connect(bond.peer.peer(), None, local_rpa());
    tasks.step();
    let next = assert_ok!(ready!(advertise.as_mut()));
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(next!(next), ConnEvent::Encrypted { bonded: true });
    assert_eq!(next.request_params(FALLBACK), Ok(()));
    tasks.step();
    assert_eq!(link.deliver(), [(Channel::Signalling, vec![0x12, 0x01, 0x08, 0x00, 9, 0, 12, 0, 30, 0, 0x58, 0x02])]);
    // A request the central never answers lets the next go out after the
    // signalling timeout, without an event.
    link.advance(29_999);
    tasks.step();
    assert_eq!(next.request_params(FALLBACK), Err(RequestError::Busy));
    link.advance(1);
    tasks.step();
    assert_eq!(next!(next), ConnEvent::Ready);
    assert!(poll(pin!(next.next())).is_pending());
    assert_eq!(next.request_params(FALLBACK), Ok(()));
    assert_eq!(multiplications.get(), 0);
}

#[cfg(feature = "param-requests")]
#[test]
fn the_engine_s_own_rejected_request_is_reported_too() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    reconnected!(host, link, tasks, conn);
    link.advance(1000);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Ready);
    link.advance(500);
    tasks.step();
    assert_eq!(link.deliver().len(), 1);
    link.send(CID_SIGNALLING, &[0x13, 0x01, 0x02, 0x00, 0x01, 0x00], false);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::ParamsRejected);
    // The application's fallback goes out as the second request.
    assert_eq!(conn.request_params(FALLBACK), Ok(()));
    tasks.step();
    assert_eq!(link.deliver(), [(Channel::Signalling, vec![0x12, 0x02, 0x08, 0x00, 9, 0, 12, 0, 30, 0, 0x58, 0x02])]);
    assert_eq!(multiplications.get(), 0);
}

#[cfg(feature = "key-missing")]
#[test]
fn a_reconnection_without_the_bond_s_key_ends_at_once() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let bond = bond(&identity);
    let advertising = assert_ok!(example::advertising(Mode::Reconnect(&bond), None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    link.connect(Peer::new([1, 2, 3, 4, 5, 0x45], true), Some(bond.peer.peer()), local_rpa());
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    // The central asks for a key of another pairing: the negative reply,
    // which leaves the link unencrypted without an encryption event of the
    // link layer, and the link ends at once instead of 20 s later.
    link.event(Event::LtkRequest { ediv: 0x1234, rand: [7; 8] });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(None), Seen::Disconnect(0x05)]);
    assert_eq!(next!(conn), ConnEvent::KeyMissing);
    assert!(poll(pin!(conn.next())).is_pending());
    // Once only, and the end of the link follows.
    link.advance(20_000);
    tasks.step();
    assert_eq!(link.calls(), []);
    link.disconnect_link(0x16);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x16));
    assert_eq!(multiplications.get(), 0);
}

#[cfg(feature = "key-missing")]
#[test]
fn a_pairable_link_without_a_key_waits_for_a_pairing() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local_rpa());
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    // A central with a stale key of ours: in pairing mode it may still pair,
    // so the link goes on.
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(None)]);
    assert!(poll(pin!(conn.next())).is_pending());
    let central = Central::new(linux_request(true, true), local_rpa());
    assert_eq!(smp(link, &mut tasks, &central.request, false).len(), 1);
    assert_eq!(multiplications.get(), 1);
}

/// A keyboard's host: Passkey Entry only.
#[cfg(feature = "passkey")]
fn keyboard_host() -> Host<MockLink> {
    let config = Config::new(Some(example::PARAMS), Unclaimed::Keep).with_security(super::smp::tests::KEYBOARD);
    Host::new(MockLink::new(), &keyboard::DB, config)
}

#[cfg(feature = "passkey")]
#[test]
fn a_keyboard_pairs_with_the_passkey_the_user_types_and_its_link_is_authenticated() {
    use super::{PasskeyError, gatt::Sec, smp::tests::request_with_io};
    let host = keyboard_host();
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    let local = local_rpa();
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    // Nothing to enter before the pairing asks for it.
    assert_eq!(conn.enter_passkey(Some(1)), Err(PasskeyError::NotWaiting));

    let passkey = 314_159;
    let mut central = Central::new(request_with_io(0x04), local).with_passkey(passkey);
    assert_eq!(smp(link, &mut tasks, &central.request, false), [vec![0x02, 0x02, 0x00, 0x0D, 0x10, 0x02, 0x02]]);
    let answer = smp(link, &mut tasks, &central.public_key(), false);
    assert_eq!(answer.len(), 1, "our public key alone");
    central.take_public_key(assert_some!(answer.first()));
    assert_eq!(next!(conn), ConnEvent::PasskeyRequested);
    // The Diffie-Hellman key is computed while the user types.
    assert_eq!(multiplications.get(), 2);
    // The central's first confirm value comes first; then the passkey.
    assert_eq!(smp(link, &mut tasks, &central.round_confirm(0, passkey), false), Vec::<Vec<u8>>::new());
    assert_eq!(conn.enter_passkey(Some(1_000_000)), Err(PasskeyError::Invalid));
    assert_eq!(conn.enter_passkey(Some(passkey)), Ok(()));
    assert_eq!(conn.enter_passkey(Some(passkey)), Err(PasskeyError::NotWaiting));
    tasks.step();
    let mut confirm = link.deliver();
    for round in 0..20 {
        assert_eq!(confirm.len(), 1, "round {round}");
        central.take_confirm(&confirm.remove(0).1);
        let random = smp(link, &mut tasks, &central.random(), false);
        central.take_round_random(assert_some!(random.first()), round, passkey);
        if round < 19 {
            confirm = link.send_and_deliver(&central.round_confirm(round.strict_add(1), passkey), &mut tasks);
        }
    }
    let check = central.check();
    assert_eq!(smp(link, &mut tasks, &check, false), [central.expected_check().to_vec()]);
    let mut ltk = central.ltk;
    ltk.reverse();
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(Some(ltk))]);
    assert_eq!(conn.security(), Some(Sec::Authenticated));
    // Our identity keys.
    assert_eq!(link.deliver().len(), 2);
    // The report that needs authentication is served on this link.
    assert_eq!(request(link, &mut tasks, &[0x0A, 0x03, 0x00]), [0x0B, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(smp(link, &mut tasks, &pdu::<17>(0x08, &CENTRAL_IRK), true), Vec::<Vec<u8>>::new());
    let mut central_identity = [0x09, 0x00, 0, 0, 0, 0, 0, 0];
    central_identity[2..].copy_from_slice(&CENTRAL_IDENTITY);
    assert_eq!(smp(link, &mut tasks, &central_identity, true), Vec::<Vec<u8>>::new());
    assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: false });
    let ConnEvent::Bonded(bond) = ({
        let value = next!(conn);
        assert!(matches!(value, ConnEvent::Bonded(_)), "no bond");
        value
    }) else {
        return;
    };
    assert!(bond.authenticated);
    assert!(Bond::from_bytes(&bond.to_bytes()).is_some_and(|stored| stored.authenticated));
    assert_eq!(conn.security(), Some(Sec::Authenticated));
    assert_eq!(request(link, &mut tasks, &[0x0A, 0x03, 0x00]), [0x0B, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(multiplications.get(), 2);
}

#[cfg(feature = "passkey")]
#[test]
fn a_key_refresh_without_a_bond_keeps_the_passkey_pairing_s_key_and_level() {
    use super::{gatt::Sec, smp::tests::LINUX_AUTH};
    let host = keyboard_host();
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    // A central on a resolvable private address that sends no identity keys.
    let local = local_rpa();
    let rpa = Peer::new([1, 2, 3, 4, 5, 0x45], true);
    link.connect(rpa, None, local);
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    let passkey = 271_828;
    let mut central = Central::new([0x04, 0x00, LINUX_AUTH, 0x10, 0x05, 0x07], local).with_passkey(passkey);
    central.address = rpa;
    assert_eq!(smp(link, &mut tasks, &central.request, false), [vec![0x02, 0x02, 0x00, 0x0D, 0x10, 0x00, 0x02]]);
    let answer = smp(link, &mut tasks, &central.public_key(), false);
    central.take_public_key(assert_some!(answer.first()));
    assert_eq!(next!(conn), ConnEvent::PasskeyRequested);
    assert_eq!(conn.enter_passkey(Some(passkey)), Ok(()));
    let mut confirm = link.send_and_deliver(&central.round_confirm(0, passkey), &mut tasks);
    for round in 0..20 {
        assert_eq!(confirm.len(), 1, "round {round}");
        central.take_confirm(&confirm.remove(0).1);
        let random = smp(link, &mut tasks, &central.random(), false);
        central.take_round_random(assert_some!(random.first()), round, passkey);
        if round < 19 {
            confirm = link.send_and_deliver(&central.round_confirm(round.strict_add(1), passkey), &mut tasks);
        }
    }
    assert_eq!(smp(link, &mut tasks, &central.check(), false), [central.expected_check().to_vec()]);
    let mut ltk = central.ltk;
    ltk.reverse();
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(Some(ltk))]);
    // Our identity keys, and no bond: the central has no identity address.
    assert_eq!(link.deliver().len(), 2);
    assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: false });
    assert!(poll(pin!(conn.next())).is_pending(), "no bond is reported");
    assert_eq!(conn.security(), Some(Sec::Authenticated));
    // The central pauses the encryption and starts it again: the link keeps
    // the pairing's key, and its authentication.
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: true, status: 0 });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(Some(ltk))]);
    assert_eq!(conn.security(), Some(Sec::Authenticated));
    // The report that needs authentication is served on this link.
    assert_eq!(request(link, &mut tasks, &[0x0A, 0x03, 0x00]), [0x0B, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(multiplications.get(), 2);
}

#[cfg(feature = "passkey")]
#[test]
fn a_passkey_refused_by_the_user_fails_the_pairing_and_ends_the_link() {
    use super::{PasskeyError, smp::tests::request_with_io};
    let host = keyboard_host();
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    let local = local_rpa();
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    let central = Central::new(request_with_io(0x04), local);
    smp(link, &mut tasks, &central.request, false);
    smp(link, &mut tasks, &central.public_key(), false);
    assert_eq!(next!(conn), ConnEvent::PasskeyRequested);
    assert_eq!(conn.enter_passkey(None), Ok(()));
    tasks.step();
    assert_eq!(link.deliver(), [(Channel::SecurityManager, vec![0x05, 0x01])]);
    tasks.step();
    assert_eq!(link.calls(), [Seen::Disconnect(0x05)]);
    assert_eq!(next!(conn), ConnEvent::PairingFailed(super::smp::Reason::PASSKEY_ENTRY_FAILED));
    link.disconnect_link(0x16);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x16));
    assert_eq!(conn.enter_passkey(Some(1)), Err(PasskeyError::Gone));
    // The waiting interval of Repeated Attempts passes.
    link.advance(2_000);

    // A central without input or output is refused at its request.
    let mut refused_call = pin!(host.advertise(&advertising, &identity));
    assert!(poll(refused_call.as_mut()).is_pending());
    tasks.step();
    assert!(poll(refused_call.as_mut()).is_pending());
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let refused_conn = assert_ok!(ready!(refused_call.as_mut()));
    let refused_central = Central::new(request_with_io(0x03), local);
    assert_eq!(smp(link, &mut tasks, &refused_central.request, false), [vec![0x05, 0x03]]);
    tasks.step();
    assert_eq!(next!(refused_conn), ConnEvent::PairingFailed(super::smp::Reason::AUTHENTICATION_REQUIREMENTS));
    assert!(multiplications.get() >= 1);
}

#[cfg(feature = "passkey")]
#[test]
fn a_reconnection_is_authenticated_only_with_an_authenticated_bond() {
    use super::gatt::Sec;
    for authenticated in [false, true] {
        let host = keyboard_host();
        let link = host.port();
        tasks!(host, tasks, multiplications);
        let identity = identity(1);
        let mut bond = Bond::new(
            IdentityAddress::valid(Peer::new(CENTRAL_IDENTITY, false)),
            Some(CENTRAL_IRK),
            [0x5C; 16],
            identity.variant(),
            &keyboard::DB,
        );
        bond.authenticated = authenticated;
        bond.cccd = 0b01;
        let advertising = assert_ok!(example::advertising(Mode::Reconnect(&bond), None));
        let mut advertise = pin!(host.advertise(&advertising, &identity));
        assert!(poll(advertise.as_mut()).is_pending());
        link.connect(Peer::new([1, 2, 3, 4, 5, 0x45], true), Some(bond.peer.peer()), local_rpa());
        tasks.step();
        let conn = assert_ok!(ready!(advertise.as_mut()));
        link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
        link.event(Event::Encryption { on: true, refresh: false, status: 0 });
        tasks.step();
        assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: true });
        let read = request(link, &mut tasks, &[0x0A, 0x03, 0x00]);
        if authenticated {
            assert_eq!(conn.security(), Some(Sec::Authenticated));
            assert_eq!(read, [0x0B, 0, 0, 0, 0, 0, 0, 0, 0]);
            assert_eq!(conn.try_notify(keyboard::KEYS, &[0; 8]), Ok(()));
        } else {
            // Insufficient Authentication, and no report.
            assert_eq!(conn.security(), Some(Sec::Encrypted));
            assert_eq!(read, [0x01, 0x0A, 0x03, 0x00, 0x05]);
            assert_eq!(conn.try_notify(keyboard::KEYS, &[0; 8]), Err(NotifyError::Insecure));
        }
        assert_eq!(multiplications.get(), 0);
    }
}

#[cfg(feature = "passkey")]
#[test]
fn a_just_works_key_stays_unauthenticated_when_a_passkey_pairing_starts_on_its_link() {
    use super::{
        gatt::Sec,
        smp::{IoCapability, Security, tests::request_with_io},
    };
    // Passkey Entry where the central can take part, Just Works otherwise.
    let config = Config::new(Some(example::PARAMS), Unclaimed::Keep)
        .with_security(Security::new(IoCapability::KeyboardOnly, false));
    let host = Host::new(MockLink::new(), &keyboard::DB, config);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    let local = local_rpa();
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    // A central without input or output: Just Works.
    let mut central = Central::new(request_with_io(0x03), local);
    central.io_cap_b = [0x0D, 0x00, 0x02];
    assert_eq!(smp(link, &mut tasks, &central.request, false), [vec![0x02, 0x02, 0x00, 0x0D, 0x10, 0x02, 0x02]]);
    let answer = smp(link, &mut tasks, &central.public_key(), false);
    assert_eq!(answer.len(), 2);
    central.take_public_key(assert_some!(answer.first()));
    central.take_confirm(assert_some!(answer.get(1)));
    let random = smp(link, &mut tasks, &central.random(), false);
    central.take_random(assert_some!(random.first()));
    let check = central.check();
    assert_eq!(smp(link, &mut tasks, &check, false), [central.expected_check().to_vec()]);
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    link.calls();
    assert_eq!(link.deliver().len(), 2);
    assert_eq!(conn.security(), Some(Sec::Encrypted));
    // In place of its identity keys, a Pairing Request, which fails the
    // pairing under way; then one claiming a display, refused with Repeated
    // Attempts within the waiting interval, and after it starting Passkey
    // Entry on the link still encrypted with the Just Works key.
    let display = Central::new(request_with_io(0x04), local);
    assert_eq!(smp(link, &mut tasks, &display.request, true), [vec![0x05, 0x08]]);
    assert_eq!(smp(link, &mut tasks, &display.request, true), [vec![0x05, 0x09]]);
    link.advance(2_000);
    tasks.step();
    // The connection parameter request that went out meanwhile.
    link.deliver();
    assert_eq!(smp(link, &mut tasks, &display.request, true), [vec![0x02, 0x02, 0x00, 0x0D, 0x10, 0x02, 0x02]]);
    // The key of the link is still that of Just Works.
    assert_eq!(conn.security(), Some(Sec::Encrypted));
    assert_eq!(request(link, &mut tasks, &[0x0A, 0x03, 0x00]), [0x01, 0x0A, 0x03, 0x00, 0x05]);
    // The failed pairing ends the link; no report goes out meanwhile.
    assert!(conn.try_notify(keyboard::KEYS, &[0; 8]).is_err());
    assert!(multiplications.get() >= 1);
}

/// Bonds the link of a keyboard host with Just Works, with a central without
/// input or output at `address` on the air that sends its identity, at our
/// address `local`; returns the long term key, least significant octet
/// first.
#[cfg(feature = "passkey")]
fn just_works_bond<R, K>(
    link: &MockLink,
    tasks: &mut Tasks<'_, R, K>,
    identity: &identity::Local,
    (address, local): (Peer, Peer),
) -> [u8; 16]
where
    R: Future,
    K: Future,
{
    let mut central = Central::new(super::smp::tests::request_with_io(0x03), local);
    central.address = address;
    central.io_cap_b = [0x0D, 0x00, 0x02];
    smp(link, tasks, &central.request, false);
    let answer = smp(link, tasks, &central.public_key(), false);
    central.take_public_key(answer.first().map_or(&[][..], Vec::as_slice));
    central.take_confirm(answer.get(1).map_or(&[][..], Vec::as_slice));
    let random = smp(link, tasks, &central.random(), false);
    central.take_random(random.first().map_or(&[][..], Vec::as_slice));
    let check = central.check();
    assert_eq!(smp(link, tasks, &check, false), [central.expected_check().to_vec()]);
    let mut ltk = central.ltk;
    ltk.reverse();
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(Some(ltk))]);
    exchange_identities(link, tasks, identity);
    ltk
}

/// Runs the twenty rounds of Passkey Entry of `central` with `passkey`, on
/// the encrypted link, from its first confirm value, once the passkey was
/// entered.
#[cfg(feature = "passkey")]
fn passkey_rounds<R, K>(link: &MockLink, tasks: &mut Tasks<'_, R, K>, central: &mut Central, passkey: u32)
where
    R: Future,
    K: Future,
{
    let mut confirm = link.send_and_deliver(&central.round_confirm(0, passkey), tasks);
    for round in 0..20 {
        assert_eq!(confirm.len(), 1, "round {round}");
        central.take_confirm(&confirm.remove(0).1);
        let nonce = smp(link, tasks, &central.random(), true);
        central.take_round_random(nonce.first().map_or(&[][..], Vec::as_slice), round, passkey);
        if round < 19 {
            confirm = link.send_and_deliver(&central.round_confirm(round.strict_add(1), passkey), tasks);
        }
    }
}

#[cfg(feature = "passkey")]
#[test]
fn passkey_entry_replaces_a_just_works_bond_only_with_its_own_key() {
    use super::{
        gatt::Sec,
        smp::{IoCapability, Security, tests::request_with_io},
    };
    for refresh in [Refresh::Pairing, Refresh::BondThenKeys, Refresh::BondThenNothing] {
        let config = Config::new(Some(example::PARAMS), Unclaimed::Keep)
            .with_security(Security::new(IoCapability::KeyboardOnly, false));
        let host = Host::new(MockLink::new(), &keyboard::DB, config);
        let link = host.port();
        tasks!(host, tasks, multiplications);
        let identity = identity(1);
        let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
        let mut advertise = pin!(host.advertise(&advertising, &identity));
        assert!(poll(advertise.as_mut()).is_pending());
        tasks.step();
        assert!(poll(advertise.as_mut()).is_pending());
        let local = local_rpa();
        link.connect(Peer::new(CENTRAL_ADDRESS, false), Some(Peer::new(CENTRAL_IDENTITY, false)), local);
        tasks.step();
        let conn = assert_ok!(ready!(advertise.as_mut()));
        link.calls();
        let first = just_works_bond(link, &mut tasks, &identity, (Peer::new(CENTRAL_ADDRESS, false), local));
        assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: false });
        let ConnEvent::Bonded(bond) = ({
            let value = next!(conn);
            assert!(matches!(value, ConnEvent::Bonded(_)), "no bond");
            value
        }) else {
            return;
        };
        assert!(!bond.authenticated);
        assert_eq!(conn.security(), Some(Sec::Encrypted));

        // Passkey Entry on the same link, which the Just Works bond's keys
        // give way to.
        let passkey = 271_828;
        let mut display = Central::new(request_with_io(0x04), local).with_passkey(passkey);
        smp(link, &mut tasks, &display.request, true);
        let key = smp(link, &mut tasks, &display.public_key(), true);
        display.take_public_key(assert_some!(key.first()));
        assert_eq!(next!(conn), ConnEvent::PasskeyRequested);
        assert_eq!(conn.enter_passkey(Some(passkey)), Ok(()));
        passkey_rounds(link, &mut tasks, &mut display, passkey);
        let display_check = display.check();
        if refresh == Refresh::Pairing {
            assert_eq!(smp(link, &mut tasks, &display_check, true), [display.expected_check().to_vec()]);
            link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
            link.event(Event::Encryption { on: true, refresh: true, status: 0 });
            tasks.step();
            let mut second = display.ltk;
            second.reverse();
            assert_eq!(link.calls(), [Seen::Ltk(Some(second))]);
            exchange_identities(link, &mut tasks, &identity);
            // The link stayed encrypted: no second Encrypted, only the new,
            // authenticated bond.
            let ConnEvent::Bonded(new_bond) = ({
                let value = next!(conn);
                assert!(matches!(value, ConnEvent::Bonded(_)), "no second bond");
                value
            }) else {
                return;
            };
            assert_eq!(new_bond.ltk, second);
            assert!(new_bond.authenticated);
            assert_eq!(conn.security(), Some(Sec::Authenticated));
            assert_eq!(request(link, &mut tasks, &[0x0A, 0x03, 0x00]), [0x0B, 0, 0, 0, 0, 0, 0, 0, 0]);
            // The pairing is over: its timer does not end the link.
            link.advance(30_000);
            tasks.step();
            assert!(!link.calls().iter().any(|call| matches!(call, Seen::Disconnect(_))));
            assert_eq!(multiplications.get(), 4, "a key pair and a Diffie-Hellman key per pairing");
            continue;
        }
        // The key refresh starts before our check: no key of the pairing
        // yet, so the Just Works bond's.
        link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
        tasks.step();
        assert_eq!(link.calls(), [Seen::Ltk(Some(first))]);
        assert_eq!(smp(link, &mut tasks, &display_check, true), [display.expected_check().to_vec()]);
        link.event(Event::Encryption { on: true, refresh: true, status: 0 });
        tasks.step();
        // Still the Just Works key: not authenticated, no new bond, and the
        // report that needs authentication is refused.
        assert!(link.deliver().is_empty(), "none of our identity keys");
        assert_eq!(conn.security(), Some(Sec::Encrypted));
        assert_eq!(request(link, &mut tasks, &[0x0A, 0x03, 0x00]), [0x01, 0x0A, 0x03, 0x00, 0x05]);
        if refresh == Refresh::BondThenKeys {
            // The central's keys on that link fail the pairing.
            assert_eq!(smp(link, &mut tasks, &pdu::<17>(0x08, &CENTRAL_IRK), true), [vec![0x05, 0x08]]);
            tasks.step();
            assert_eq!(link.calls(), [Seen::Disconnect(0x05)]);
            assert_eq!(next!(conn), ConnEvent::PairingFailed(super::smp::Reason::UNSPECIFIED));
        } else {
            // The pairing's timer ends the link.
            link.advance(30_000);
            tasks.step();
            assert!(link.calls().contains(&Seen::Disconnect(0x13)));
        }
        while let Poll::Ready(event) = poll(pin!(conn.next())) {
            assert!(!matches!(event, ConnEvent::Bonded(_) | ConnEvent::BondUpdated(_)), "no bond");
        }
        assert_eq!(conn.security(), Some(Sec::Encrypted));
        // A key pair and a Diffie-Hellman key per pairing, and the refill
        // after the failed one.
        assert_eq!(multiplications.get(), 5);
    }
}

/// Passkey Entry on the link that bonded, from a central on a resolvable
/// private address the link layer did not resolve that sends no identity
/// keys this time, replaces the bond of that central with the new key: the
/// bond is the link's, whatever the address on the air, as Zephyr keeps the
/// keys of the connection under the identity the first pairing gave it.
#[cfg(feature = "passkey")]
#[test]
fn passkey_entry_without_identity_keys_on_the_link_that_bonded_replaces_its_bond() {
    use super::{
        gatt::Sec,
        smp::{IoCapability, Security, tests::LINUX_AUTH},
    };
    let config = Config::new(Some(example::PARAMS), Unclaimed::Keep)
        .with_security(Security::new(IoCapability::KeyboardOnly, false));
    let host = Host::new(MockLink::new(), &keyboard::DB, config);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    let local = local_rpa();
    let rpa = Peer::new([1, 2, 3, 4, 5, 0x45], true);
    link.connect(rpa, None, local);
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();
    _ = just_works_bond(link, &mut tasks, &identity, (rpa, local));
    assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: false });
    assert!(matches!(next!(conn), ConnEvent::Bonded(_)), "no bond");

    // Passkey Entry on the same link, with no identity keys from the central.
    let passkey = 271_828;
    let mut display = Central::new([0x04, 0x00, LINUX_AUTH, 0x10, 0x05, 0x07], local).with_passkey(passkey);
    display.address = rpa;
    smp(link, &mut tasks, &display.request, true);
    let key = smp(link, &mut tasks, &display.public_key(), true);
    display.take_public_key(assert_some!(key.first()));
    assert_eq!(next!(conn), ConnEvent::PasskeyRequested);
    assert_eq!(conn.enter_passkey(Some(passkey)), Ok(()));
    passkey_rounds(link, &mut tasks, &mut display, passkey);
    assert_eq!(smp(link, &mut tasks, &display.check(), true), [display.expected_check().to_vec()]);
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: true, status: 0 });
    tasks.step();
    let mut second = display.ltk;
    second.reverse();
    assert_eq!(link.calls(), [Seen::Ltk(Some(second))]);
    assert_eq!(link.deliver().len(), 2, "our identity keys");
    tasks.step();
    let ConnEvent::Bonded(new_bond) = ({
        let value = next!(conn);
        assert!(matches!(value, ConnEvent::Bonded(_)), "the bond keeps the old key");
        value
    }) else {
        return;
    };
    assert_eq!(new_bond.ltk, second);
    assert!(new_bond.authenticated);
    assert_eq!(new_bond.peer.peer(), Peer::new(CENTRAL_IDENTITY, false));
    assert_eq!(new_bond.peer_irk, Some(CENTRAL_IRK));
    assert_eq!(conn.security(), Some(Sec::Authenticated));
    assert_eq!(multiplications.get(), 4, "a key pair and a Diffie-Hellman key per pairing");
}

/// With `require_mitm`, a second Passkey Entry pairing on the link that
/// bonded is refused before the Pairing Response: the link's key is already
/// authenticated, so the new one would only replace it, and the central's
/// key would differ from the bond the firmware stored, or refused to store.
/// The link keeps its key and level.
#[cfg(feature = "passkey")]
#[test]
fn a_second_passkey_entry_on_the_link_that_bonded_is_refused_with_mitm_required() {
    use super::{gatt::Sec, smp::tests::request_with_io};
    let host = keyboard_host();
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    let local = local_rpa();
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();

    let passkey = 314_159;
    let mut central = Central::new(request_with_io(0x04), local).with_passkey(passkey);
    assert_eq!(smp(link, &mut tasks, &central.request, false).len(), 1, "the Pairing Response");
    let key = smp(link, &mut tasks, &central.public_key(), false);
    central.take_public_key(assert_some!(key.first()));
    assert_eq!(next!(conn), ConnEvent::PasskeyRequested);
    assert_eq!(conn.enter_passkey(Some(passkey)), Ok(()));
    passkey_rounds(link, &mut tasks, &mut central, passkey);
    assert_eq!(smp(link, &mut tasks, &central.check(), false), [central.expected_check().to_vec()]);
    let mut ltk = central.ltk;
    ltk.reverse();
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(Some(ltk))]);
    exchange_identities(link, &mut tasks, &identity);
    assert_eq!(next!(conn), ConnEvent::Encrypted { bonded: false });
    let ConnEvent::Bonded(bond) = ({
        let value = next!(conn);
        assert!(matches!(value, ConnEvent::Bonded(_)), "no bond");
        value
    }) else {
        return;
    };
    assert!(bond.authenticated);
    assert_eq!(multiplications.get(), 2);

    // The same central pairs again on that link, with a passkey again.
    let second = Central::new(request_with_io(0x04), local).with_passkey(passkey);
    assert_eq!(smp(link, &mut tasks, &second.request, true), [vec![0x05, 0x03]]);
    tasks.step();
    assert_eq!(link.calls(), [], "no new key and no disconnection");
    while let Poll::Ready(event) = poll(pin!(conn.next())) {
        assert!(
            !matches!(
                event,
                ConnEvent::Bonded(_)
                    | ConnEvent::BondUpdated(_)
                    | ConnEvent::PasskeyRequested
                    | ConnEvent::PairingFailed(_)
            ),
            "the refusal reports nothing"
        );
    }
    assert_eq!(conn.security(), Some(Sec::Authenticated));
    // No key pair was used for it.
    assert_eq!(multiplications.get(), 2);
}

#[cfg(feature = "passkey")]
#[test]
#[should_panic(expected = "authenticated attributes")]
fn a_table_with_authenticated_attributes_needs_passkey_entry() {
    let _host = Host::new(MockLink::new(), &keyboard::DB, Config::new(None, Unclaimed::Keep));
}

/// The host's futures over the link layer are [`Send`], so a firmware's
/// tasks that await them pass Clippy's `future_not_send`: the port is
/// [`Sync`], the application [`Sync`], the AES and random source [`Send`].
/// The futures are only built, never polled.
#[test]
fn the_host_s_futures_over_the_link_layer_are_send() {
    /// Takes a future that is [`Send`].
    fn send<F>(_future: F)
    where
        F: Future + Send,
    {
    }
    /// Takes an async function whose future is [`Send`].
    fn send_fn<A, F>(_function: fn(A) -> F)
    where
        F: Future + Send,
    {
    }
    /// Takes an async method with two arguments whose future is [`Send`].
    fn send_fn3<A, B, C, F>(_function: fn(A, B, C) -> F)
    where
        F: Future + Send,
    {
    }
    static SHARED: link::Shared = link::Shared::new();
    static HOST: Host<link::Link<'static>> =
        Host::new(link::Link::new(&SHARED), &example::DB, Config::new(Some(example::PARAMS), Unclaimed::Keep));
    let mut run_device = Device(1);
    let mut crypto_device = Device(2);
    send(HOST.run(&App, &mut run_device));
    send(HOST.crypto(&mut crypto_device, || {}));
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    send(HOST.advertise(&advertising, &identity));
    let next: fn(&'static super::Conn<'static, link::Link<'static>>) -> _ = super::Conn::next;
    send_fn(next);
    let notify: fn(&'static super::Conn<'static, link::Link<'static>>, super::gatt::Char, &'static [u8]) -> _ =
        super::Conn::notify;
    send_fn3(notify);
    let update: fn(&'static super::Battery, &'static super::Conn<'static, link::Link<'static>>, u8) -> _ =
        super::Battery::update;
    send_fn3(update);
}

#[test]
fn a_failed_pairing_is_followed_by_a_new_key_pair_and_a_bond_by_none() {
    let host = host(Unclaimed::Keep);
    let link = host.port();
    tasks!(host, tasks, multiplications);
    let identity = identity(1);
    let advertising = assert_ok!(example::advertising(Mode::Pairing, None));
    let mut advertise = pin!(host.advertise(&advertising, &identity));
    assert!(poll(advertise.as_mut()).is_pending());
    tasks.step();
    assert!(poll(advertise.as_mut()).is_pending());
    let local = local_rpa();
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let conn = assert_ok!(ready!(advertise.as_mut()));
    link.calls();

    // The central fails the pairing once it has our public key; the link
    // ends.
    let central = Central::new(linux_request(true, true), local);
    smp(link, &mut tasks, &central.request, false);
    let first = smp(link, &mut tasks, &central.public_key(), false);
    assert_eq!(multiplications.get(), 2);
    assert_eq!(smp(link, &mut tasks, &[0x05, 0x04], false), Vec::<Vec<u8>>::new());
    assert_eq!(next!(conn), ConnEvent::PairingFailed(super::smp::Reason::CONFIRM_VALUE_FAILED));
    // The key pair it saw is dropped, and a new one made in idle time.
    assert_eq!(multiplications.get(), 3);
    link.disconnect_link(0x05);
    tasks.step();
    assert_eq!(next!(conn), ConnEvent::Disconnected(0x05));
    link.calls();
    // The waiting interval of Repeated Attempts passes.
    link.advance(2_000);

    // The next pairable call advertises at once, and its pairing computes
    // only the Diffie-Hellman key, with a public key never shown before.
    let mut next_call = pin!(host.advertise(&advertising, &identity));
    assert!(poll(next_call.as_mut()).is_pending());
    assert_eq!(link.calls().last(), Some(&Seen::Advertise(32, 0)));
    link.connect(Peer::new(CENTRAL_ADDRESS, false), None, local);
    tasks.step();
    let next_conn = assert_ok!(ready!(next_call.as_mut()));
    link.calls();
    let mut next_central = Central::new(linux_request(true, true), local);
    smp(link, &mut tasks, &next_central.request, false);
    let answer = smp(link, &mut tasks, &next_central.public_key(), false);
    assert_eq!(answer.len(), 2);
    assert_ne!(assert_some!(answer.first()), assert_some!(first.first()));
    assert_eq!(multiplications.get(), 4);
    next_central.take_public_key(assert_some!(answer.first()));
    next_central.take_confirm(assert_some!(answer.get(1)));
    let random = smp(link, &mut tasks, &next_central.random(), false);
    next_central.take_random(assert_some!(random.first()));
    let check = next_central.check();
    assert_eq!(smp(link, &mut tasks, &check, false), [next_central.expected_check().to_vec()]);
    let mut ltk = next_central.ltk;
    ltk.reverse();
    link.event(Event::LtkRequest { ediv: 0, rand: [0; 8] });
    link.event(Event::Encryption { on: true, refresh: false, status: 0 });
    tasks.step();
    assert_eq!(link.calls(), [Seen::Ltk(Some(ltk))]);
    assert_eq!(link.deliver().len(), 2);
    link.ack();
    assert_eq!(smp(link, &mut tasks, &pdu::<17>(0x08, &CENTRAL_IRK), true), Vec::<Vec<u8>>::new());
    let mut central_identity = [0x09, 0x00, 0, 0, 0, 0, 0, 0];
    central_identity[2..].copy_from_slice(&CENTRAL_IDENTITY);
    assert_eq!(smp(link, &mut tasks, &central_identity, true), Vec::<Vec<u8>>::new());
    assert_eq!(next!(next_conn), ConnEvent::Encrypted { bonded: false });
    assert!(matches!(next!(next_conn), ConnEvent::Bonded(_)));
    // Nothing is computed after the bond, while the central discovers the
    // table and the application sends its input.
    link.advance(5_000);
    tasks.step();
    assert_eq!(multiplications.get(), 4);
}
