//! The Service Changed characteristic and the change-aware state of the
//! bonded client: the indication to a change-unaware client, the bond that
//! records the layout once the client is change-aware, and Robust Caching's
//! Database Out Of Sync (0x12).

use super::*;
use crate::host::gatt::{CCC_INDICATE, Uuid, Value};

/// The battery level the handler reads.
const LEVEL: ValueId = ValueId::new(0);

crate::gatt! {
    /// A table with Service Changed first in its GATT service.
    const DB;
    service 0x1800 {
        char 0x2A00 [read] = Value::Const(b"Test");
    }
    service 0x1801 {
        /// The Service Changed characteristic.
        char SERVICE_CHANGED: 0x2A05 [indicate] = Value::Empty;
        ccc;
        char 0x2B2A [read] = Value::Hash;
        char 0x2B29 [read, write] = Value::ClientFeatures;
        #[cfg(feature = "eatt")]
        char 0x2B3A [read] = Value::ServerFeatures;
    }
    service 0x180F {
        /// The battery level.
        char BATTERY: 0x2A19 [read, notify] = Value::Dynamic(LEVEL);
        ccc;
    }
}

/// The handle of the Client Supported Features' value.
const CLIENT_FEATURES: u16 = 11;
/// The Service Changed indication for the whole range.
const INDICATION: [u8; 7] = [0x1D, 6, 0, 0x01, 0x00, 0xFF, 0xFF];

/// The bond of the central of [`reconnect`] on [`DB`], with Service
/// Changed's indications enabled if `indicating`, the Client Supported
/// Features `features`, and a layout that is not the table's, as after a
/// firmware update, if `stale`.
fn bond(indicating: bool, features: u8, stale: bool) -> Bond {
    let mut bond = Bond::new(
        IdentityAddress::valid(Peer::new(CENTRAL_IDENTITY, false)),
        None,
        [0x77; 16],
        identity().variant(),
        &DB,
    );
    if indicating {
        bond.cccd = u32::from(CCC_INDICATE);
    }
    bond.client_features = features;
    if stale {
        bond.layout = bond.layout.map(|layout| !layout);
    }
    bond
}

/// A reconnection of the bonded central of `bond`, encrypted with its key;
/// returns the engine and the link's epoch, its encryption event taken.
fn reconnect(bond: Bond) -> (Engine, Epoch) {
    let mut engine = Engine::new(&DB, example::CONFIG);
    engine.advertise(false, &identity(), Some(bond), Duration::from_secs(20));
    engine.connected(&info(Peer::new([3; 6], true), Some(Peer::new(CENTRAL_IDENTITY, false))), at(0));
    let connected = engine.epoch();
    assert!(connected.is_some(), "connected");
    let epoch = connected.unwrap_or(Epoch::for_test(0));
    engine.on_event(&Event::LtkRequest { ediv: 0, rand: [0; 8] }, at(0));
    assert_eq!(engine.take_command(Some(0), at(0)), Some(Command::HoldLatency(true)));
    assert_eq!(engine.take_command(Some(0), at(0)), Some(Command::LtkReply { epoch, key: Some([0x77; 16]) }));
    engine.on_event(&Event::Encryption { on: true, refresh: false, status: 0 }, at(10));
    assert_eq!(engine.take_event(epoch), Some(ConnEvent::Encrypted { bonded: true }));
    (engine, epoch)
}

/// The next event, which is to be a [`ConnEvent::BondUpdated`]: its bond.
fn updated(engine: &mut Engine, epoch: Epoch) -> Bond {
    let event = engine.take_event(epoch);
    assert!(matches!(event, Some(ConnEvent::BondUpdated(_))), "no update");
    match event {
        Some(ConnEvent::BondUpdated(bond)) => bond,
        _ => bond(false, 0, true),
    }
}

/// A Read Request of the battery level.
fn read_battery() -> [u8; 3] {
    let [handle0, handle1] = BATTERY.handle().to_le_bytes();
    [0x0A, handle0, handle1]
}

#[test]
fn the_table_keeps_service_changed_first_in_its_gatt_service() {
    let changed = assert_some!(DB.service_changed());
    assert_eq!((changed.handle(), changed.cccd()), (6, Some(0)));
    assert_eq!(SERVICE_CHANGED, changed);
    assert_eq!(assert_some!(DB.attr(5)).uuid(), Uuid::U16(0x2A05));
}

#[test]
fn a_change_unaware_client_gets_the_indication_once_and_its_confirmation_stores_the_layout() {
    let mut device = Device(9);
    let (mut engine, epoch) = reconnect(bond(true, 0, true));
    assert!(engine.has_output());
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(10))), [INDICATION]);
    assert_eq!(engine.take_event(epoch), None, "nothing to store before the confirmation");
    assert!(!assert_some!(engine.bond()).layout_known(&DB));
    receive_as(&mut engine, &mut device, 4, &[0x1E], true, at(20));
    let stored = updated(&mut engine, epoch);
    assert!(stored.layout_known(&DB));
    assert!(assert_some!(Bond::from_bytes(&stored.to_bytes())).layout_known(&DB));
    // Once per link: a second confirmation, or any later traffic, sends
    // nothing more.
    receive_as(&mut engine, &mut device, 4, &[0x1E], true, at(30));
    assert_eq!(drain(&mut engine, 4, at(30)), []);
    assert_eq!(engine.take_event(epoch), None);
}

#[test]
fn the_indication_waits_for_the_client_to_enable_it() {
    let mut device = Device(9);
    let (mut engine, epoch) = reconnect(bond(false, 0, true));
    assert_eq!(drain(&mut engine, 4, at(10)), []);
    // The client discovers the table again and enables the indication: the
    // Write Response, then the indication.
    receive_as(&mut engine, &mut device, 4, &[0x12, 7, 0, 0x02, 0x00], true, at(20));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(20))), [&[0x13][..], &INDICATION]);
    let stored = updated(&mut engine, epoch);
    assert_eq!(stored.cccd, u32::from(CCC_INDICATE));
    assert!(!stored.layout_known(&DB));
    receive_as(&mut engine, &mut device, 4, &[0x1E], true, at(30));
    assert!(updated(&mut engine, epoch).layout_known(&DB));
}

/// A client that enables Service Changed's indications before the link is
/// encrypted, as the descriptor is open, keeps them once the bond's
/// configuration is restored: the indication goes out, and the bond records
/// the subscription beside the bond's own. Also where the write comes after
/// the key went to the link layer, before the encryption.
#[test]
fn a_service_changed_subscription_written_before_the_encryption_survives_the_restore() {
    let mut device = Device(9);
    let mut engine = Engine::new(&DB, example::CONFIG);
    // The bond keeps the battery level's notifications.
    let mut kept = bond(false, 0, true);
    kept.cccd = 0x0004;
    engine.advertise(false, &identity(), Some(kept), Duration::from_secs(20));
    engine.connected(&info(Peer::new([3; 6], true), Some(Peer::new(CENTRAL_IDENTITY, false))), at(0));
    let epoch = assert_some!(engine.epoch());
    engine.on_event(&Event::LtkRequest { ediv: 0, rand: [0; 8] }, at(6));
    assert_eq!(engine.take_command(Some(0), at(6)), Some(Command::HoldLatency(true)));
    assert_eq!(engine.take_command(Some(0), at(6)), Some(Command::LtkReply { epoch, key: Some([0x77; 16]) }));
    receive_as(&mut engine, &mut device, 4, &[0x12, 7, 0, 0x02, 0x00], false, at(7));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(7))), [[0x13]]);
    assert_eq!(engine.take_event(epoch), None, "nothing to store before the restore");
    engine.on_event(&Event::Encryption { on: true, refresh: false, status: 0 }, at(10));
    assert_eq!(engine.take_event(epoch), Some(ConnEvent::Encrypted { bonded: true }));
    receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(20));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(20))), [&[0x0B, 90][..], &INDICATION]);
    assert_eq!(updated(&mut engine, epoch).cccd, 0x0006);
}

#[test]
fn a_change_aware_client_and_a_new_bond_get_no_indication() {
    let mut device = Device(9);
    let (mut engine, epoch) = reconnect(bond(true, 0, false));
    assert_eq!(drain(&mut engine, 4, at(10)), []);
    receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(20));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(20))), [[0x0B, 90]]);
    assert_eq!(engine.take_event(epoch), None);
    // A link not yet encrypted with the bond's key is no bonded client's.
    let mut fresh = Engine::new(&DB, example::CONFIG);
    fresh.advertise(false, &identity(), Some(bond(true, 0, true)), Duration::from_secs(20));
    fresh.connected(&info(Peer::new([3; 6], true), Some(Peer::new(CENTRAL_IDENTITY, false))), at(0));
    assert_eq!(drain(&mut fresh, 4, at(0)), []);
}

#[test]
fn a_bond_from_a_table_without_service_changed_moves_its_subscriptions_and_learns_the_layout() {
    let mut device = Device(9);
    // The battery level's notifications, at its index before the table had
    // Service Changed, and no layout.
    let mut old = bond(false, 0, false);
    old.layout = None;
    old.cccd = 0x0001;
    let (mut engine, epoch) = reconnect(old);
    assert!(engine.is_subscribed(epoch, BATTERY));
    assert_eq!(drain(&mut engine, 4, at(10)), []);
    receive_as(&mut engine, &mut device, 4, &[0x12, 7, 0, 0x02, 0x00], true, at(20));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(20))), [&[0x13][..], &INDICATION]);
    assert_eq!(updated(&mut engine, epoch).cccd, 0x0006);
    receive_as(&mut engine, &mut device, 4, &[0x1E], true, at(30));
    let stored = updated(&mut engine, epoch);
    assert!(stored.layout_known(&DB));
    assert_eq!(stored.cccd, 0x0006);
}

/// A client that uses Robust Caching gets Database Out Of Sync while it is
/// change-unaware, and is change-aware at its next request.
#[test]
fn a_change_unaware_client_with_robust_caching_gets_database_out_of_sync_once() {
    let mut device = Device(9);
    let (mut engine, epoch) = reconnect(bond(false, 0x01, true));
    let [handle0, handle1] = BATTERY.handle().to_le_bytes();
    // Discovery by group and by type of characteristic declarations is not
    // held back.
    receive_as(&mut engine, &mut device, 4, &[0x10, 0x01, 0x00, 0xFF, 0xFF, 0x00, 0x28], true, at(20));
    let groups = att_pdus(&drain(&mut engine, 4, at(20)));
    assert_eq!(groups.first().and_then(|pdu| pdu.first()), Some(&0x11));
    receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(30));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(30))), [[0x01, 0x0A, handle0, handle1, 0x12]]);
    assert_eq!(engine.take_event(epoch), None);
    receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(40));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(40))), [[0x0B, 90]]);
    assert!(updated(&mut engine, epoch).layout_known(&DB));
}

/// After the error, or after reading the Database Hash, any request makes a
/// client with Robust Caching change-aware, also one that names no handle,
/// such as the discovery that follows (Core specification, volume 3, part
/// G, section 2.5.2.1: "and then the server receives another ATT request").
#[test]
fn any_request_after_the_error_or_the_hash_makes_the_client_change_aware() {
    let [handle0, handle1] = BATTERY.handle().to_le_bytes();
    let groups = [0x10, 0x01, 0x00, 0xFF, 0xFF, 0x00, 0x28];
    let information = [0x04, 0x01, 0x00, 0xFF, 0xFF];
    let hash_read = [0x08, 0x01, 0x00, 0xFF, 0xFF, 0x2A, 0x2B];
    for (first, next) in [(read_battery().to_vec(), groups), (hash_read.to_vec(), groups)] {
        for then in [next.as_slice(), information.as_slice()] {
            let mut device = Device(9);
            let (mut engine, epoch) = reconnect(bond(false, 0x01, true));
            receive_as(&mut engine, &mut device, 4, &first, true, at(20));
            let answer = att_pdus(&drain(&mut engine, 4, at(20)));
            if first == read_battery() {
                assert_eq!(answer, [[0x01, 0x0A, handle0, handle1, 0x12]]);
            }
            assert_eq!(engine.take_event(epoch), None, "still change-unaware");
            receive_as(&mut engine, &mut device, 4, then, true, at(30));
            assert!(updated(&mut engine, epoch).layout_known(&DB), "{first:02X?} then {then:02X?}");
            assert_eq!(att_pdus(&drain(&mut engine, 4, at(30))).len(), 1);
            receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(40));
            assert_eq!(att_pdus(&drain(&mut engine, 4, at(40))), [[0x0B, 90]]);
        }
    }
}

/// Reading the Database Hash over the whole range is served while the
/// client is change-unaware, and makes it change-aware at its next request;
/// a command in between is ignored.
#[test]
fn reading_the_hash_makes_a_client_with_robust_caching_change_aware() {
    let mut device = Device(9);
    let (mut engine, epoch) = reconnect(bond(false, 0x01, true));
    receive_as(&mut engine, &mut device, 4, &[0x08, 0x01, 0x00, 0xFF, 0xFF, 0x2A, 0x2B], true, at(20));
    let hash = [&[0x09, 0x12, 0x09, 0x00][..], &DB.hash()].concat();
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(20))), [hash]);
    assert_eq!(engine.take_event(epoch), None);
    let [ccc0, ccc1] = BATTERY.handle().strict_add(1).to_le_bytes();
    receive_as(&mut engine, &mut device, 4, &[0x52, ccc0, ccc1, 0x01, 0x00], true, at(30));
    assert!(!engine.is_subscribed(epoch, BATTERY), "a command of a change-unaware client is ignored");
    receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(40));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(40))), [[0x0B, 90]]);
    assert!(updated(&mut engine, epoch).layout_known(&DB));
    let [features0, features1] = CLIENT_FEATURES.to_le_bytes();
    receive_as(&mut engine, &mut device, 4, &[0x0A, features0, features1], true, at(50));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(50))), [[0x0B, 0x01]]);
}

/// Without Robust Caching a change-unaware client is served as any other.
#[test]
fn without_robust_caching_a_change_unaware_client_is_served() {
    let mut device = Device(9);
    let (mut engine, epoch) = reconnect(bond(false, 0x02, true));
    receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(20));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(20))), [[0x0B, 90]]);
    assert_eq!(engine.take_event(epoch), None, "still change-unaware");
}

/// A client with Robust Caching that confirms the Service Changed
/// indication on the fixed channel while an enhanced bearer is open stays
/// change-unaware, as Zephyr counts the confirmation only for a client on
/// the fixed channel alone: a request on the bearer still gets Database Out
/// Of Sync, and the bond keeps its old layout, until the client reads the
/// Database Hash.
#[cfg(feature = "eatt")]
#[test]
fn the_confirmation_leaves_a_robust_caching_client_with_a_bearer_open_change_unaware() {
    use super::sim::{Kernel, On, Sim};
    let mut sim = Sim::reconnect(Engine::new(&DB, example::CONFIG), bond(true, 0x03, true), Kernel::linux());
    sim.encrypt();
    assert!(sim.kernel.notifications.iter().any(|entry| entry.0 == On::Fixed && entry.1.as_slice() == INDICATION));
    sim.kernel.connect_eatt(2);
    sim.pump();
    let bearers = sim.kernel.bearers();
    let bearer = *assert_some!(bearers.first());
    let now = sim.at();
    receive_as(&mut sim.engine, &mut sim.device, 4, &[0x1E], true, now);
    sim.pump();
    sim.kernel.request_on(On::Chan(bearer), &read_battery());
    sim.pump();
    let [handle0, handle1] = BATTERY.handle().to_le_bytes();
    let refused = assert_some!(sim.kernel.responses.last());
    assert_eq!((refused.0, refused.2.clone()), (On::Chan(bearer), vec![0x01, 0x0A, handle0, handle1, 0x12]));
    assert!(!assert_some!(sim.engine.bond()).layout_known(&DB));
    // Reading the hash makes it change-aware at its next request.
    sim.kernel.request_on(On::Chan(bearer), &[0x08, 0x01, 0x00, 0xFF, 0xFF, 0x2A, 0x2B]);
    sim.pump();
    sim.kernel.request_on(On::Chan(bearer), &read_battery());
    sim.pump();
    let served = assert_some!(sim.kernel.responses.last());
    assert_eq!((served.0, served.2.clone()), (On::Chan(bearer), vec![0x0B, 90]));
    assert!(assert_some!(sim.engine.bond()).layout_known(&DB));
}

/// With an enhanced bearer open, the fixed channel and the bearer each
/// answer a change-unaware client with Robust Caching Database Out Of Sync
/// once and serve its next requests, and the client stays change-unaware,
/// its bond's layout unchanged, until it reads the Database Hash.
#[cfg(feature = "eatt")]
#[test]
fn with_a_bearer_open_each_bearer_gives_the_error_once_and_the_hash_ends_it() {
    use super::sim::{Kernel, On, Sim};
    let mut sim = Sim::reconnect(Engine::new(&DB, example::CONFIG), bond(false, 0x03, true), Kernel::linux());
    sim.encrypt();
    sim.kernel.connect_eatt(2);
    sim.pump();
    let bearers = sim.kernel.bearers();
    let bearer = *assert_some!(bearers.first());
    let [handle0, handle1] = BATTERY.handle().to_le_bytes();
    let refused = vec![0x01, 0x0A, handle0, handle1, 0x12];
    let mut answers = Vec::new();
    for on in [On::Fixed, On::Fixed, On::Chan(bearer), On::Chan(bearer)] {
        sim.kernel.request_on(on, &read_battery());
        sim.pump();
        let answer = assert_some!(sim.kernel.responses.last());
        answers.push((answer.0, answer.2.clone()));
    }
    assert_eq!(answers, [
        (On::Fixed, refused.clone()),
        (On::Fixed, vec![0x0B, 90]),
        (On::Chan(bearer), refused),
        (On::Chan(bearer), vec![0x0B, 90])
    ]);
    assert!(!assert_some!(sim.engine.bond()).layout_known(&DB));
    sim.kernel.request_on(On::Chan(bearer), &[0x08, 0x01, 0x00, 0xFF, 0xFF, 0x2A, 0x2B]);
    sim.pump();
    sim.kernel.request_on(On::Fixed, &read_battery());
    sim.pump();
    let served = assert_some!(sim.kernel.responses.last());
    assert_eq!((served.0, served.2.clone()), (On::Fixed, vec![0x0B, 90]));
    assert!(assert_some!(sim.engine.bond()).layout_known(&DB));
}

/// A bearer that the client closes and opens again in the same slot, with
/// no ATT PDU in between, gives Database Out Of Sync once more, as a new
/// bearer does: the error went out on the old one only.
#[cfg(feature = "eatt")]
#[test]
fn a_bearer_reopened_between_two_requests_gives_the_error_again() {
    use super::sim::{Kernel, On, Sim};
    let mut sim = Sim::reconnect(Engine::new(&DB, example::CONFIG), bond(false, 0x03, true), Kernel::linux());
    sim.encrypt();
    sim.kernel.connect_eatt(2);
    sim.pump();
    let old = assert_some!(sim.kernel.bearers().first().copied());
    let [handle0, handle1] = BATTERY.handle().to_le_bytes();
    let refused = vec![0x01, 0x0A, handle0, handle1, 0x12];
    sim.kernel.request_on(On::Chan(old), &read_battery());
    sim.pump();
    let first = assert_some!(sim.kernel.responses.last());
    assert_eq!((first.0, first.2.clone()), (On::Chan(old), refused.clone()));
    // Closed and opened again by signalling alone: the new channel takes
    // the free slot of the old one.
    _ = sim.kernel.close(old);
    sim.pump();
    sim.kernel.connect_eatt(2);
    sim.pump();
    let new = assert_some!(sim.kernel.bearers().first().copied());
    sim.kernel.request_on(On::Chan(new), &read_battery());
    sim.pump();
    let again = assert_some!(sim.kernel.responses.last());
    assert_eq!((again.0, again.2.clone()), (On::Chan(new), refused));
    sim.kernel.request_on(On::Chan(new), &read_battery());
    sim.pump();
    let served = assert_some!(sim.kernel.responses.last());
    assert_eq!((served.0, served.2.clone()), (On::Chan(new), vec![0x0B, 90]));
    assert!(!assert_some!(sim.engine.bond()).layout_known(&DB));
}

/// Without an enhanced bearer the confirmation makes a client with Robust
/// Caching change-aware.
#[test]
fn the_confirmation_on_the_only_bearer_makes_a_robust_caching_client_change_aware() {
    let mut device = Device(9);
    let (mut engine, epoch) = reconnect(bond(true, 0x03, true));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(10))), [INDICATION]);
    receive_as(&mut engine, &mut device, 4, &[0x1E], true, at(20));
    assert!(updated(&mut engine, epoch).layout_known(&DB));
    receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(30));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(30))), [[0x0B, 90]]);
}

/// A change-unaware client with Robust Caching gets no notification but the
/// Service Changed indication, as Zephyr holds them back: its cache may map
/// the handle to another characteristic. It gets them again once it is
/// change-aware.
#[test]
fn a_change_unaware_client_with_robust_caching_gets_no_notification() {
    let mut device = Device(9);
    // The battery level's notifications restored.
    let mut kept = bond(true, 0x01, true);
    kept.cccd |= 0x0004;
    let (mut engine, epoch) = reconnect(kept);
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(10))), [INDICATION]);
    assert!(engine.is_subscribed(epoch, BATTERY));
    assert_eq!(engine.notification(epoch, BATTERY, &[80]).err(), Some(NotifyError::ChangeUnaware));
    receive_as(&mut engine, &mut device, 4, &[0x1E], true, at(20));
    _ = assert_ok!(engine.notification(epoch, BATTERY, &[80]));
}

/// The Client Supported Features of the bond are restored with it, and
/// those the bonded client writes go into the bond, with or without the
/// feature `eatt`.
#[test]
fn the_client_features_a_bonded_client_writes_go_into_the_bond() {
    let mut device = Device(9);
    let (mut engine, epoch) = reconnect(bond(false, 0x04, false));
    let [features0, features1] = CLIENT_FEATURES.to_le_bytes();
    receive_as(&mut engine, &mut device, 4, &[0x0A, features0, features1], true, at(20));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(20))), [[0x0B, 0x04]]);
    assert_eq!(engine.take_event(epoch), None);
    receive_as(&mut engine, &mut device, 4, &[0x12, features0, features1, 0x05], true, at(30));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(30))), [[0x13]]);
    assert_eq!(updated(&mut engine, epoch).client_features, 0x05);
    assert_eq!(engine.bond().map(|stored| stored.client_features), Some(0x05));
}

/// A change-unaware client without Robust Caching is notified, as in Zephyr:
/// one that never enabled the indication would otherwise get none ever.
#[test]
fn a_change_unaware_client_without_robust_caching_is_notified() {
    let mut kept = bond(false, 0, true);
    kept.cccd = 0x0004;
    let (engine, epoch) = reconnect(kept);
    _ = assert_ok!(engine.notification(epoch, BATTERY, &[80]));
}

/// A bond made under a table without Service Changed: its client never
/// enabled the indication, so none goes out, however long the link lasts,
/// and its restored subscriptions notify at their new handles. Only a client
/// that reads the Database Hash learns of the change.
#[test]
fn a_bond_from_a_table_without_service_changed_gets_no_indication_it_never_enabled() {
    let mut device = Device(9);
    let mut old = bond(false, 0, false);
    old.layout = None;
    old.cccd = 0x0001;
    let (mut engine, epoch) = reconnect(old);
    assert_eq!(drain(&mut engine, 4, at(10)), []);
    receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(20));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(20))), [[0x0B, 90]]);
    engine.on_time(at(60_000));
    assert!(att_pdus(&drain(&mut engine, 4, at(60_000))).is_empty(), "no indication");
    let report = assert_ok!(engine.notification(epoch, BATTERY, &[80]));
    assert_eq!(report.bytes().get(4..), Some(&[0x1B, BATTERY.handle().to_le_bytes()[0], 0, 80][..]));
    assert!(!assert_some!(engine.bond()).layout_known(&DB));
}

/// The calls of the link layer the engine asks for at `now`, with nothing
/// in flight.
fn commands(engine: &mut Engine, now: Instant) -> Vec<Command> {
    let mut taken = Vec::new();
    while let Some(command) = engine.take_command(Some(0), now) {
        taken.push(command);
    }
    taken
}

/// An indication the client never confirms fails its ATT transaction 30 s
/// after it went, as Zephyr's `att_timeout` fails it: the link ends with
/// Remote User Terminated, the fixed channel takes and sends no ATT PDU
/// more, so a late confirmation counts for nothing, and the bond keeps its
/// layout, so the next link indicates again.
#[test]
fn an_unconfirmed_indication_times_out_and_ends_the_link() {
    let mut device = Device(9);
    let (mut engine, epoch) = reconnect(bond(true, 0, true));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(10))), [INDICATION]);
    engine.on_time(at(30_009));
    assert_eq!(engine.next_deadline(), Some(at(10).checked_add(ATT_TIMEOUT).unwrap_or(Instant::MAX)));
    assert!(
        !commands(&mut engine, at(30_009))
            .iter()
            .any(|command| matches!(command, Command::Disconnect { epoch: _, reason: _ }))
    );
    // A request whose response waits when the transaction times out.
    receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(30_009));
    engine.on_time(at(30_010));
    assert_eq!(commands(&mut engine, at(30_010)), [Command::Disconnect { epoch, reason: REMOTE_USER }]);
    assert!(att_pdus(&drain(&mut engine, 4, at(30_010))).is_empty(), "the response is dropped");
    receive_as(&mut engine, &mut device, 4, &[0x1E], true, at(30_020));
    receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(30_020));
    assert!(att_pdus(&drain(&mut engine, 4, at(30_020))).is_empty(), "nothing on the fixed channel");
    assert!(!engine.has_output());
    assert_eq!(engine.notification(epoch, BATTERY, &[80]).err(), Some(NotifyError::Disconnected));
    assert_eq!(engine.take_event(epoch), Some(ConnEvent::Ready));
    assert_eq!(engine.take_event(epoch), None, "no layout to store");
    let kept = assert_some!(engine.bond()).clone();
    assert!(!kept.layout_known(&DB));
    engine.on_event(&Event::Disconnected(0x16), at(30_030));
    assert_eq!(engine.take_event(epoch), Some(ConnEvent::Disconnected(0x16)));
    let (mut next, _) = reconnect(kept);
    assert_eq!(att_pdus(&drain(&mut next, 4, at(10))), [INDICATION]);
}

/// A confirmation within the 30 s completes the transaction: its timer
/// stops, and the link goes on.
#[test]
fn a_confirmation_in_time_stops_the_transaction_timer() {
    let mut device = Device(9);
    let (mut engine, epoch) = reconnect(bond(true, 0, true));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(10))), [INDICATION]);
    receive_as(&mut engine, &mut device, 4, &[0x1E], true, at(29_000));
    assert!(updated(&mut engine, epoch).layout_known(&DB));
    engine.on_time(at(60_000));
    assert!(
        !commands(&mut engine, at(60_000))
            .iter()
            .any(|command| matches!(command, Command::Disconnect { epoch: _, reason: _ }))
    );
    assert!(engine.next_deadline().is_none_or(|deadline| deadline > at(60_000)));
    receive_as(&mut engine, &mut device, 4, &read_battery(), true, at(60_000));
    assert_eq!(att_pdus(&drain(&mut engine, 4, at(60_000))), [[0x0B, 90]]);
}

/// The timeout fails the fixed channel only, as Zephyr detaches only the
/// bearer that timed out: an enhanced bearer still serves its requests until
/// the link ends.
#[cfg(feature = "eatt")]
#[test]
fn the_timeout_leaves_the_enhanced_bearers_serving_until_the_link_ends() {
    use super::sim::{Kernel, On, Sim};
    let mut sim = Sim::reconnect(Engine::new(&DB, example::CONFIG), bond(true, 0, true), Kernel::linux());
    sim.encrypt();
    assert!(sim.kernel.notifications.iter().any(|entry| entry.0 == On::Fixed && entry.1.as_slice() == INDICATION));
    sim.kernel.connect_eatt(2);
    sim.pump();
    let bearers = sim.kernel.bearers();
    let bearer = *assert_some!(bearers.first());
    sim.advance(ATT_TIMEOUT.as_millis());
    let answered = sim.kernel.responses.len();
    sim.kernel.request_on(On::Fixed, &read_battery());
    sim.pump();
    assert_eq!(sim.kernel.responses.len(), answered, "the fixed channel answers no more");
    sim.kernel.request_on(On::Chan(bearer), &read_battery());
    sim.pump();
    let served = assert_some!(sim.kernel.responses.last());
    assert_eq!((served.0, served.2.clone()), (On::Chan(bearer), vec![0x0B, 90]));
}
