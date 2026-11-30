//! Tests of the Client Supported Features and Robust Caching, which the
//! server serves with or without the feature `eatt`: the bits the client
//! sets, Database Out Of Sync (0x12) for a change-unaware client and the
//! ways it becomes change-aware.

use super::*;
use alloc::vec;

crate::gatt! {
    /// The table of these tests, the same with or without `eatt` up to
    /// handle 9.
    ///
    /// | Handle | Attribute |
    /// |---|---|
    /// | 1 to 4 | Battery service: the level (3, 90 %, notifies), its configuration (4) |
    /// | 5 to 9 | GATT service: Database Hash (7), Client Supported Features (9) |
    /// | 10, 11 | with `eatt`, the Server Supported Features (11) |
    const DB;
    service 0x180F {
        /// The battery level.
        char LEVEL: 0x2A19 [read, notify] = Value::Dynamic(BATTERY_LEVEL_VALUE);
        ccc;
    }
    service 0x1801 {
        char 0x2B2A [read] = Value::Hash;
        char 0x2B29 [read, write] = Value::ClientFeatures;
        #[cfg(feature = "eatt")]
        char 0x2B3A [read] = Value::ServerFeatures;
    }
}

/// The battery level's configuration.
const LEVEL_CCC: u8 = 4;
/// The Database Hash's value.
const HASH: u8 = 7;
/// The Client Supported Features' value.
const CLIENT: u8 = 9;
/// The Server Supported Features' value.
#[cfg(feature = "eatt")]
const SERVER: u8 = 11;

/// The Error Response to `opcode` for `handle` with `code`.
const fn error(opcode: u8, handle: u8, code: u8) -> [u8; 5] { [0x01, opcode, handle, 0x00, code] }

/// A server whose client uses Robust Caching and is change-unaware.
fn change_unaware() -> Server {
    let mut server = Server::new(&DB);
    server.restore_client_features(0x01);
    server.set_change_unaware();
    server
}

/// Whether `answer` is Database Out Of Sync.
fn out_of_sync(answer: Option<&[u8]>) -> bool { matches!(answer, Some(&[0x01, _, _, _, 0x12])) }

#[test]
fn the_client_features_keep_bits_0_to_2_and_never_lose_one() {
    let app = App::new();
    let mut server = Server::new(&DB);
    // No response is an empty one, which none of the expected ones is.
    let mut open = |request: &[u8]| exchange(&mut server, &app, request, Sec::Open).unwrap_or_default();
    // They read without encryption, 0 on a new link.
    assert_eq!(*open(&[0x0A, CLIENT, 0x00]), [0x0B, 0x00]);
    // With `eatt` the server's read EATT Supported, and cannot be written.
    #[cfg(feature = "eatt")]
    assert_eq!(*open(&[0x0A, SERVER, 0x00]), [0x0B, 0x01]);
    #[cfg(feature = "eatt")]
    assert_eq!(*open(&[0x08, 0x01, 0x00, 0xFF, 0xFF, 0x3A, 0x2B]), [0x09, 0x03, SERVER, 0x00, 0x01]);
    #[cfg(feature = "eatt")]
    assert_eq!(*open(&[0x12, SERVER, 0x00, 0x00]), error(0x12, SERVER, 0x03));
    // Without it there are none to read.
    #[cfg(not(feature = "eatt"))]
    assert_eq!(*open(&[0x08, 0x01, 0x00, 0xFF, 0xFF, 0x3A, 0x2B]), error(0x08, 1, 0x0A));
    // Octet 0 holds them; its bits 3 to 7 and the octets after it are
    // ignored.
    assert_eq!(*open(&[0x12, CLIENT, 0x00, 0xFD, 0xFF, 0xFF]), [0x13]);
    assert_eq!(*open(&[0x0A, CLIENT, 0x00]), [0x0B, 0x05]);
    // BlueZ with one channel writes 05, with more 07: a bit more is taken.
    assert_eq!(*open(&[0x12, CLIENT, 0x00, 0x07]), [0x13]);
    assert_eq!(server.client_features(), 0x07);
    // A write that clears a bit is not allowed and changes nothing, an
    // empty one included; a Write Command that would is dropped.
    let mut open_raw = |request: &[u8]| exchange(&mut server, &app, request, Sec::Open);
    assert_eq!(*assert_some!(open_raw(&[0x12, CLIENT, 0x00, 0x05])), error(0x12, CLIENT, 0x13));
    assert_eq!(*assert_some!(open_raw(&[0x12, CLIENT, 0x00])), error(0x12, CLIENT, 0x13));
    assert_eq!(open_raw(&[0x52, CLIENT, 0x00, 0x00]), None);
    assert_eq!(*assert_some!(open_raw(&[0x12, CLIENT, 0x00, 0x07])), [0x13]);
    assert_eq!(server.client_features(), 0x07);
    // On a new link an empty write is 0.
    let mut new_link = Server::new(&DB);
    assert_eq!(*assert_some!(exchange(&mut new_link, &app, &[0x12, CLIENT, 0x00], Sec::Open)), [0x13]);
    assert_eq!(new_link.client_features(), 0);
    // A bond adds its bits to those written before the encryption.
    assert_eq!(exchange(&mut new_link, &app, &[0x52, CLIENT, 0x00, 0x04], Sec::Open), None);
    new_link.restore_client_features(0xF9);
    assert_eq!(new_link.client_features(), 0x05);
    assert_eq!(
        *assert_some!(exchange(&mut new_link, &app, &[0x12, CLIENT, 0x00, 0x04], Sec::Open)),
        error(0x12, CLIENT, 0x13)
    );
}

#[test]
fn a_change_unaware_client_gets_database_out_of_sync_for_requests_that_name_handles() {
    let app = App::new();
    let [level0, level1] = LEVEL.handle().to_le_bytes();
    // Discovery that names no handle of a value is served as it is.
    let mut discovery = vec![
        vec![0x02, 0x17, 0x00],
        vec![0x04, 0x01, 0x00, 0xFF, 0xFF],
        vec![0x06, 0x01, 0x00, 0xFF, 0xFF, 0x00, 0x28, 0x0F, 0x18],
        vec![0x10, 0x01, 0x00, 0xFF, 0xFF, 0x00, 0x28],
        vec![0x08, 0x01, 0x00, 0x10, 0x00, 0x03, 0x28],
        vec![0x08, 0x01, 0x00, 0x10, 0x00, 0x02, 0x28],
        vec![0x08, 0x01, 0x00, 0xFF, 0xFF, 0x19, 0x2A],
    ];
    if cfg!(feature = "eatt") {
        discovery.push(vec![0x18, 0x00]);
    }
    for request in discovery {
        let mut server = change_unaware();
        assert!(!out_of_sync(exchange(&mut server, &app, &request, Sec::Encrypted).as_deref()), "{request:02X?}");
        assert!(!server.change_aware(), "{request:02X?}");
    }
    // Requests that name handles get the error, naming the first handle;
    // the next request is served and makes the client change-aware.
    let mut gated = vec![
        (vec![0x0A, level0, level1], LEVEL.handle()),
        (vec![0x0C, level0, level1, 0x00, 0x00], LEVEL.handle()),
        (vec![0x12, LEVEL_CCC, 0x00, 0x01, 0x00], u16::from(LEVEL_CCC)),
        (vec![0x08, 0x01, 0x00, 0x20, 0x00, 0x19, 0x2A], 1),
    ];
    if cfg!(feature = "eatt") {
        gated.push((vec![0x20, level0, level1, LEVEL_CCC, 0x00], LEVEL.handle()));
        gated.push((vec![0x16, LEVEL_CCC, 0x00, 0x00, 0x00, 0x01], u16::from(LEVEL_CCC)));
    }
    for (request, handle) in gated {
        let mut server = change_unaware();
        let [handle0, handle1] = handle.to_le_bytes();
        let answer = exchange(&mut server, &app, &request, Sec::Encrypted);
        assert_eq!(
            answer.as_deref(),
            Some(&[0x01, request.first().copied().unwrap_or_default(), handle0, handle1, 0x12][..]),
            "{request:02X?}"
        );
        assert!(!server.change_aware());
        assert!(!out_of_sync(exchange(&mut server, &app, &request, Sec::Encrypted).as_deref()), "{request:02X?}");
        assert!(server.change_aware(), "{request:02X?}");
    }
}

#[test]
fn a_change_unaware_client_s_command_is_ignored() {
    let app = App::new();
    let mut server = change_unaware();
    assert_eq!(exchange(&mut server, &app, &[0x52, LEVEL_CCC, 0x00, 0x01, 0x00], Sec::Encrypted), None);
    assert!(!server.subscriptions().notifying(0));
    // A command does not count as the request after the error.
    let read = [0x0A, LEVEL_CCC, 0x00];
    assert!(out_of_sync(exchange(&mut server, &app, &read, Sec::Encrypted).as_deref()));
    assert_eq!(exchange(&mut server, &app, &[0x52, LEVEL_CCC, 0x00, 0x01, 0x00], Sec::Encrypted), None);
    assert!(!server.change_aware());
    assert_eq!(exchange(&mut server, &app, &read, Sec::Encrypted).as_deref(), Some(&[0x0B, 0x00, 0x00][..]));
    assert!(server.change_aware());
}

#[test]
fn reading_the_hash_makes_a_change_unaware_client_change_aware_with_its_next_request() {
    let app = App::new();
    let mut server = change_unaware();
    // BlueZ's read of the hash, over the whole range, is served; a Read of
    // its handle names a handle, and gets the error first.
    let hash = exchange(&mut server, &app, &[0x08, 0x01, 0x00, 0xFF, 0xFF, 0x2A, 0x2B], Sec::Encrypted);
    assert_eq!(hash, Some([&[0x09, 0x12, HASH, 0x00][..], &DB.hash()].concat()));
    assert!(!server.change_aware());
    let read = [0x0A, LEVEL_CCC, 0x00];
    assert_eq!(exchange(&mut server, &app, &read, Sec::Encrypted).as_deref(), Some(&[0x0B, 0x00, 0x00][..]));
    assert!(server.change_aware());
    let mut by_handle = change_unaware();
    assert!(out_of_sync(exchange(&mut by_handle, &app, &[0x0A, HASH, 0x00], Sec::Encrypted).as_deref()));
    assert_eq!(
        exchange(&mut by_handle, &app, &[0x0A, HASH, 0x00], Sec::Encrypted),
        Some([&[0x0B][..], &DB.hash()].concat())
    );
    assert!(by_handle.change_aware());
}

#[test]
fn a_change_unaware_client_with_robust_caching_gets_no_notification() {
    let app = App::new();
    let mut server = Server::new(&DB);
    golden(&mut server, &app, &[0x12, LEVEL_CCC, 0x00, 0x01, 0x00], &[0x13]);
    golden(&mut server, &app, &[0x12, CLIENT, 0x00, 0x01], &[0x13]);
    let mut out = [0_u8; MTU];
    assert_eq!(server.notify(LEVEL, &[50], Sec::Encrypted, &mut out), Ok(4));
    server.set_change_unaware();
    assert_eq!(server.notify(LEVEL, &[50], Sec::Encrypted, &mut out), Err(NotifyError::ChangeUnaware));
    assert!(out_of_sync(exchange(&mut server, &app, &[0x0A, LEVEL_CCC, 0x00], Sec::Encrypted).as_deref()));
    golden(&mut server, &app, &[0x0A, LEVEL_CCC, 0x00], &[0x0B, 0x01, 0x00]);
    assert_eq!(server.notify(LEVEL, &[50], Sec::Encrypted, &mut out), Ok(4));
}

#[test]
fn without_robust_caching_a_change_unaware_client_is_served() {
    let app = App::new();
    let mut server = Server::new(&DB);
    server.restore_client_features(0x06);
    server.set_change_unaware();
    assert_eq!(
        exchange(&mut server, &app, &[0x0A, LEVEL_CCC, 0x00], Sec::Encrypted).as_deref(),
        Some(&[0x0B, 0x00, 0x00][..])
    );
    assert!(!server.change_aware());
    let mut out = [0_u8; MTU];
    golden(&mut server, &app, &[0x12, LEVEL_CCC, 0x00, 0x01, 0x00], &[0x13]);
    assert_eq!(server.notify(LEVEL, &[50], Sec::Encrypted, &mut out), Ok(4));
}

/// The answer to `request` on the enhanced bearer `bearer`.
#[cfg(feature = "eatt")]
fn on_bearer(server: &mut Server, bearer: BearerId, request: &[u8]) -> Option<Vec<u8>> {
    let app = App::new();
    let mut slot = [0; ATT_MAX];
    let len = server.handle_on(Bearer::Enhanced { bearer, mtu: ATT_MAX }, request, Sec::Encrypted, &app, &mut slot)?;
    slot.get(..len).map(<[u8]>::to_vec)
}

/// With an enhanced bearer open, each bearer gives Database Out Of Sync
/// once and serves the requests after it, while the client stays
/// change-unaware and gets no notification; only reading the Database Hash
/// makes it change-aware, at its next request on any bearer.
#[cfg(feature = "eatt")]
#[test]
fn with_enhanced_bearers_each_gives_the_error_once_and_only_the_hash_makes_the_client_change_aware() {
    let app = App::new();
    let mut server = change_unaware();
    let bearer = BearerId::FIRST;
    server.set_enhanced_open(bearer, true);
    golden(&mut server, &app, &[0x12, LEVEL_CCC, 0x00, 0x01, 0x00], &error(0x12, LEVEL_CCC, 0x12));
    let read = [0x0A, LEVEL_CCC, 0x00];
    // The fixed channel gave the error: its next request is served, but
    // with the bearer open it leaves the client change-unaware.
    golden(&mut server, &app, &[0x12, LEVEL_CCC, 0x00, 0x01, 0x00], &[0x13]);
    golden(&mut server, &app, &read, &[0x0B, 0x01, 0x00]);
    assert!(!server.change_aware());
    let mut out = [0_u8; MTU];
    assert_eq!(server.notify(LEVEL, &[50], Sec::Encrypted, &mut out), Err(NotifyError::ChangeUnaware));
    // The enhanced bearer gives the error once too, then serves.
    assert!(out_of_sync(on_bearer(&mut server, bearer, &read).as_deref()));
    assert_eq!(on_bearer(&mut server, bearer, &read).as_deref(), Some(&[0x0B, 0x01, 0x00][..]));
    assert_eq!(on_bearer(&mut server, bearer, &read).as_deref(), Some(&[0x0B, 0x01, 0x00][..]));
    assert!(!server.change_aware());
    // The hash, and then a request on any bearer.
    let hash = on_bearer(&mut server, bearer, &[0x08, 0x01, 0x00, 0xFF, 0xFF, 0x2A, 0x2B]);
    assert_eq!(hash, Some([&[0x09, 0x12, HASH, 0x00][..], &DB.hash()].concat()));
    assert!(!server.change_aware());
    golden(&mut server, &app, &read, &[0x0B, 0x01, 0x00]);
    assert!(server.change_aware());
    assert_eq!(server.notify(LEVEL, &[50], Sec::Encrypted, &mut out), Ok(4));
}

/// An enhanced bearer that closes forgets its error, and one opened in its
/// place gives it once again; once the last enhanced bearer is closed, the
/// fixed channel's error and the next request make the client change-aware.
#[cfg(feature = "eatt")]
#[test]
fn a_bearer_opened_anew_gives_the_error_again_and_the_fixed_channel_alone_ends_it() {
    let app = App::new();
    let mut server = change_unaware();
    let bearer = BearerId::FIRST;
    server.set_enhanced_open(bearer, true);
    let read = [0x0A, LEVEL_CCC, 0x00];
    assert!(out_of_sync(on_bearer(&mut server, bearer, &read).as_deref()));
    assert!(!out_of_sync(on_bearer(&mut server, bearer, &read).as_deref()));
    server.set_enhanced_open(bearer, false);
    server.set_enhanced_open(bearer, true);
    assert!(out_of_sync(on_bearer(&mut server, bearer, &read).as_deref()));
    assert!(out_of_sync(exchange(&mut server, &app, &read, Sec::Encrypted).as_deref()));
    golden(&mut server, &app, &read, &[0x0B, 0x00, 0x00]);
    assert!(!server.change_aware());
    server.set_enhanced_open(bearer, false);
    golden(&mut server, &app, &read, &[0x0B, 0x00, 0x00]);
    assert!(server.change_aware());
}
