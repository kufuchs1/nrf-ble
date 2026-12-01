//! Tests of legacy advertising: the target of directed advertising on air,
//! the limits of the advertising and scan response data, and the scan
//! response's turnarounds armed late.

use super::*;
#[cfg(feature = "directed-advertising")]
use crate::advertiser::tests::{CENTRAL, LOCAL_IRK, SAMPLE_IRK, SAMPLE_PRAND, SAMPLE_RPA, directed, resolves, rpa};
use crate::radio::tests::{EMPTY_US, Exchange as _, Shortcuts, T_IFS_US};

#[cfg(feature = "directed-advertising")]
#[test]
fn directed_advertising_targets_a_private_address_of_the_central_s_key() {
    let mut settings = directed();
    settings.kind = Kind::DirectedHighDuty;
    // It puts a resolvable private address made with the central's key on
    // air: the sample's for the sample's prand.
    settings.target = rpa(SAMPLE_IRK, SAMPLE_PRAND);
    let (primary, _) = pdus(&settings);
    let bytes = primary.as_bytes();
    // ADV_DIRECT_IND with ChSel, TxAdd and RxAdd: both addresses random.
    assert_eq!(bytes.get(..2), Some(&[0x01 | 0x20 | 0x40 | 0x80, 12][..]));
    assert_eq!(bytes.get(2..8), Some(&settings.own.address[..]));
    assert_eq!(bytes.get(8..14), Some(&SAMPLE_RPA[..]));
    assert!(resolves(SAMPLE_IRK, assert_some!(bytes.get(8..14).and_then(|target| target.try_into().ok()))));
    // The central's identity is not on air, nor our address made with its
    // key.
    assert!(!resolves(LOCAL_IRK, assert_some!(bytes.get(8..14).and_then(|target| target.try_into().ok()))));
    assert_ne!(bytes.get(8..14), Some(&CENTRAL.address[..]));
}

#[test]
fn the_data_takes_31_octets_each_and_a_longer_one_changes_neither() {
    let mut settings = Settings::new();
    let full = [0xA5; DATA_MAX];
    let scan_full = [0x5A; SCAN_DATA_MAX];
    assert!(settings.set_data(&full, &scan_full));
    assert_eq!((settings.data, settings.len), (full, 31));
    assert_eq!((settings.scan_data, settings.scan_len), (scan_full, 31));
    // Either too long refuses both, the other one fitting or not.
    for (adv, scan) in [
        (&[1; DATA_MAX + 1][..], &[2; 3][..]),
        (&[1; 3][..], &[2; SCAN_DATA_MAX + 1][..]),
        (&[1; 32][..], &[2; 32][..]),
    ] {
        assert!(!settings.set_data(adv, scan));
        assert_eq!((settings.data, settings.len), (full, 31));
        assert_eq!((settings.scan_data, settings.scan_len), (scan_full, 31));
    }
    // Shorter data replaces both, with zeros after it.
    assert!(settings.set_data(&[2, 1, 6], &[]));
    assert_eq!((&settings.data[..4], settings.len), (&[2, 1, 6, 0][..], 3));
    assert_eq!((settings.scan_data, settings.scan_len), ([0; SCAN_DATA_MAX], 0));
}

/// On the nRF51's shortcuts, a scan request answered in time sends one scan
/// response; a scan response armed only once the request ended is not sent,
/// and the end of the radio armed only once the scan response ended stops a
/// second one the shortcut to send started. Each late one is counted. The
/// stand-in's central takes the scanner's part: its first packet is the
/// request, and its packet after one of ours a request after our
/// advertisement.
#[test]
fn turnarounds_of_the_scan_response_armed_late_send_no_further_packet() {
    let before = late_turnarounds();
    // In time: one scan response, and the radio ends after it.
    let mut in_time = Shortcuts::new(&[]);
    in_time.wait_end();
    assert!(end_with_scan_response(&mut in_time));
    in_time.run_to(in_time.now().strict_add(1000));
    assert!(!in_time.hung() && in_time.stopped().is_none());
    assert_eq!(in_time.packets(), (1, 1));
    assert_eq!(late_turnarounds(), before);
    // The end armed past the scan response's END, at which the shortcut to
    // send ramped up a second one: the radio stops before it starts.
    let past_end = T_IFS_US.strict_add(EMPTY_US).strict_add(20);
    let late_end = [(past_end, 0)];
    let mut ended = Shortcuts::new(&late_end);
    ended.wait_end();
    assert!(!end_with_scan_response(&mut ended));
    ended.run_to(ended.now().strict_add(1000));
    assert!(ended.stopped().is_some());
    assert_eq!(ended.packets(), (1, 1), "a second scan response went out");
    assert_eq!(late_turnarounds(), before.wrapping_add(1));
    // The scan response armed past the END of the request that follows our
    // packet: the radio stops, and nothing answers the request.
    let late_answer = [(0, 0), (past_end, 0)];
    let mut request = Shortcuts::new(&late_answer);
    request.wait_end();
    assert!(radio::arm_after_answer(&mut request, Turnaround::Receive));
    request.wait_end();
    request.clear_end();
    assert!(!turn_to_scan_response(&mut request));
    request.run_to(request.now().strict_add(1000));
    assert!(!request.hung() && request.stopped().is_some());
    assert_eq!(request.packets(), (2, 1), "the late request was answered");
    assert_eq!(late_turnarounds(), before.wrapping_add(2));
}
