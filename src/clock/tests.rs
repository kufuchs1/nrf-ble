//! Tests of the clock's time arithmetic, without its timers.

use super::*;

/// A sleep until a radio start less than [`SETUP_US`] after the pause of a
/// clock already paused, by a flash write or a sleep the host cut short,
/// restarts the clock at once: its restart would lie before the pause, and
/// the wrapping difference armed a restart about 71 minutes later.
#[test]
fn a_restart_before_the_pause_restarts_the_clock_at_once() {
    let lead = CRYSTAL_LEAD_US;
    for origin in [0, 0x8000_0000, u32::MAX.strict_sub(100)] {
        let time = At(origin);
        for until in [0, 1, 200, SETUP_US.strict_sub(1), SETUP_US] {
            assert_eq!(restart_ticks(time.after(Micros(until)), time, 0, lead), None);
            assert_eq!(restart_ticks(time.after(Micros(until)), time, 3, lead), None);
        }
    }
}

/// A restart far enough ahead is armed at its tick, also across the wrap
/// of the clock; one too close for the crystal's lead and the compare's
/// two ticks after the ticks that passed since the pause is not.
#[test]
fn a_restart_far_enough_ahead_is_armed_at_its_tick() {
    let lead = Micros(300);
    for origin in [0, u32::MAX.strict_sub(100)] {
        let time = At(origin);
        // 9.7 ms after the pause: 317 ticks of 30.5 us.
        let at = time.after(Micros(10_000));
        assert_eq!(restart_ticks(at, time, 0, lead), Some(317));
        // The lead's 9 ticks and the compare's 2 must still be ahead.
        assert_eq!(restart_ticks(at, time, 317 - 11, lead), Some(317));
        assert_eq!(restart_ticks(at, time, 317 - 10, lead), None);
    }
}
