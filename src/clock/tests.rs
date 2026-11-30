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

/// The time base keeps the fractions of a microsecond that a pause and a
/// restart cut from it, so it does not fall behind the RTC at each of them.
#[test]
fn a_pause_and_a_restart_carry_the_fractions_they_cut_from_the_time() {
    /// Error of the time `base` and `carry` from the exact time `exact`,
    /// all in 1/512 us.
    fn error(base: At, carry: u32, exact: u64) -> i64 {
        let whole = base.offset_from(At(exact.wrapping_shr(9).saturating_cast()));
        i64::from(whole).strict_mul(512).strict_add(i64::from(carry)).strict_sub(i64::from(fraction_of(exact)))
    }
    /// The fraction of a microsecond in `exact`, in 1/512 us.
    fn fraction_of(exact: u64) -> u32 { (exact & u64::from(FRACTION_MASK)).saturating_cast() }
    // A fixed xorshift sequence of tick counts, for a reproducible run.
    let mut state = 0x2545_F491_u32;
    let mut next = |range: u32| {
        state ^= state.wrapping_shl(13);
        state ^= state.wrapping_shr(17);
        state ^= state.wrapping_shl(5);
        state.strict_rem(range)
    };
    // The exact time at which TIMER0 last started, in 1/512 us, and the
    // clock's time base for it, with and without the carry.
    let mut exact = 0_u64;
    let (mut base, mut carry) = (At::ZERO, 0_u32);
    let mut floored = At::ZERO;
    let cycles = 1000_u32;
    for _ in 0..cycles {
        // TIMER0 runs for `running` ticks and counts the whole
        // microseconds since its start on a tick: the pause's capture.
        let running = next(2000).strict_add(20);
        let capture = ticks_to_us(running);
        exact = exact.strict_add(u64::from(running).strict_mul(15_625));
        let (time, kept) = paused_time(base, capture, carry);
        let floored_time = floored.after(capture);
        // The RTC counts `paused` ticks until the restart.
        let paused = next(30_000).strict_add(100);
        exact = exact.strict_add(u64::from(paused).strict_mul(15_625));
        (base, carry) = restarted_base(time, paused, kept);
        floored = floored_time.after(ticks_to_us(paused));
        assert!(carry < 512);
    }
    // Without the carry the clock falls about 1 us behind at each cycle.
    // With it only the unknown fraction of each capture stays, which
    // averages out: a random walk of about 9 us after 1000 cycles.
    let behind = error(floored, 0, exact);
    assert!(behind < -i64::from(cycles).strict_mul(512).strict_div(2), "{behind}");
    let left = error(base, carry, exact);
    assert!(left.abs() < 30 * 512, "{left}");
    // Whole microseconds among the fractions are carried into the time.
    assert_eq!(carry_fraction(511, 1), (0, Micros(1)));
    assert_eq!(carry_fraction(300, 300), (88, Micros(1)));
    assert_eq!(carry_fraction(0, 511), (511, Micros::ZERO));
    // The fraction `ticks_to_us` cuts, across the wrap of the product.
    assert_eq!(tick_fraction(1), 15_625_u32.strict_rem(512));
    assert_eq!(tick_fraction(512), 0);
    let large = 0x00FF_FFFF_u32;
    let exact_large = u64::from(large).strict_mul(15_625);
    assert_eq!(u64::from(tick_fraction(large)), exact_large.strict_rem(512));
    assert_eq!(u64::from(ticks_to_us(large).0), exact_large.strict_div(512));
}
