//! Repeated Attempts (Core specification, volume 3, part H, section 2.3.6):
//! the waiting intervals after failed pairings, by central, and the limit
//! for centrals without one.
//!
//! [`Attempts`] keeps a waiting interval for each of the last
//! [`OFFENDERS`] centrals whose pairing failed, by the address the central
//! claims ([`super::Responder::connected`]: its identity address where the
//! link layer resolved it, otherwise its address on the air), and one more
//! for all the centrals the table does not hold. A Pairing Request from a
//! central in the table gets Repeated Attempts until its own interval is
//! over; one from any other central until that last interval is over.
//!
//! - A central's interval is [`RETRY_WAIT`] after its first failure, doubled
//!   with each further one up to [`RETRY_WAIT_MAX`]. Each [`RETRY_QUIET`]
//!   without a failure after the end of its interval halves the next one, down
//!   to [`RETRY_WAIT`]; after as many as it had doublings and one more, the
//!   central is forgotten and its entry free. A bond of the central forgets it
//!   at once.
//! - The interval of the other centrals counts the failures of centrals that
//!   were not in the table, as a central's own counts its failures, but only
//!   from the second one on ([`FREE`]): one central that fails, however often,
//!   never keeps another from pairing. A central that changes its address at
//!   each attempt, as a resolvable private address allows, is such a central
//!   each time, and so gets one attempt a minute after seven, as one central
//!   does after six. A central that enters the table starts at that interval,
//!   not shorter: under that pressure a new entry backs off at once.
//! - When the table is full, a failure of a central not in it takes the entry
//!   whose interval ended first. That central is then one of the others again,
//!   and its next attempt waits for their interval. An entry taken while it is
//!   still held keeps its back-off: the new central starts one doubling above
//!   it, as the central it held would have, so a central that brings in a new
//!   address each time the interval of the others has decayed, and reuses the
//!   addresses the table admits, gains no attempt by it.
//!
//! So a central that keeps failing waits up to a minute between attempts
//! while every other central pairs, and the P-256 work of all failed
//! pairings together stays bounded: at most one attempt a minute for each
//! entry and one for the centrals without one, once each has backed off.
//!
//! The state takes 16 octets for each entry and 16 for the other centrals:
//! 80 with the [`OFFENDERS`] entries, on the nRF51 as on the nRF52.

use super::{OFFENDERS, RETRY_QUIET, RETRY_WAIT, RETRY_WAIT_MAX};
use crate::pdu::Peer;
use embassy_time::{Duration, Instant};

/// The failures of centrals not in the table that wait for no interval of
/// the others: the first, so one failing central never holds another back.
const FREE: u8 = 1;
/// The highest level of a central's interval: [`RETRY_WAIT`] doubled
/// [`super::RETRY_DOUBLINGS`] times, which reaches [`RETRY_WAIT_MAX`].
const LEVEL_MAX: u8 = super::RETRY_DOUBLINGS.strict_add(1);

/// The waiting intervals of Repeated Attempts: one for each central in the
/// table, one for the others.
pub struct Attempts {
    /// The centrals whose pairing failed last; an entry at level 0 is free.
    entries:      [Entry; OFFENDERS],
    /// The level of the interval of the centrals not in the table: their
    /// failures, decayed as an entry's, which wait from [`FREE`] on.
    others:       u8,
    /// The end of the interval of the centrals not in the table.
    others_until: Instant,
}

/// A central in the table and its waiting interval.
#[derive(Clone, Copy)]
struct Entry {
    /// The central's failures in a row, decayed by the quiet time before the
    /// last; 0 if the entry is free.
    level: u8,
    /// The address the central claims.
    peer:  Peer,
    /// The end of the central's interval after its last failure.
    until: Instant,
}

impl Attempts {
    /// Whether a Pairing Request from `peer` is taken at `now`: its own
    /// interval is over if it is in the table, that of the others if not.
    pub fn admits(&self, peer: Peer, now: Instant) -> bool {
        let entry = self.entries.iter().find(|entry| entry.holds(peer, now));
        now >= entry.map_or(self.others_until, |held| held.until)
    }

    /// Forgets `peer`, which bonded: its next failure waits [`RETRY_WAIT`]
    /// as a first one does.
    pub fn bonded(&mut self, peer: Peer) {
        for entry in &mut self.entries {
            if entry.peer == peer {
                entry.level = 0;
            }
        }
    }

    /// Takes a failed pairing of `peer` at `now`: its interval doubles,
    /// after the decay of the quiet time before. A central not in the table
    /// counts in the interval of the others and takes a free entry, or the
    /// one whose interval ended first, at the level of the others or one
    /// above that entry's, whichever is higher.
    pub fn failed(&mut self, peer: Peer, now: Instant) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.holds(peer, now)) {
            let level = decayed(entry.level, entry.until, now).saturating_add(1).min(LEVEL_MAX);
            *entry = Entry { level, peer, until: interval_end(level, now) };
            return;
        }
        self.others =
            decayed(self.others, self.others_until, now).saturating_add(1).min(LEVEL_MAX.saturating_add(FREE));
        let waits = self.others.saturating_sub(FREE);
        self.others_until = interval_end(waits, now);
        let oldest = self.entries.iter_mut().min_by_key(|entry| {
            // A free entry first, then the one whose interval ended first.
            (decayed(entry.level, entry.until, now) != 0, entry.until)
        });
        if let Some(entry) = oldest {
            // An entry still held keeps its back-off: the failure counts as
            // one more of the central it held, so that a new address cannot
            // start a fresh one in its place.
            let held = decayed(entry.level, entry.until, now);
            let taken = if held == 0 { 0 } else { held.saturating_add(1).min(LEVEL_MAX) };
            let level = waits.max(taken).max(1);
            *entry = Entry { level, peer, until: interval_end(level, now) };
        }
    }

    /// No failed pairing yet.
    pub const fn new() -> Self {
        let free = Entry { level: 0, peer: Peer::new([0; 6], false), until: Instant::MIN };
        Self { entries: [free; OFFENDERS], others: 0, others_until: Instant::MIN }
    }
}

impl Entry {
    /// Whether the entry holds `peer` at `now`: it is the central's, and not
    /// free.
    fn holds(&self, peer: Peer, now: Instant) -> bool { self.peer == peer && decayed(self.level, self.until, now) != 0 }
}

/// The `level` of an interval that ends at `until`, at `now`: one less for
/// each [`RETRY_QUIET`] since its end.
fn decayed(level: u8, until: Instant, now: Instant) -> u8 {
    let quiet = now.checked_duration_since(until).map_or(0, |since| {
        since.as_ticks().checked_div(RETRY_QUIET.as_ticks()).map_or(u8::MAX, |n| u8::try_from(n).unwrap_or(u8::MAX))
    });
    level.saturating_sub(quiet)
}

/// The end of the interval of a failure at `now` at `level`: [`RETRY_WAIT`]
/// at level 1, doubled for each level above up to [`RETRY_WAIT_MAX`]; none
/// at level 0.
fn interval_end(level: u8, now: Instant) -> Instant {
    let wait = level.checked_sub(1).map_or(Duration::from_ticks(0), |doublings| {
        Duration::from_ticks(RETRY_WAIT.as_ticks().checked_shl(u32::from(doublings)).unwrap_or(u64::MAX))
            .min(RETRY_WAIT_MAX)
    });
    now.checked_add(wait).unwrap_or(Instant::MAX)
}
