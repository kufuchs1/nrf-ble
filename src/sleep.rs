//! Sleeping on peripheral events instead of polling them.
//!
//! The link layer waits for radio events inside its interrupt, where lower
//! priority code must not run in between: the radio turns around within the
//! 150 us interframe space on its own. `WFE` stops the CPU clock without
//! leaving the interrupt. With `SEVONPEND`, an event whose interrupt is
//! enabled in the peripheral but disabled in the NVIC only marks it pending,
//! and that wakes the CPU without running a handler.
//!
//! Every wait ends on a peripheral event: a radio event, or for a deadline the
//! TIMER0 compare that [`crate::clock::Clock::expire_at`] arms, so the CPU
//! wakes once per event instead of on a periodic tick. The pending bits are
//! cleared before the condition is checked and the CPU sleeps, so an event
//! that comes in between still wakes it. Only the short waits for an RTC0
//! compare a few ticks ahead use [`until_tick`], whose RTC0 TICK backstop
//! ends a wait whose compare was written too late.
//!
//! A wait in thread mode, such as an ECB block or a synchronous RNG fill of
//! the host, shares the event register with the Embassy thread executor,
//! which sleeps in `WFE` once a poll ends and whose wake of a task is a `SEV`.
//! The register holds one event, and the first `WFE` of the wait may take an
//! event that such a wake set earlier in the poll: with the task still queued
//! the executor would then sleep until some unrelated interrupt. A wait in
//! thread mode therefore ends with a `SEV`, which sets the event again; at
//! worst the executor makes one pass that finds nothing to run. In an
//! interrupt the return from it sets the event anyway, and the link layer's
//! waits there go without one.

use cortex_m::{
    asm,
    peripheral::{SCB, scb::VectActive},
};
use embassy_nrf::{
    interrupt::{self, InterruptExt as _},
    pac::RTC0 as RTC,
};

/// Bit of SCB SCR that turns a newly pending interrupt into a wake event.
const SEVONPEND: u32 = 1_u32.strict_shl(4);

/// Clears the TICK event and every wake source the link layer uses.
fn clear() {
    RTC.events_tick().write_value(0);
    // Reading back completes the write before the NVIC is sampled again.
    _ = RTC.events_tick().read();
    interrupt::ECB.unpend();
    interrupt::RADIO.unpend();
    interrupt::RNG.unpend();
    interrupt::RTC0.unpend();
    interrupt::TIMER0.unpend();
    // TIMER1 times the turnarounds on the nRF52 chips only; on the nRF51 the
    // radio does, and TIMER1 is left to the application.
    #[cfg(feature = "_nrf52")]
    interrupt::TIMER1.unpend();
}

/// Lets pending interrupts wake `WFE`. Interrupts that are enabled in the
/// NVIC are unaffected: they wake the CPU anyway.
#[inline]
pub fn enable() {
    // SAFETY: SCB::PTR points to the system control block, which is always
    // mapped.
    let scr = unsafe { &(*SCB::PTR).scr };
    // SAFETY: a read-modify-write on the single core before the link layer
    // runs; no other code changes SCR.
    unsafe {
        scr.modify(|value| value | SEVONPEND);
    }
}

/// Sets the event register again in thread mode, where the thread
/// executor's wake of a task may have been the event a wait took.
fn restore_event() {
    if SCB::vect_active() == VectActive::ThreadMode {
        asm::sev();
    }
}

/// Sleeps until `ready` holds, checking it on each wake: clears the wake
/// sources with `clear` before each check, sleeps with `wait_for_event`, and
/// ends with `restore`, which sets the event register again where the wait
/// may have taken an event that someone else waits for.
fn sleep_with<Ready, Clear, Wait, Restore>(
    mut ready: Ready,
    mut clear: Clear,
    mut wait_for_event: Wait,
    restore: Restore,
) where
    Ready: FnMut() -> bool,
    Clear: FnMut(),
    Wait: FnMut(),
    Restore: FnOnce(),
{
    while !ready() {
        clear();
        if ready() {
            break;
        }
        wait_for_event();
    }
    clear();
    restore();
}

/// Sleeps until `ready` holds, checking it on each wake.
fn sleep<Ready>(ready: Ready)
where
    Ready: FnMut() -> bool,
{
    // Pending events wake `WFE` only with SEVONPEND; set here as well, so a
    // wait before the radio driver exists, such as an ECB block, cannot
    // sleep forever.
    enable();
    sleep_with(ready, clear, asm::wfe, restore_event);
}

/// Sleeps until `ready` holds. `ready` must only depend on events whose
/// interrupt is enabled in their peripheral and disabled in the NVIC, or
/// whose interrupt handler runs and so wakes the sleep by its return; one of
/// them has to come.
#[inline]
pub fn until<Ready>(ready: Ready)
where
    Ready: FnMut() -> bool,
{
    sleep(ready);
}

/// Sleeps until `ready` holds, waking at least every RTC tick (30.5 us), for
/// waits of a few ticks on RTC0 compares that may have been missed.
#[inline]
pub fn until_tick<Ready>(ready: Ready)
where
    Ready: FnMut() -> bool,
{
    RTC.intenset().write(|w| w.set_tick(true));
    sleep(ready);
    RTC.intenclr().write(|w| w.set_tick(true));
    clear();
}

#[cfg(test)]
mod tests {
    use super::sleep_with;
    use core::cell::Cell;

    /// A wait whose first `WFE` takes an event that was set before it, the
    /// thread executor's wake of a task earlier in the poll, ends with the
    /// event register set again, so the executor polls that task.
    #[test]
    fn a_wait_puts_back_the_event_it_took() {
        let event = Cell::new(true);
        let sleeps = Cell::new(0_u32);
        let ready = || sleeps.get() >= 2;
        // WFE returns at once and clears the register when it is set; it
        // sleeps until the peripheral's event otherwise.
        let wait = || {
            event.set(false);
            sleeps.set(sleeps.get().strict_add(1));
        };
        sleep_with(ready, || {}, wait, || event.set(true));
        assert_eq!(sleeps.get(), 2);
        assert!(event.get(), "the event the first WFE took is set again");
    }

    /// A condition that holds at once costs no sleep.
    #[test]
    fn a_ready_condition_does_not_sleep() {
        let sleeps = Cell::new(0_u32);
        let clears = Cell::new(0_u32);
        sleep_with(|| true, || clears.set(clears.get().strict_add(1)), || sleeps.set(1), || {});
        assert_eq!((sleeps.get(), clears.get()), (0, 1));
    }
}
