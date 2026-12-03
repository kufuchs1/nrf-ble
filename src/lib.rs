//! A minimal Bluetooth LE host for Linux and `BlueZ` on the nRF52832, the
//! nRF52833 and the nRF51, on the link layer of the crate `nrf-ll`, which it
//! talks to through the typed API of [`link`] instead of HCI.
//!
//! The link layer's modules are re-exported here under their own names
//! ([`link`], [`radio`], [`clock`], [`controller`], ...), together with
//! [`PPI_CHANNELS`] and [`PPI_GROUPS`], so that a firmware reaches the host
//! and the link layer through this crate alone.

#![no_std]
// The link layer's modules and constants are re-exported at the root, under
// the names a firmware uses for them; the lint on `pub use` sits on the
// crate, as a lint attribute on the `use` itself has no effect.
#![expect(clippy::pub_use, reason = "the link layer is re-exported under its own names")]
// Const trait implementations of the standard library, so that const
// functions use the methods of Option, Result, Ord, From and TryFrom, `?`
// and slice ranges like the rest of the code, instead of matches and casts.
// Beside them: default values on struct fields (`default_field_values`), so
// a starting value stands at its field and the constructor writes `..`;
// `saturating_cast` and `truncate` (`integer_casts`,
// `integer_widen_truncate`) for the conversions that saturate or cannot
// lose bits; `split_array_ref` (`split_array`) for the front of a fixed
// array, such as the X coordinate of a public key, with no `Option` that
// cannot be `None`; and `#[rustc_unroll(never)]` (`loop_hints`) on one loop,
// which keeps it rolled: the byte order turn of pairing's public keys.
#![feature(
    const_bool,
    const_closures,
    const_cmp,
    const_convert,
    const_index,
    const_option_ops,
    const_result_trait_fn,
    const_trait_impl,
    const_try,
    default_field_values,
    derive_const,
    integer_casts,
    integer_widen_truncate,
    loop_hints,
    split_array
)]
// Rustdoc marks each item behind a Cargo feature with the feature it needs.
#![cfg_attr(doc, feature(doc_cfg))]
// The fuzz test of the credit based channels checks that it runs with overflow
// checks (`cfg!(overflow_checks)`).
#![cfg_attr(all(test, feature = "eatt"), feature(cfg_overflow_checks))]

/// Logging, first: its macros serve the modules after it.
#[macro_use]
mod log;
/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
mod test_assert;
/// The minimal host: L2CAP, ATT and GATT, the security manager, advertising,
/// the protocol engine and its async glue.
pub mod host;
/// The random generator of the tests that feed random input from the air.
#[cfg(test)]
mod test_rng;

pub use nrf_ll::{
    PPI_CHANNELS,
    PPI_GROUPS,
    advertiser,
    channel,
    clock,
    connection,
    controller,
    crypto,
    health,
    link,
    maintenance,
    pdu,
    power_control,
    radio,
    rng,
};
