//! Async version of the driver, enabled by the `async` feature.
//!
//! It has the same methods as the blocking [`crate::Tropic01`] and shares all other types with
//! it. The transports are the same types as well, they implement the async [`TropicTransport`]
//! when they are created with [`embedded_hal_async`] devices.
//!
//! # Cancellation
//!
//! Do not drop the future of a command that uses a session before it is done, for example in a
//! `select` or a timeout. The chip and the [`EncSession`](crate::l3::EncSession) count every
//! message, after a cancelled command they may disagree and a new session has to be created.

use embedded_hal_async::{
    delay::DelayNs,
    spi::{SpiBus, SpiDevice},
};
use maybe_async::must_be_async as dual;

#[path = "driver/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod driver;

pub use crate::transport::{SpiBusTransport, SpiDeviceTransport};
pub use driver::{transport::TropicTransport, tropic::Tropic01};

#[cfg(test)]
#[path = "asynch_tests.rs"]
mod tests;
