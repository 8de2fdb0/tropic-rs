//! Async version of the driver, enabled by the `async` feature.
//!
//! It has the same methods as the blocking [`crate::Tropic01`] and shares all other types with
//! it. The transports are the same types as well, they implement the async [`TropicTransport`]
//! when they are created with [`embedded_hal_async`] devices.
//!
//! # Cancellation
//!
//! Avoid dropping the future of a session command before it is done, for example in a `select` or
//! a timeout. The chip and the host count every message and may disagree afterwards. A
//! [`Tropic01Session`] notices this and rejects further commands, a new session has to be started.
//! With a separate [`EncSession`](crate::l3::EncSession) this is up to the caller.

use embedded_hal_async::{
    delay::DelayNs,
    spi::{SpiBus, SpiDevice},
};
use maybe_async::must_be_async as dual;

#[path = "driver/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod driver;

pub use crate::transport::{SpiBusTransport, SpiDeviceTransport};
pub use driver::{session::Tropic01Session, transport::TropicTransport, tropic::Tropic01};

#[cfg(test)]
#[path = "asynch_tests.rs"]
mod tests;
