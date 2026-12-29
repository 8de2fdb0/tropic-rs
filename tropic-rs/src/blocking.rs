//! Blocking version of the driver, re-exported at the crate root and in the layer modules.

use embedded_hal::{
    delay::DelayNs,
    spi::{SpiBus, SpiDevice},
};
use maybe_async::must_be_sync as dual;

#[path = "driver/mod.rs"]
mod driver;

pub(crate) use driver::{l2, l3, session, transport, tropic};
