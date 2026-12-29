//! Everything that talks to the chip.
//!
//! These files are written as async code and compiled twice: as part of [`crate::blocking`],
//! where the `dual` attribute removes every `async` and `.await`, and as part of
//! `crate::asynch`. The parent module provides the matching embedded-hal traits.
//!
//! Only code that waits for the chip belongs here. Types, parsing and crypto are shared.

use super::{DelayNs, SpiBus, SpiDevice, dual};

pub(crate) mod config;
pub(crate) mod l1;
pub(crate) mod l2;
pub(crate) mod l3;
pub(crate) mod session;
pub(crate) mod transport;
pub(crate) mod tropic;
