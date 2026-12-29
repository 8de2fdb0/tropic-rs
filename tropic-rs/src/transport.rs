//! Transport abstraction for the TROPIC01 driver.
//!
//! The protocol code (L2/L3) talks to the chip through a [`TropicTransport`], which decouples it
//! from the concrete backend: an SPI device, an SPI bus with a separate CS pin, or a custom one.
//!
//! # CS (chip-select) semantics
//!
//! For the SPI backends every request and every response attempt uses exactly one CS-asserted
//! window: CS is not released between the transfers of an attempt, it is released between retry
//! attempts, and it is always released at the end, including on error.

use core::fmt::Debug;

use embedded_hal::digital::{Error as _, OutputPin};

pub use embedded_hal::delay::DelayNs;

pub mod spi {
    pub use embedded_hal::spi::{Error, ErrorKind, ErrorType, Operation, SpiBus, SpiDevice};
}

pub use crate::blocking::transport::TropicTransport;

#[derive(Debug, PartialEq)]
pub enum Error {
    // Spi transport
    Spi(embedded_hal::spi::ErrorKind),
    // Chip Select pin
    Pin(embedded_hal::digital::ErrorKind),
    /// Chip is in ALARM
    AlarmMode,
    /// Chip is BUSY - typically chip is still booting
    ChipBusy,
    /// Data does not have an expected length
    InvalidDataLen,
    /// Slice to error conversion failed
    TryFromSlice,
    /// Custom error type for external implementations
    Other(u8),
}

#[cfg(feature = "display")]
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Spi(err) => f.write_fmt(format_args!("spi error: {}", err)),
            Self::Pin(err) => f.write_fmt(format_args!("pin error: {}", err)),
            Self::AlarmMode => f.write_str("chip is in alarm mode"),
            Self::ChipBusy => f.write_str("chip is busy"),
            Self::InvalidDataLen => f.write_str("invalid data length"),
            Self::TryFromSlice => f.write_fmt(format_args!("unable to convert slice to array")),
            Self::Other(code) => f.write_fmt(format_args!("other error, code: {}", code)),
        }
    }
}

impl From<core::array::TryFromSliceError> for Error {
    fn from(_err: core::array::TryFromSliceError) -> Self {
        Self::TryFromSlice
    }
}

pub struct SpiDeviceTransport<T, D> {
    pub device: T,
    pub(crate) delay: D,
}

impl<T, D> SpiDeviceTransport<T, D> {
    pub fn new(device: T, delay: D) -> Self {
        Self { device, delay }
    }
}

/// [`TropicTransport`] backed by an [`embedded_hal::spi::SpiBus`] and a separate CS pin.
///
/// The bus must not be shared with other devices, use [`SpiDeviceTransport`] for that.
pub struct SpiBusTransport<T, D, CS> {
    pub(crate) bus: T,
    pub(crate) delay: D,
    pub(crate) cs: CS,
}

impl<T, D, CS> SpiBusTransport<T, D, CS> {
    pub fn new(bus: T, delay: D, cs: CS) -> Self {
        Self { bus, delay, cs }
    }
}

/// Keeps CS asserted until it is released or dropped.
pub(crate) struct CsGuard<'a, CS: OutputPin> {
    cs: &'a mut CS,
    selected: bool,
}

impl<'a, CS: OutputPin> CsGuard<'a, CS> {
    pub(crate) fn select(cs: &'a mut CS) -> Result<Self, Error> {
        cs.set_low().map_err(|e| Error::Pin(e.kind()))?;
        Ok(Self { cs, selected: true })
    }

    pub(crate) fn release(&mut self) -> Result<(), Error> {
        self.selected = false;
        self.cs.set_high().map_err(|e| Error::Pin(e.kind()))
    }
}

impl<CS: OutputPin> Drop for CsGuard<'_, CS> {
    fn drop(&mut self) {
        if self.selected {
            let _ = self.cs.set_high();
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{cell::RefCell, collections::VecDeque, rc::Rc, vec, vec::Vec};

    use embedded_hal::{digital, spi::ErrorKind};

    use super::*;
    use crate::l1::{self, Response};

    #[derive(Debug, Clone, PartialEq)]
    enum Event {
        CsLow,
        CsHigh,
        /// Bytes clocked over the bus
        Transfer(usize),
        Flush,
        Delay(u32),
    }
    use Event::*;

    type Log = Rc<RefCell<Vec<Event>>>;

    /// Bus returning `rx` and failing the transfer with index `fail_at`.
    struct FakeBus {
        log: Log,
        rx: VecDeque<u8>,
        tx: Rc<RefCell<Vec<u8>>>,
        transfers: usize,
        fail_at: Option<usize>,
    }

    impl FakeBus {
        fn clock(&mut self, len: usize) -> Result<(), ErrorKind> {
            self.log.borrow_mut().push(Transfer(len));
            self.transfers += 1;
            if self.fail_at == Some(self.transfers - 1) {
                return Err(ErrorKind::Overrun);
            }
            Ok(())
        }

        fn fill(&mut self, buf: &mut [u8]) {
            buf.fill_with(|| self.rx.pop_front().expect("no more bytes to receive"));
        }
    }

    impl spi::ErrorType for FakeBus {
        type Error = ErrorKind;
    }

    impl spi::SpiBus for FakeBus {
        fn read(&mut self, buf: &mut [u8]) -> Result<(), ErrorKind> {
            self.clock(buf.len())?;
            self.fill(buf);
            Ok(())
        }

        fn write(&mut self, buf: &[u8]) -> Result<(), ErrorKind> {
            self.clock(buf.len())?;
            self.tx.borrow_mut().extend_from_slice(buf);
            Ok(())
        }

        fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), ErrorKind> {
            self.clock(read.len().max(write.len()))?;
            self.tx.borrow_mut().extend_from_slice(write);
            self.fill(read);
            Ok(())
        }

        fn transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), ErrorKind> {
            self.clock(buf.len())?;
            self.tx.borrow_mut().extend_from_slice(buf);
            self.fill(buf);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), ErrorKind> {
            self.log.borrow_mut().push(Flush);
            Ok(())
        }
    }

    struct FakePin {
        log: Log,
        fail_high: bool,
    }

    impl digital::ErrorType for FakePin {
        type Error = digital::ErrorKind;
    }

    impl OutputPin for FakePin {
        fn set_low(&mut self) -> Result<(), digital::ErrorKind> {
            self.log.borrow_mut().push(CsLow);
            Ok(())
        }

        fn set_high(&mut self) -> Result<(), digital::ErrorKind> {
            self.log.borrow_mut().push(CsHigh);
            if self.fail_high {
                return Err(digital::ErrorKind::Other);
            }
            Ok(())
        }
    }

    struct FakeDelay(Log);

    impl DelayNs for FakeDelay {
        fn delay_ns(&mut self, ns: u32) {
            self.0.borrow_mut().push(Delay(ns));
        }

        fn delay_ms(&mut self, ms: u32) {
            self.delay_ns(ms * 1_000_000);
        }
    }

    struct Setup {
        transport: SpiBusTransport<FakeBus, FakeDelay, FakePin>,
        log: Log,
        tx: Rc<RefCell<Vec<u8>>>,
    }

    fn setup(rx: &[u8], fail_at: Option<usize>, fail_high: bool) -> Setup {
        let log = Log::default();
        let tx = Rc::default();
        let bus = FakeBus {
            log: log.clone(),
            rx: rx.iter().copied().collect(),
            tx: Rc::clone(&tx),
            transfers: 0,
            fail_at,
        };
        let cs = FakePin {
            log: log.clone(),
            fail_high,
        };
        Setup {
            transport: SpiBusTransport::new(bus, FakeDelay(log.clone()), cs),
            log,
            tx,
        }
    }

    const RETRY_DELAY: Event = Delay(l1::READ_RETRY_DELAY as u32 * 1_000_000);

    #[test]
    fn spi_bus_write() {
        let mut s = setup(&[], None, false);
        s.transport.write(&[1, 2, 3]).expect("write failed");

        assert_eq!(*s.tx.borrow(), [1, 2, 3]);
        assert_eq!(*s.log.borrow(), [CsLow, Transfer(3), Flush, CsHigh]);
    }

    #[test]
    fn spi_bus_transfer_in_place() {
        let mut s = setup(&[0x01], None, false);
        let mut buf = [l1::GET_RESPONSE_REQ_ID];
        s.transport
            .transfer_in_place(&mut buf)
            .expect("transfer failed");

        assert_eq!(buf, [0x01]);
        assert_eq!(*s.tx.borrow(), [l1::GET_RESPONSE_REQ_ID]);
        assert_eq!(*s.log.borrow(), [CsLow, Transfer(1), Flush, CsHigh]);
    }

    #[test]
    fn spi_bus_read_uses_one_cs_window() {
        // chip status, status, len, data, crc
        let mut s = setup(&[0x01, 0x02, 2, 0xAB, 0xCD, 0x11, 0x22], None, false);
        let resp: Response<2> = s.transport.read().expect("read failed");

        assert!(resp.chip_status.ready);
        assert_eq!((resp.status, resp.len), (0x02, 2));
        assert_eq!(resp.data, [0xAB, 0xCD]);
        assert_eq!(resp.crc, [0x11, 0x22]);
        assert_eq!(
            *s.log.borrow(),
            [
                CsLow,
                Transfer(1),
                Transfer(1),
                Transfer(1),
                Transfer(2),
                Transfer(2),
                Flush,
                CsHigh
            ]
        );
    }

    #[test]
    fn spi_bus_read_releases_cs_between_retries() {
        // no response yet (len 0xff), chip not ready, response without data
        let rx = [
            [0x01, 0xff, 0xff, 0xff, 0xff],
            [0x00, 0xff, 0xff, 0xff, 0xff],
            [0x01, 0x01, 0x00, 0x11, 0x22],
        ]
        .concat();
        let mut s = setup(&rx, None, false);
        let resp: Response<0> = s.transport.read().expect("read failed");
        assert_eq!(resp.crc, [0x11, 0x22]);

        // without data a flushed zero delay takes the place of the data transfer
        let attempt = [
            CsLow,
            Transfer(1),
            Transfer(1),
            Transfer(1),
            Flush,
            Delay(0),
            Transfer(2),
            Flush,
            CsHigh,
        ];
        let mut exp = vec![];
        exp.extend_from_slice(&attempt);
        exp.push(RETRY_DELAY);
        exp.extend_from_slice(&attempt);
        exp.push(RETRY_DELAY);
        exp.extend_from_slice(&attempt);
        assert_eq!(*s.log.borrow(), exp);
    }

    #[test]
    fn spi_bus_read_chip_busy() {
        let mut s = setup(&[0; 5 * l1::READ_MAX_TRIES], None, false);
        assert_eq!(s.transport.read::<0>().err(), Some(Error::ChipBusy));
    }

    #[test]
    fn spi_bus_error_releases_cs() {
        let mut s = setup(&[0x01], Some(1), false);
        assert_eq!(
            s.transport.read::<2>().err(),
            Some(Error::Spi(ErrorKind::Overrun))
        );
        assert_eq!(
            *s.log.borrow(),
            [CsLow, Transfer(1), Transfer(1), Flush, CsHigh]
        );
    }

    #[test]
    fn spi_bus_cs_error() {
        let mut s = setup(&[], None, true);
        assert_eq!(
            s.transport.write(&[1]),
            Err(Error::Pin(digital::ErrorKind::Other))
        );

        // the bus error is the root cause and takes precedence
        let mut s = setup(&[], Some(0), true);
        assert_eq!(s.transport.write(&[1]), Err(Error::Spi(ErrorKind::Overrun)));
    }

    #[cfg(feature = "async")]
    mod asynch {
        use core::{
            future::Future,
            pin::pin,
            task::{Context, Poll, Waker},
        };

        use embedded_hal_async::{delay, spi as spi_async};

        use super::*;
        use crate::asynch::TropicTransport as AsyncTransport;

        /// Bus which is pending once before every transfer.
        impl spi_async::SpiBus for FakeBus {
            async fn read(&mut self, buf: &mut [u8]) -> Result<(), ErrorKind> {
                pending_once().await;
                spi::SpiBus::read(self, buf)
            }

            async fn write(&mut self, buf: &[u8]) -> Result<(), ErrorKind> {
                pending_once().await;
                spi::SpiBus::write(self, buf)
            }

            async fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), ErrorKind> {
                pending_once().await;
                spi::SpiBus::transfer(self, read, write)
            }

            async fn transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), ErrorKind> {
                pending_once().await;
                spi::SpiBus::transfer_in_place(self, buf)
            }

            async fn flush(&mut self) -> Result<(), ErrorKind> {
                spi::SpiBus::flush(self)
            }
        }

        impl delay::DelayNs for FakeDelay {
            async fn delay_ns(&mut self, ns: u32) {
                pending_once().await;
                DelayNs::delay_ns(self, ns);
            }

            async fn delay_ms(&mut self, ms: u32) {
                pending_once().await;
                DelayNs::delay_ms(self, ms);
            }
        }

        async fn pending_once() {
            let mut done = false;
            core::future::poll_fn(|_| {
                if core::mem::replace(&mut done, true) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await
        }

        /// Polls until ready and returns how often the future was pending.
        fn block_on<F: Future>(fut: F) -> (F::Output, usize) {
            let mut fut = pin!(fut);
            let mut cx = Context::from_waker(Waker::noop());
            let mut pending = 0;
            loop {
                match fut.as_mut().poll(&mut cx) {
                    Poll::Ready(out) => return (out, pending),
                    Poll::Pending => pending += 1,
                }
            }
        }

        #[test]
        fn read_is_same_as_blocking() {
            let rx = [
                [0x01, 0xff, 0xff, 0xff, 0xff],
                [0x01, 0x01, 0x00, 0x11, 0x22],
            ]
            .concat();

            let mut exp = setup(&rx, None, false);
            let exp_resp: Response<0> =
                TropicTransport::read(&mut exp.transport).expect("read failed");

            let mut act = setup(&rx, None, false);
            let (resp, pending) = block_on(AsyncTransport::read::<0>(&mut act.transport));
            let resp = resp.expect("async read failed");

            assert_eq!((resp.status, resp.crc), (exp_resp.status, exp_resp.crc));
            assert_eq!(*act.log.borrow(), *exp.log.borrow());
            assert_eq!(*act.tx.borrow(), *exp.tx.borrow());
            // 2 attempts with 4 transfers and a zero delay each, 1 retry delay
            assert_eq!(pending, 11);
        }

        #[test]
        fn error_releases_cs() {
            let mut s = setup(&[0x01], Some(1), false);
            assert_eq!(
                block_on(AsyncTransport::read::<2>(&mut s.transport))
                    .0
                    .err(),
                Some(Error::Spi(ErrorKind::Overrun))
            );
            assert_eq!(
                *s.log.borrow(),
                [CsLow, Transfer(1), Transfer(1), Flush, CsHigh]
            );
        }

        #[test]
        fn cancel_releases_cs() {
            let mut s = setup(&[0x01, 0x01], None, false);
            {
                let mut fut = pin!(AsyncTransport::read::<2>(&mut s.transport));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(fut.as_mut().poll(&mut cx).is_pending());
                assert!(fut.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(*s.log.borrow(), [CsLow, Transfer(1), CsHigh]);
        }
    }
}
