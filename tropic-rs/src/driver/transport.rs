use embedded_hal::{
    digital::OutputPin,
    spi::{Error as _, Operation},
};

use super::{
    DelayNs, SpiBus, SpiDevice, dual,
    l1::{self, SpiTransaction},
};
use crate::{
    l1::Response,
    transport::{CsGuard, Error, SpiBusTransport, SpiDeviceTransport},
};

/// Moves raw L2 frames between the host and the chip.
#[allow(async_fn_in_trait)]
#[dual(AFIT)]
pub trait TropicTransport {
    /// Sends `buf` and replaces its content with the bytes received at the same time.
    async fn transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), Error>;

    /// Sends a request frame.
    async fn write(&mut self, req: &[u8]) -> Result<(), Error>;

    /// Polls the chip until it returns a response frame, or fails with [`Error::ChipBusy`].
    async fn read<const N: usize>(&mut self) -> Result<Response<N>, Error>;

    /// Sends a request frame and reads the response to it.
    async fn request<const N: usize>(&mut self, req: &[u8]) -> Result<Response<N>, Error> {
        self.write(req).await?;
        self.read().await
    }
}

#[dual(AFIT)]
impl<T, D> TropicTransport for SpiDeviceTransport<T, D>
where
    T: SpiDevice,
    D: DelayNs,
{
    async fn transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        self.device
            .transfer_in_place(buf)
            .await
            .map_err(|e| Error::Spi(e.kind()))?;
        Ok(())
    }

    async fn write(&mut self, req: &[u8]) -> Result<(), Error> {
        self.device
            .write(req)
            .await
            .map_err(|e| Error::Spi(e.kind()))?;
        Ok(())
    }

    async fn read<const N: usize>(&mut self) -> Result<Response<N>, Error> {
        l1::receive(self).await
    }
}

#[dual(AFIT)]
impl<T, D> SpiTransaction for SpiDeviceTransport<T, D>
where
    T: SpiDevice,
    D: DelayNs,
{
    async fn transaction(&mut self, operations: &mut [Operation<'_, u8>]) -> Result<(), Error> {
        self.device
            .transaction(operations)
            .await
            .map_err(|e| Error::Spi(e.kind()))
    }

    async fn delay_ms(&mut self, ms: u32) {
        self.delay.delay_ms(ms).await;
    }
}

#[dual(AFIT)]
impl<T, D, CS> TropicTransport for SpiBusTransport<T, D, CS>
where
    T: SpiBus,
    D: DelayNs,
    CS: OutputPin,
{
    async fn transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        self.transaction(&mut [Operation::TransferInPlace(buf)])
            .await
    }

    async fn write(&mut self, req: &[u8]) -> Result<(), Error> {
        self.transaction(&mut [Operation::Write(req)]).await
    }

    async fn read<const N: usize>(&mut self) -> Result<Response<N>, Error> {
        l1::receive(self).await
    }
}

#[dual(AFIT)]
impl<T, D, CS> SpiTransaction for SpiBusTransport<T, D, CS>
where
    T: SpiBus,
    D: DelayNs,
    CS: OutputPin,
{
    async fn transaction(&mut self, operations: &mut [Operation<'_, u8>]) -> Result<(), Error> {
        // Releases CS, also if the returned future is dropped before it is done.
        let mut cs = CsGuard::select(&mut self.cs)?;

        let op_res = run_operations(&mut self.bus, &mut self.delay, operations).await;

        // Always flush and release CS, a failed operation must not leave the chip selected.
        let flush_res = self.bus.flush().await;
        let cs_res = cs.release();

        op_res.map_err(|e| Error::Spi(e.kind()))?;
        flush_res.map_err(|e| Error::Spi(e.kind()))?;
        cs_res
    }

    async fn delay_ms(&mut self, ms: u32) {
        self.delay.delay_ms(ms).await;
    }
}

#[dual(AFIT)]
async fn run_operations<T: SpiBus, D: DelayNs>(
    bus: &mut T,
    delay: &mut D,
    operations: &mut [Operation<'_, u8>],
) -> Result<(), T::Error> {
    for op in operations {
        match op {
            Operation::Read(buf) => bus.read(buf).await?,
            Operation::Write(buf) => bus.write(buf).await?,
            Operation::Transfer(read, write) => bus.transfer(read, write).await?,
            Operation::TransferInPlace(buf) => bus.transfer_in_place(buf).await?,
            Operation::DelayNs(ns) => {
                // the bus may still be busy, the delay has to start after the last transfer
                bus.flush().await?;
                delay.delay_ns(*ns).await;
            }
        }
    }
    Ok(())
}
