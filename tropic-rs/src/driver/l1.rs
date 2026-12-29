use super::dual;
use crate::l1::*;

/// Bus access needed by [`receive`], implemented by every SPI backed transport.
#[dual(AFIT)]
pub(crate) trait SpiTransaction {
    /// Runs all `operations` within a single CS-asserted window.
    async fn transaction(
        &mut self,
        operations: &mut [embedded_hal::spi::Operation<'_, u8>],
    ) -> Result<(), crate::transport::Error>;

    /// Waits between two attempts, while CS is released.
    async fn delay_ms(&mut self, ms: u32);
}

#[dual(AFIT)]
pub(crate) async fn receive<S: SpiTransaction, const N: usize>(
    spi: &mut S,
) -> Result<Response<N>, crate::transport::Error> {
    let mut retry = READ_MAX_TRIES;

    let req = [GET_RESPONSE_REQ_ID];
    let mut chip_status = [0_u8; 1];
    let mut status = [0_u8; 1];
    let mut len = [0_u8; 1];
    let mut data = [0_u8; N];
    let mut crc = [0_u8; 2];

    while retry > 0 {
        retry -= 1;

        let data_op = match data.len() {
            // in case data is empty let's use DelayNs(0) as noop
            0 => embedded_hal::spi::Operation::DelayNs(0),
            _ => embedded_hal::spi::Operation::TransferInPlace(&mut data),
        };

        let mut operations = [
            embedded_hal::spi::Operation::Transfer(&mut chip_status, &req),
            embedded_hal::spi::Operation::TransferInPlace(&mut status),
            embedded_hal::spi::Operation::TransferInPlace(&mut len),
            data_op,
            embedded_hal::spi::Operation::TransferInPlace(&mut crc),
        ];

        spi.transaction(&mut operations).await?;

        let chip_status: ChipStatus = chip_status[0].into();

        if chip_status.alarm {
            return Err(crate::transport::Error::AlarmMode);
        }

        if chip_status.ready {
            // len of 0xff means that the chip has no response to send.
            if len[0] == 0xff {
                spi.delay_ms(READ_RETRY_DELAY as u32).await;
                continue;
            }

            let len_s = len[0] as usize;
            // TODO: fix up values, data should never be longer then L2_CHUNK_MAX_DATA_SIZE
            if len_s != N {
                // data buffer is bigger then received data
                // crc was appended after data[len_s]
                crc = match len_s {
                    // crc is behind len_s
                    0..=253 => data[len_s..len_s + 2].try_into()?,
                    // crc is last bit of data + first bit of crc
                    254 => [data[254], crc[1]],
                    // crc is already correct
                    255 => crc,
                    _ => return Err(crate::transport::Error::InvalidDataLen),
                };
            }

            return Ok(Response {
                chip_status,
                status: status[0],
                len: len[0],
                data,
                crc,
            });
        } else {
            match chip_status.chip_mode() {
                ChipMode::Startup => {
                    spi.delay_ms(READ_RETRY_DELAY as u32).await;
                }
                ChipMode::Application => {
                    // TODO: impl LT_USE_INT_PIN
                    // and wait for interupt pin using LT_L1_TIMEOUT_MS_MAX as timout
                    spi.delay_ms(READ_RETRY_DELAY as u32).await;
                }
            }
        }
    }
    Err(crate::transport::Error::ChipBusy)
}
