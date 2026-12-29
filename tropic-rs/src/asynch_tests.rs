extern crate alloc;

use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};

use alloc::vec::Vec;
use embedded_hal_mock::eh1::{delay::NoopDelay, spi::Mock as SpiMock};

use super::{SpiDeviceTransport, Tropic01, driver};
use crate::{
    l2::info::{BlocIndex, DataChunk, GetInfoObjectId, GetInfoReq},
    l3::{Error, Status, ping, tests::get_mocked_spi_device_and_session},
    mocks::MockDecoder,
};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

#[test]
fn l2_request_is_same_as_blocking() {
    use embedded_hal_mock::eh1::spi::Transaction as T;

    let req = GetInfoReq::create(
        GetInfoObjectId::ChipId,
        BlocIndex::DataChunk(DataChunk::Bytes0_127),
    )
    .expect("failed to create request");

    let data: Vec<u8> = (0..128).collect();
    let crc = crate::crc16::crc16(&data, Some(&[0x01, 128])).to_be_bytes();
    let exp = [
        T::transaction_start(),
        T::write_vec(req.to_vec()),
        T::transaction_end(),
        T::transaction_start(),
        T::transfer([0xAA].to_vec(), [0x01].to_vec()),
        T::transfer_in_place([0].to_vec(), [0x01].to_vec()),
        T::transfer_in_place([0].to_vec(), [128].to_vec()),
        T::transfer_in_place([0; 128].to_vec(), data),
        T::transfer_in_place([0; 2].to_vec(), crc.to_vec()),
        T::transaction_end(),
    ];

    let mut spi = SpiMock::new(&exp);
    let mut tropic =
        Tropic01::<_, MockDecoder>::new(SpiDeviceTransport::new(spi.clone(), NoopDelay));
    let act = block_on(tropic.get_chip_id()).expect("async request failed");
    spi.done();

    let mut spi = SpiMock::new(&exp);
    let mut tropic =
        crate::Tropic01::<_, MockDecoder>::new(SpiDeviceTransport::new(spi.clone(), NoopDelay));
    let exp = tropic.get_chip_id().expect("blocking request failed");
    spi.done();

    assert_eq!(alloc::format!("{act:?}"), alloc::format!("{exp:?}"));
}

#[test]
fn l3_ping() {
    let (mut spi, mut session) =
        get_mocked_spi_device_and_session(b"\x01ping", &[Status::Ok as u8, b'p', b'o']);
    let mut transport = SpiDeviceTransport::new(spi.clone(), NoopDelay);

    let resp: ping::PingResp = block_on(async {
        let cmd = ping::PingCmd::create(b"ping")?;
        driver::l3::send(&mut transport, cmd, &mut session).await?;
        Ok::<_, Error>(
            driver::l3::receive(&mut transport, &mut session)
                .await?
                .into(),
        )
    })
    .expect("async ping failed");
    spi.done();

    assert_eq!(resp.msg(), b"po");
}
