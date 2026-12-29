use core::fmt::Debug;

use crate::{l2, l3};

pub use crate::blocking::{session::Tropic01Session, tropic::Tropic01};

#[derive(Debug, PartialEq)]
pub enum Error {
    Transport(crate::transport::Error),
    L2(crate::l2::Error),
    L3(crate::l3::Error),
    Tropic01(crate::error::Error),
}

impl Error {
    /// Returns true if host and chip may disagree about the session state after this error.
    pub(crate) fn breaks_session(&self) -> bool {
        match self {
            Self::Transport(_) | Self::L2(_) | Self::Tropic01(_) => true,
            // everything else is a rejected argument or was reported in a decrypted response
            Self::L3(err) => matches!(err, l3::Error::L2(_) | l3::Error::Session(_)),
        }
    }
}

#[cfg(feature = "display")]
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transport(err) => f.write_fmt(format_args!("transport error: {:?}", err)),
            Self::L2(err) => f.write_fmt(format_args!("l2 error: {:?}", err)),
            Self::L3(err) => f.write_fmt(format_args!("l3 error: {:?}", err)),
            Self::Tropic01(err) => f.write_fmt(format_args!("tropic_01 error: {}", err)),
        }
    }
}

impl From<crate::transport::Error> for Error {
    fn from(err: crate::transport::Error) -> Self {
        Self::Transport(err)
    }
}

impl From<l2::Error> for Error {
    fn from(err: l2::Error) -> Self {
        Self::L2(err)
    }
}

impl From<l3::Error> for Error {
    fn from(err: l3::Error) -> Self {
        Self::L3(err)
    }
}

impl From<crate::error::Error> for Error {
    fn from(err: crate::error::Error) -> Self {
        Self::Tropic01(err)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use embedded_hal_mock::eh1::{
        delay::CheckedDelay,
        spi::{Mock as SpiMock, Transaction as SpiMockTransaction},
    };

    use crate::{
        crc16,
        l1::{self, ChipStatus},
        mocks::MockDecoder,
        transport::SpiDeviceTransport,
    };

    use super::*;

    #[test]
    fn get_chip_status() {
        let mut mocked_delay = CheckedDelay::new([]);
        let exp_spi_transactions = [
            SpiMockTransaction::transaction_start(),
            SpiMockTransaction::transfer_in_place(
                [l1::GET_RESPONSE_REQ_ID].to_vec(),
                [0x01].to_vec(),
            ),
            SpiMockTransaction::transaction_end(),
        ];

        let mut mocked_spi_device = SpiMock::new(&exp_spi_transactions);
        let mocked_transport =
            SpiDeviceTransport::new(mocked_spi_device.clone(), mocked_delay.clone());

        let mut tropic_01 = Tropic01::<_, MockDecoder>::new(mocked_transport);

        let chip_status = tropic_01
            .get_chip_status()
            .expect("unable to get chip _status");

        let exp_chip_status = ChipStatus::from_values(true, false, false);

        assert_eq!(exp_chip_status, chip_status);

        mocked_delay.done();
        mocked_spi_device.done();
    }

    #[test]
    fn get_chip_id() {
        let mut mocked_delay = CheckedDelay::new([]);

        let request: alloc::vec::Vec<u8> = alloc::vec![1, 2, 1, 0, 43, 146];

        let resp_len = 128_u8;
        let mut resp = [
            0x01, // chip_status ready
            l2::Status::ResultOk as u8,
            resp_len,
        ]
        .to_vec();

        let chip_id_ver = [0x01_u8, 0x02, 0x03, 0x04];
        resp.extend_from_slice(&chip_id_ver);

        let fl_chip_info = [0x0_u8; 16];
        resp.extend_from_slice(&fl_chip_info);

        let manu_info = l2::info::ManufacturingInfo {
            func_test_info: [0x01_u8; 8],
            silicon_rev: [0xb_u8, 0xe, 0xe, 0xf],
            packg_type_id: [0x0_u8; 2],
            rfu_1: [0x1_u8; 2],
        };
        resp.extend_from_slice(&manu_info.func_test_info);
        resp.extend_from_slice(&manu_info.silicon_rev);
        resp.extend_from_slice(&manu_info.packg_type_id);
        resp.extend_from_slice(&manu_info.rfu_1);

        let ser_num_v1 = l2::info::SerialNumberV1 {
            prov_ver_fab_id_pn: [0x0_u8; 4],
            provisioning_date: [0x0_u8; 2],
            hsm_ver: [0x0_u8; 4],
            prog_ver: [0x0_u8; 4],
            rfu_2: [0x0_u8; 2],
        };
        resp.extend_from_slice(&ser_num_v1.prov_ver_fab_id_pn);
        resp.extend_from_slice(&ser_num_v1.provisioning_date);
        resp.extend_from_slice(&ser_num_v1.hsm_ver);
        resp.extend_from_slice(&ser_num_v1.prog_ver);
        resp.extend_from_slice(&ser_num_v1.rfu_2);

        let ser_num_v2 = l2::info::SerialNumberV2 {
            sn: 0x1,
            fab_data: [0x0_u8; 3],
            fab_date: 10,
            lot_id: [0x0_u8; 5],
            wafer_id: 0x2,
            x_coord: 100,
            y_coord: 200,
        };
        resp.extend_from_slice(&ser_num_v2.sn.to_le_bytes());
        resp.extend_from_slice(&ser_num_v2.fab_data);
        resp.extend_from_slice(&ser_num_v2.fab_date.to_le_bytes());
        resp.extend_from_slice(&ser_num_v2.lot_id);
        resp.extend_from_slice(&ser_num_v2.wafer_id.to_le_bytes());
        resp.extend_from_slice(&ser_num_v2.x_coord.to_le_bytes());
        resp.extend_from_slice(&ser_num_v2.y_coord.to_le_bytes());

        let part_num_data = [0x0_u8; 16];
        resp.extend_from_slice(&part_num_data);

        let prov_data = l2::info::ProvisioningData {
            prov_templ_ver: [0x0_u8; 2],
            prov_templ_tag: [0x0_u8; 4],
            prov_spec_ver: [0x0_u8; 2],
            prov_spec_tag: [0x0_u8; 4],
            batch_id: [0x0_u8; 5],
            rfu_3: [0x0_u8; 3],
        };
        resp.extend_from_slice(&prov_data.prov_templ_ver);
        resp.extend_from_slice(&prov_data.prov_templ_tag);
        resp.extend_from_slice(&prov_data.prov_spec_ver);
        resp.extend_from_slice(&prov_data.prov_spec_tag);
        resp.extend_from_slice(&prov_data.batch_id);
        resp.extend_from_slice(&prov_data.rfu_3);

        let rfu_4 = [0x0_u8; 24];
        resp.extend_from_slice(&rfu_4);

        let crc = crc16::crc16(
            &resp[3..resp_len as usize + 3],
            Some(&[l2::Status::ResultOk as u8, resp_len]),
        )
        .to_be_bytes();

        let exp_spi_transactions = [
            SpiMockTransaction::transaction_start(),
            SpiMockTransaction::write_vec(request),
            SpiMockTransaction::transaction_end(),
            SpiMockTransaction::transaction_start(),
            SpiMockTransaction::transfer([l1::GET_RESPONSE_REQ_ID].to_vec(), [resp[0]].to_vec()),
            SpiMockTransaction::transfer_in_place([0].to_vec(), [resp[1]].to_vec()),
            SpiMockTransaction::transfer_in_place([0].to_vec(), [resp[2]].to_vec()),
            SpiMockTransaction::transfer_in_place([0u8; 128].to_vec(), resp[3..131].to_vec()),
            SpiMockTransaction::transfer_in_place([0u8; 2].to_vec(), crc.to_vec()),
            SpiMockTransaction::transaction_end(),
        ];

        let mut mocked_spi_device = SpiMock::new(&exp_spi_transactions);
        let mocked_transport =
            SpiDeviceTransport::new(mocked_spi_device.clone(), mocked_delay.clone());

        let mut tropic_01 = Tropic01::<_, MockDecoder>::new(mocked_transport);

        let chip_info = tropic_01.get_chip_id().expect("unable to get chip info");

        assert_eq!(chip_info.chip_id_ver, chip_id_ver);
        assert_eq!(chip_info.fl_chip_info, fl_chip_info);
        assert_eq!(chip_info.manu_info, manu_info);
        assert_eq!(chip_info.prov_info, ser_num_v1);
        assert_eq!(chip_info.prov_info_v2, ser_num_v2);
        assert_eq!(chip_info.part_number, part_num_data);
        assert_eq!(chip_info.prov_data, prov_data);
        assert_eq!(chip_info.rfu_4, rfu_4);

        mocked_delay.done();
        mocked_spi_device.done();
    }
}
