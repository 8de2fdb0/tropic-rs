#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// TODO Maximal size of data field in one L2 transfer
const L2_CHUNK_MAX_DATA_SIZE: usize = 252;
/// Minimum number of data bytes in one L1 transfer
#[allow(unused)]
const LEN_MIN: usize = 1;
/// Maximal number of data bytes in one L1 transfer
pub const LEN_MAX: usize = 1 + 1 + 1 + L2_CHUNK_MAX_DATA_SIZE + 2;

/// Max number of GET_INFO requests when chip is not answering
pub const READ_MAX_TRIES: usize = 10;
/// Number of ms to wait between each GET_INFO request
pub const READ_RETRY_DELAY: usize = 25;

/// Maximal timeout when waiting for activity on SPI bus */
#[allow(unused)]
const LT_L1_TIMEOUT_MS_MAX: usize = 150;

/// Get response request's ID
pub const GET_RESPONSE_REQ_ID: u8 = 0xAA;
/// This bit in CHIP_STATUS byte signalizes that chip is ready to accept requests
const CHIP_MODE_READY_BIT: u8 = 0x01;
/// This bit in CHIP_STATUS byte signalizes that chip is in ALARM mode
const CHIP_MODE_ALARM_BIT: u8 = 0x02;
/// This bit in CHIP_STATUS byte signalizes that chip is in STARTUP mode
const CHIP_MODE_STARTUP_BIT: u8 = 0x04;

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize, Default))]
pub struct ChipStatus {
    /// The chip is ready to accept requests
    pub ready: bool,
    /// The chip is in ALARM mode
    pub alarm: bool,
    /// The chip is in STARTUP mode∏
    pub start: bool,
}

impl ChipStatus {
    pub fn chip_mode(&self) -> ChipMode {
        if self.start {
            ChipMode::Startup
        } else {
            ChipMode::Application
        }
    }
}

impl From<u8> for ChipStatus {
    fn from(value: u8) -> Self {
        Self {
            ready: value & CHIP_MODE_READY_BIT > 0,
            alarm: value & CHIP_MODE_ALARM_BIT > 0,
            start: value & CHIP_MODE_STARTUP_BIT > 0,
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum ChipMode {
    Startup,
    Application,
}

pub struct Response<const N: usize> {
    pub chip_status: ChipStatus,
    pub status: u8,
    pub len: u8,
    pub data: [u8; N],
    pub crc: [u8; 2],
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ChipStatus {
        pub fn from_values(ready: bool, alarm: bool, start: bool) -> Self {
            Self {
                ready,
                alarm,
                start,
            }
        }
    }
    #[test]
    fn chip_status_ready() {
        let act: ChipStatus = 0x1_u8.into();
        let exp = ChipStatus {
            ready: true,
            alarm: false,
            start: false,
        };
        assert_eq!(act, exp);
    }

    #[test]
    fn chip_status_alarm() {
        let act: ChipStatus = 0x2_u8.into();
        let exp = ChipStatus {
            ready: false,
            alarm: true,
            start: false,
        };
        assert_eq!(act, exp);
    }
    #[test]
    fn chip_status_start() {
        let act: ChipStatus = 0x4_u8.into();
        let exp = ChipStatus {
            ready: false,
            alarm: false,
            start: true,
        };
        assert_eq!(act, exp);
    }
}
