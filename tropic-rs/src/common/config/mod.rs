#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

pub mod access_flag;
pub mod application;
pub mod application_uap;
pub mod bootloader;

use bitflag_attr::Flags;

#[derive(Debug, PartialEq)]
pub enum Error {
    // InvalidValue,
    IConfigBitIndexMax,
}

#[cfg(feature = "display")]
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            // Error::InvalidValue => write!(f, "Invalid value"),
            Error::IConfigBitIndexMax => write!(f, "I config bit index bigger then 31"),
        }
    }
}

pub trait RegisterValue {
    fn from_u32(value: u32) -> Self;
    fn to_u32(&self) -> u32;
    fn to_value(&self) -> [u8; 4];
}

impl<T> RegisterValue for T
where
    T: Flags<Bits = u32>,
{
    fn from_u32(value: u32) -> Self {
        T::from_bits_retain(value)
    }
    fn to_u32(&self) -> u32 {
        self.bits()
    }
    fn to_value(&self) -> [u8; 4] {
        self.bits().to_le_bytes()
    }
}

pub trait RegisterAddr {
    type Item: RegisterValue;

    fn register_addr(&self) -> [u8; 2];
}

const I_CONFIG_BIT_INDEX_MAX: u8 = 31;

/// R memory user data slot
#[derive(Debug, Clone, PartialEq)]
pub struct IConfigBitIndex(u8);

impl TryFrom<u8> for IConfigBitIndex {
    type Error = Error;
    fn try_from(index: u8) -> Result<Self, Self::Error> {
        match index {
            0..=I_CONFIG_BIT_INDEX_MAX => Ok(IConfigBitIndex(index)),
            _ => Err(Error::IConfigBitIndexMax),
        }
    }
}

impl From<IConfigBitIndex> for u8 {
    fn from(value: IConfigBitIndex) -> Self {
        value.0
    }
}

#[cfg(test)]
impl IConfigBitIndex {
    pub fn random() -> Self {
        use rand::Rng;
        let index: u8 = rand::rng().random_range(0..=I_CONFIG_BIT_INDEX_MAX);
        IConfigBitIndex(index)
    }
}

macro_rules! implement_register_addr_trait {
    (
        $struct_name:ident,
        $config_item:ty,
        $addr_hi:expr,
        $addr_lo:expr
    ) => {
        pub struct $struct_name;

        impl $crate::common::config::RegisterAddr for $struct_name {
            type Item = $config_item;

            fn register_addr(&self) -> [u8; 2] {
                [$addr_hi, $addr_lo]
            }
        }
    };
}

pub(crate) use implement_register_addr_trait;

macro_rules! implement_register_traits_for_bitfield {
    (
        $struct_name:ident,
        $config_item:ty,
        $addr_hi:expr,
        $addr_lo:expr
    ) => {
        impl $crate::common::config::RegisterValue for $config_item {
            fn from_u32(value: u32) -> Self {
                Self::from_bits(value)
            }
            fn to_u32(&self) -> u32 {
                self.0
            }
            fn to_value(&self) -> [u8; 4] {
                self.0.to_le_bytes()
            }
        }

        implement_register_addr_trait!($struct_name, $config_item, $addr_hi, $addr_lo);
    };
}

pub(crate) use implement_register_traits_for_bitfield;

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Config {
    pub bootloader: bootloader::Bootloader,
    pub application: application::Application,
    pub application_uap: application_uap::ApplicationUap,
}

#[cfg(feature = "config-iter")]
impl Config {
    pub fn iter(&self) -> ConfigIter {
        ConfigIter {
            bootloader_config: self.bootloader.iter(),
            application_config: self.application.iter(),
            application_uap_config: self.application_uap.iter(),
            index: 0,
        }
    }
}

#[cfg(feature = "display")]
impl core::fmt::Display for Config {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if f.alternate() {
            write!(f, "Config {{")?;
            write!(f, "\n  bootloader: {:#}", self.bootloader)?;
            write!(f, "\n  application: {:#}", self.application)?;
            write!(f, "\n  application_uap: {:#}", self.application_uap)?;
            write!(f, "\n}}")
        } else {
            write!(f, "Config {{")?;
            f.write_str("ApplicationUap {\n")?;
            // Format each field on a new, indented line.
            f.write_fmt(format_args!("  bootloader: {},\n", self.bootloader))?;
            f.write_fmt(format_args!("  application: {},\n", self.application))?;
            f.write_fmt(format_args!(
                "  application_uap: {},\n",
                self.application_uap
            ))?;

            // End the output with a closing brace.
            f.write_str("}")
        }
    }
}

#[cfg(feature = "config-iter")]
pub struct Entry {
    pub name: &'static str,
    pub addr: [u8; 2],
    pub value: u32,
}

#[cfg(feature = "config-iter")]
pub struct ConfigIter {
    bootloader_config: bootloader::BootloaderIter,
    application_config: application::ApplicationIter,
    application_uap_config: application_uap::ApplicationUapIter,
    index: usize,
}

#[cfg(feature = "config-iter")]
impl core::iter::Iterator for ConfigIter {
    type Item = Entry;

    fn next(&mut self) -> Option<Self::Item> {
        let result = match self.index {
            0 => match self.bootloader_config.next() {
                Some(entry) => Some(entry),
                None => {
                    self.index += 1;
                    self.next()
                }
            },
            1 => match self.application_config.next() {
                Some(entry) => Some(entry),
                None => {
                    self.index += 1;
                    self.next()
                }
            },
            2 => match self.application_uap_config.next() {
                Some(entry) => Some(entry),
                None => {
                    self.index += 1;
                    self.next()
                }
            },
            _ => None,
        };
        self.index += 1;
        result
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum ConfigType {
    Reversable,
    Irreverasable,
}
