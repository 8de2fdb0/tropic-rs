#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use tropic_cert_decoder::Certificate;

use crate::transport;

pub(crate) const CERT_STORE_VERSION: u8 = 1;
pub(crate) const NUM_CERTIFICATES: usize = 4;

#[derive(Debug, PartialEq)]
pub enum Error {
    StoreVersion,
    NumCerts,
    CertSize,
    Transport(transport::Error),
    NotEnoughData,
    BufferTooSmall,
    CertNotFound,
    ExtractPubKey,
    PubKeyWrongSize(usize),
    CertDecoder(tropic_cert_decoder::ErrorKind),
}

#[cfg(feature = "display")]
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::StoreVersion => f.write_str("invalid cert store version"),
            Self::NumCerts => f.write_str("invalid number of certificates"),
            Self::CertSize => f.write_str("invalid certificate size"),
            Self::Transport(e) => f.write_fmt(format_args!("transport error: {}", e)),
            Self::NotEnoughData => f.write_str("not enough data"),
            Self::BufferTooSmall => f.write_str("provided certificate buffer is too small"),
            Self::CertNotFound => f.write_str("certificate not found"),
            Self::ExtractPubKey => f.write_str("unable to extract pubkey"),
            Self::PubKeyWrongSize(size) => f.write_fmt(format_args!("pubkey wrong size: {}", size)),
            Self::CertDecoder(e) => f.write_fmt(format_args!("certificate error: {}", e)),
        }
    }
}

impl<E: crate::cert_store::Error> From<E> for Error {
    fn from(err: E) -> Self {
        Self::CertDecoder(err.kind())
    }
}

pub(crate) const HEADER_OFFSET: usize = 2; // Version (1) + Num_Certs (1)
pub(crate) const CERT_STORE_RSP_LEN: usize = 128; // same as GET_INFO_BLOCK_LEN

/// Recommended size of certificate buffer.
pub const CERT_BUFFER_LEN: usize = 10 * tropic_cert_decoder::CERT_SIZE_SINGLE;

// The struct to hold the parsed certificates in a no_std friendly way.
// This assumes a maximum of 10 certificates.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct CertStore<C> {
    pub version: u8,
    pub num_certs: u8,
    pub cert_lengths: [u16; NUM_CERTIFICATES],
    pub total_packets_needed: usize,
    pub certificates: [Option<C>; NUM_CERTIFICATES],
}

impl<'a, C> CertStore<C>
where
    C: Certificate<'a>,
{
    pub fn get_pubkey(
        &self,
        kind: crate::cert_store::CertKind,
    ) -> Result<x25519_dalek::PublicKey, Error> {
        let key = self.get_pubkey_as_bytes(kind)?;
        if key.len() != 32 {
            return Err(Error::PubKeyWrongSize(key.len()));
        }
        let key: [u8; 32] = key.try_into().unwrap();
        Ok(key.into())
    }

    pub fn get_pubkey_as_bytes(
        &self,
        kind: crate::cert_store::CertKind,
    ) -> Result<&'a [u8], Error> {
        if let Some(cert) = self
            .certificates
            .iter()
            .find(|&c| {
                if let Some(c) = c
                    && *c.kind() == kind
                {
                    return true;
                }
                false
            })
            .ok_or(Error::CertNotFound)?
        {
            return Ok(cert.pubkey()?.public_key);
        }
        Err(Error::CertNotFound)
    }
}

#[cfg(test)]
pub(crate) mod tests {

    use tropic_cert_decoder::{
        CertDecoder, CertKind, Certificate, ErrorType, PubKeyAlgorithm, SubjectPubkey,
    };

    pub struct MockCertificate<'a> {
        kind: CertKind,
        pubkey: &'a [u8],
    }

    impl<'a> ErrorType for MockCertificate<'a> {
        type Error<'b> = core::convert::Infallible;
    }

    impl<'a> Certificate<'a> for MockCertificate<'a> {
        fn kind(&self) -> &CertKind {
            &self.kind
        }
        fn pubkey(&self) -> Result<SubjectPubkey<'a>, Self::Error<'_>> {
            Ok(SubjectPubkey {
                algorithm: PubKeyAlgorithm::X25519Pubkey,
                public_key: self.pubkey,
            })
        }
    }

    pub struct MockDecoder {
        #[allow(unused)]
        kind: CertKind,
        #[allow(unused)]
        pubkey: [u8; 32],
    }

    impl ErrorType for MockDecoder {
        type Error<'a> = core::convert::Infallible;
    }

    impl CertDecoder for MockDecoder {
        type Cert<'a> = MockCertificate<'a>;

        fn from_der_and_kind<'a>(
            der_buf: &'a [u8],
            kind: CertKind,
        ) -> Result<Self::Cert<'a>, Self::Error<'a>> {
            Ok(MockCertificate {
                pubkey: der_buf,
                kind,
            })
        }
    }
}
