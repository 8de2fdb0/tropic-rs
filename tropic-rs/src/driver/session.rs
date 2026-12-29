use x25519_dalek::StaticSecret;

use super::{dual, transport::TropicTransport, tropic::Tropic01};
use crate::{
    cert_store::CertDecoder,
    common::{self, PairingKeySlot, config::RegisterAddr},
    l2,
    l3::{self, session::EncSession},
    tropic::Error,
};

/// Encrypted session with the chip, created by [`Tropic01::start_session`].
///
/// The session borrows the driver: until it goes out of scope neither another session can be
/// started nor any other command be sent.
///
/// ```compile_fail,E0499
/// # use tropic_rs::{Error, Tropic01, cert_store::CertDecoder, common::PairingKeySlot};
/// # use tropic_rs::{external::x25519_dalek::*, transport::TropicTransport};
/// # fn example<T: TropicTransport, C: CertDecoder, R: rand_core::RngCore + rand_core::CryptoRng>(
/// #     mut tropic: Tropic01<T, C>, mut rng: R, key: StaticSecret, chip_key: PublicKey,
/// # ) -> Result<(), Error> {
/// let mut first = tropic.start_session(&mut rng, &key, PairingKeySlot::Index0, &chip_key)?;
/// let mut second = tropic.start_session(&mut rng, &key, PairingKeySlot::Index0, &chip_key)?;
/// first.ping(b"does not compile")?;
/// # Ok(())
/// # }
/// ```
///
/// It works if the first session is gone:
///
/// ```no_run
/// # use tropic_rs::{Error, Tropic01, cert_store::CertDecoder, common::PairingKeySlot};
/// # use tropic_rs::{external::x25519_dalek::*, transport::TropicTransport};
/// # fn example<T: TropicTransport, C: CertDecoder, R: rand_core::RngCore + rand_core::CryptoRng>(
/// #     mut tropic: Tropic01<T, C>, mut rng: R, key: StaticSecret, chip_key: PublicKey,
/// # ) -> Result<(), Error> {
/// let mut first = tropic.start_session(&mut rng, &key, PairingKeySlot::Index0, &chip_key)?;
/// first.ping(b"hello")?;
/// first.abort()?;
/// let mut second = tropic.start_session(&mut rng, &key, PairingKeySlot::Index0, &chip_key)?;
/// second.ping(b"hello again")?;
/// # Ok(())
/// # }
/// ```
///
/// # Broken sessions
///
/// Host and chip count every message. If a command is interrupted, because the communication or
/// the decryption fails or because its future is dropped, they may disagree. All further commands
/// then fail with [`l3::session::Error::Invalid`] and a new session has to be started. Errors
/// reported by the chip, like an empty slot, do not affect the session.
///
/// # End of the session
///
/// Dropping the session wipes the keys on the host, but does not send anything to the chip. Use
/// [`abort`](Self::abort) to end it there as well.
pub struct Tropic01Session<'a, T, CDEC> {
    tropic: &'a mut Tropic01<T, CDEC>,
    session: EncSession,
    valid: bool,
}

#[dual(AFIT)]
impl<T, CDEC> Tropic01<T, CDEC>
where
    T: TropicTransport,
    CDEC: CertDecoder,
{
    /// Performs the handshake and starts an encrypted session.
    ///
    /// `st_pubkey` is the public key of the chip, see [`get_cert_store`](Self::get_cert_store).
    pub async fn start_session<R: rand_core::RngCore + rand_core::CryptoRng>(
        &mut self,
        rng: R,
        sh_secret: &StaticSecret,
        pairing_key_slot: PairingKeySlot,
        st_pubkey: &x25519_dalek::PublicKey,
    ) -> Result<Tropic01Session<'_, T, CDEC>, Error> {
        let session = self
            .create_session(rng, sh_secret, pairing_key_slot, st_pubkey)
            .await?;
        Ok(Tropic01Session {
            tropic: self,
            session,
            valid: true,
        })
    }
}

impl<T, CDEC> Tropic01Session<'_, T, CDEC> {
    /// Returns false if the session is broken and a new one has to be started.
    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// Has to be called before a command. The session stays invalid if `finish` is not reached.
    fn begin(&mut self) -> Result<(), Error> {
        if !core::mem::replace(&mut self.valid, false) {
            return Err(l3::Error::Session(l3::session::Error::Invalid).into());
        }
        Ok(())
    }

    fn finish<R>(&mut self, res: Result<R, Error>) -> Result<R, Error> {
        self.valid = match &res {
            Ok(_) => true,
            Err(err) => !err.breaks_session(),
        };
        res
    }
}

#[dual(AFIT)]
impl<T, CDEC> Tropic01Session<'_, T, CDEC>
where
    T: TropicTransport,
    CDEC: CertDecoder,
{
    /// Ends the session on the host and on the chip.
    pub async fn abort(self) -> Result<l2::Status, Error> {
        self.tropic.abort_session().await
    }

    /// Ping the device with a message and receive a response.
    /// The response is expected to be the same as the message sent.
    pub async fn ping(&mut self, msg: &[u8]) -> Result<l3::ping::PingResp, Error> {
        self.begin()?;
        let res = self.tropic.ping(&mut self.session, msg).await;
        self.finish(res)
    }

    /// Read the device's pairing key from the specified slot.
    /// Returns a 32-byte x25519 pairing key.
    pub async fn pairing_key_read(
        &mut self,
        slot: PairingKeySlot,
    ) -> Result<l3::payring_key::PairingKeyReadResp, Error> {
        self.begin()?;
        let res = self.tropic.pairing_key_read(&mut self.session, slot).await;
        self.finish(res)
    }

    /// Write a pairing key to the specified slot.
    /// Takes a [`x25519_dalek::PublicKey`] as the key to write.
    pub async fn pairing_key_write(
        &mut self,
        slot: PairingKeySlot,
        key: &x25519_dalek::PublicKey,
    ) -> Result<l3::payring_key::PairingKeyWriteResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .pairing_key_write(&mut self.session, slot, key)
            .await;
        self.finish(res)
    }

    /// Invalidate a pairing key in the specified slot.
    /// This will make the key in that slot unusable for future operations.
    pub async fn pairing_key_invalidate(
        &mut self,
        slot: PairingKeySlot,
    ) -> Result<l3::payring_key::PairingKeyInvalidateResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .pairing_key_invalidate(&mut self.session, slot)
            .await;
        self.finish(res)
    }

    /// Read a value from the reversable configuration register at the specified address.
    /// Returns the value read from the register.
    pub async fn r_config_read_value<R: RegisterAddr>(
        &mut self,
        addr: &R,
    ) -> Result<l3::reversable_config::ConfigReadResp<R::Item>, Error> {
        self.begin()?;
        let res = self
            .tropic
            .r_config_read_value(&mut self.session, addr)
            .await;
        self.finish(res)
    }

    /// Write a value to the reversable configuration register at the specified address.
    /// Returns a response indicating the success or failure of the write operation.
    pub async fn r_config_write_value<R: RegisterAddr>(
        &mut self,
        addr: R,
        value: R::Item,
    ) -> Result<l3::reversable_config::ConfigWriteResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .r_config_write_value(&mut self.session, addr, value)
            .await;
        self.finish(res)
    }

    /// Read the entire reversable configuration from the device.
    /// Returns a [`common::config::Config`] struct containing the configuration data.
    pub async fn r_config_read(&mut self) -> Result<common::config::Config, Error> {
        self.begin()?;
        let res = self.tropic.r_config_read(&mut self.session).await;
        self.finish(res)
    }

    /// Erase the entire reversable configuration on the device.
    pub async fn r_config_erase(
        &mut self,
    ) -> Result<l3::reversable_config::ConfigEraseResp, Error> {
        self.begin()?;
        let res = self.tropic.r_config_erase(&mut self.session).await;
        self.finish(res)
    }

    /// Write the entire reversable configuration to the device.
    /// Takes a [`common::config::Config`] struct containing the configuration data to write.
    pub async fn r_config_write(
        &mut self,
        config: &common::config::Config,
    ) -> Result<l3::reversable_config::ConfigWriteResp, Error> {
        self.begin()?;
        let res = self.tropic.r_config_write(&mut self.session, config).await;
        self.finish(res)
    }

    /// Read a value from the irreversable configuration register at the specified address.
    /// Returns the value read from the register.
    pub async fn i_config_read_value<R: RegisterAddr>(
        &mut self,
        addr: &R,
    ) -> Result<l3::irreversable_config::ConfigReadResp<R::Item>, Error> {
        self.begin()?;
        let res = self
            .tropic
            .i_config_read_value(&mut self.session, addr)
            .await;
        self.finish(res)
    }

    /// Read the entire irreversable configuration from the device.
    /// Returns a [`common::config::Config`] struct containing the configuration data.
    pub async fn i_config_read(&mut self) -> Result<common::config::Config, Error> {
        self.begin()?;
        let res = self.tropic.i_config_read(&mut self.session).await;
        self.finish(res)
    }

    /// Write a single bit from the irreversable configuration from 1 to 0.
    /// Takes the register address and the bit index to write.
    pub async fn i_config_write_bit_index<R: RegisterAddr>(
        &mut self,
        addr: &R,
        bit_index: common::config::IConfigBitIndex,
    ) -> Result<l3::irreversable_config::ConfigWriteResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .i_config_write_bit_index(&mut self.session, addr, bit_index)
            .await;
        self.finish(res)
    }

    /// Write the entire irreversable configuration to the device.
    /// Takes a [`common::config::Config`] struct containing the configuration data to write.
    pub async fn i_config_write(
        &mut self,
        config: &common::config::Config,
    ) -> Result<Option<l3::irreversable_config::ConfigWriteResp>, Error> {
        self.begin()?;
        let res = self.tropic.i_config_write(&mut self.session, config).await;
        self.finish(res)
    }

    /// Read a general purpose user data slot from the device's memory.
    /// Takes a [`common::UserDataSlot`] enum value indicating which slot to read.
    pub async fn r_mem_data_read(
        &mut self,
        slot: common::UserDataSlot,
    ) -> Result<l3::r_mem_data::RMemDataReadResp, Error> {
        self.begin()?;
        let res = self.tropic.r_mem_data_read(&mut self.session, slot).await;
        self.finish(res)
    }

    /// Erase a general purpose user data slot in the device's memory.
    /// Takes a [`common::UserDataSlot`] enum value indicating which slot to erase.
    pub async fn r_mem_data_erase(
        &mut self,
        slot: common::UserDataSlot,
    ) -> Result<l3::r_mem_data::RMemDataEraseResp, Error> {
        self.begin()?;
        let res = self.tropic.r_mem_data_erase(&mut self.session, slot).await;
        self.finish(res)
    }

    /// Write data to a general purpose user data slot in the device's memory.
    /// Takes a [`common::UserDataSlot`] enum value indicating which slot to write to,
    /// and a byte slice containing the data to write.
    pub async fn r_mem_data_write(
        &mut self,
        slot: common::UserDataSlot,
        data: &[u8],
    ) -> Result<l3::r_mem_data::RMemDataWriteResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .r_mem_data_write(&mut self.session, slot, data)
            .await;
        self.finish(res)
    }

    /// Request a random value from the device.
    /// Takes the number of bytes to generate as an argument.
    pub async fn random_value(
        &mut self,
        n_bytes: u8,
    ) -> Result<l3::random::RandomValueGetResp, Error> {
        self.begin()?;
        let res = self.tropic.random_value(&mut self.session, n_bytes).await;
        self.finish(res)
    }

    /// Generate a new ECC key pair in the specified slot on the device.
    /// Takes a [`common::ecc::EccKeySlot`] enum value indicating which slot to generate the key in,
    /// and a [`common::ecc::EccCurve`] enum value indicating which curve to use for the key.
    pub async fn ecc_key_generate(
        &mut self,
        ecc_key_slot: common::ecc::EccKeySlot,
        curve: common::ecc::EccCurve,
    ) -> Result<l3::ecc_key::EccKeyGenerateResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .ecc_key_generate(&mut self.session, ecc_key_slot, curve)
            .await;
        self.finish(res)
    }

    /// Store an ECC private key in the specified slot on the device.
    /// Takes a [`common::ecc::EccKeySlot`] enum value indicating which slot to store the key in,
    /// a [`common::ecc::EccCurve`] enum value indicating which curve the key is for, and a byte
    /// slice containing the private key to store.
    pub async fn ecc_key_store(
        &mut self,
        ecc_key_slot: common::ecc::EccKeySlot,
        curve: common::ecc::EccCurve,
        // TODO: add a feature that uses rust crypto traits
        //  - use ed25519-dalek-fiat or ed25519-dalek for ed25519 key verification
        //  - use p256 for p256 key verification
        secret_key: &[u8; l3::CMD_SECRET_KEY_LEN],
    ) -> Result<l3::ecc_key::EccKeyStoreResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .ecc_key_store(&mut self.session, ecc_key_slot, curve, secret_key)
            .await;
        self.finish(res)
    }

    /// Read the public key from the specified ECC key slot on the device.
    /// Takes a [`common::ecc::EccKeySlot`] enum value indicating which slot to read the public key from.
    pub async fn ecc_key_read_pubkey(
        &mut self,
        ecc_key_slot: common::ecc::EccKeySlot,
    ) -> Result<l3::ecc_key::EccKeyReadResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .ecc_key_read_pubkey(&mut self.session, ecc_key_slot)
            .await;
        self.finish(res)
    }

    /// Erase the ECC key in the specified slot on the device.
    /// Takes a [`common::ecc::EccKeySlot`] enum value indicating which slot to erase the key from.
    pub async fn ecc_key_erase(
        &mut self,
        ecc_key_slot: common::ecc::EccKeySlot,
    ) -> Result<l3::ecc_key::EccKeyEraseResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .ecc_key_erase(&mut self.session, ecc_key_slot)
            .await;
        self.finish(res)
    }

    /// Create a ECDSA signature for a message using the ECC key in the specified slot on the device.
    /// Takes a [`common::ecc::EccKeySlot`] enum value indicating which slot to use for signing,
    /// and a byte slice containing the message to sign.
    pub async fn ecc_ecdsa_sign(
        &mut self,
        ecc_key_slot: common::ecc::EccKeySlot,
        message: &[u8],
    ) -> Result<l3::ecc_sign::EcdsaSignResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .ecc_ecdsa_sign(&mut self.session, ecc_key_slot, message)
            .await;
        self.finish(res)
    }

    /// Create an EdDSA signature for a message using the ECC key in the specified slot on the device.
    /// Takes a [`common::ecc::EccKeySlot`] enum value indicating which slot to use for signing,
    /// and a byte slice containing the message to sign.
    pub async fn ecc_eddsa_sign(
        &mut self,
        ecc_key_slot: common::ecc::EccKeySlot,
        message: &[u8],
    ) -> Result<l3::ecc_sign::EddsaSignResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .ecc_eddsa_sign(&mut self.session, ecc_key_slot, message)
            .await;
        self.finish(res)
    }

    /// Initialize a monotonic counter at the specified index with the given value.
    pub async fn mcounter_init(
        &mut self,
        index: common::MCounterIndex,
        value: u32,
    ) -> Result<l3::mcounter::MCounterInitResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .mcounter_init(&mut self.session, index, value)
            .await;
        self.finish(res)
    }

    /// Increment a monotonic counter at the specified index.
    pub async fn mcounter_update(
        &mut self,
        index: common::MCounterIndex,
    ) -> Result<l3::mcounter::MCounterUpdateResp, Error> {
        self.begin()?;
        let res = self.tropic.mcounter_update(&mut self.session, index).await;
        self.finish(res)
    }

    /// Get the current value of a monotonic counter at the specified index.
    pub async fn mcounter_get(
        &mut self,
        index: common::MCounterIndex,
    ) -> Result<l3::mcounter::MCounterGetResp, Error> {
        self.begin()?;
        let res = self.tropic.mcounter_get(&mut self.session, index).await;
        self.finish(res)
    }

    /// Execute the Mac and Destroy sequence on the device.
    /// Takes a [`common::MacAndDestroySlot`] enum value indicating which slot to use for the operation.
    pub async fn mac_and_destroy(
        &mut self,
        slot: &common::MacAndDestroySlot,
        data_in: &[u8; 32],
    ) -> Result<l3::mac_and_destroy::MacAndDestroyResp, Error> {
        self.begin()?;
        let res = self
            .tropic
            .mac_and_destroy(&mut self.session, slot, data_in)
            .await;
        self.finish(res)
    }

    /// Read the serial code of the device.
    pub async fn serial_code_get(&mut self) -> Result<l3::serial_code::GetSerialCodeResp, Error> {
        self.begin()?;
        let res = self.tropic.serial_code_get(&mut self.session).await;
        self.finish(res)
    }
}
