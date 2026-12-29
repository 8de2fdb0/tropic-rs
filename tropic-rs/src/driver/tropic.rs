use core::marker::PhantomData;

use sha2::Digest as _;
use x25519_dalek::StaticSecret;

use super::{config as config_io, dual, l2 as l2_io, l3 as l3_io, transport::TropicTransport};
use crate::{
    common::{self, PairingKeySlot, config::RegisterAddr},
    l1,
    l2::{self, ReceiveResponseL2, info},
    l3::{self, session::EncSession},
    tropic::Error,
};

/// Driver for the TROPIC01 chip.
pub struct Tropic01<T, CDEC> {
    // spi_device: SPI,
    transport: T,
    _cert: PhantomData<CDEC>,
    // cs is handled by SpiDevice trait
    // cs: CS,
}

impl<T, CDEC> Tropic01<T, CDEC>
where
    // SPI: SpiDevice,
    T: TropicTransport,
    // D: embedded_hal::delay::DelayNs,
{
    pub fn new(transport: T) -> Self
    where
        CDEC: crate::cert_store::CertDecoder,
    {
        Self {
            transport,
            // delay,
            _cert: PhantomData,
        }
    }
}

#[dual(AFIT)]
impl<T, CDEC> Tropic01<T, CDEC>
where
    T: TropicTransport,
    CDEC: crate::cert_store::CertDecoder,
{
    pub async fn get_chip_status(&mut self) -> Result<l1::ChipStatus, Error> {
        let mut req_resp_buf = [l1::GET_RESPONSE_REQ_ID];
        self.transport.transfer_in_place(&mut req_resp_buf).await?;
        Ok(req_resp_buf[0].into())
    }

    pub async fn get_chip_id(&mut self) -> Result<l2::info::ChipId, Error> {
        let req = l2::info::GetInfoReq::create(
            l2::info::GetInfoObjectId::ChipId,
            l2::info::BlocIndex::DataChunk(l2::info::DataChunk::Bytes0_127),
        )?;

        Ok(l2_io::request::<l2::info::ChipId, _, _>(&mut self.transport, &req).await?)
    }

    pub async fn get_firmware_version(
        &mut self,
        r#type: l2::info::FirmwareType,
    ) -> Result<l2::info::FirmwareVersion, Error> {
        let req = l2::info::GetInfoReq::create(
            r#type.clone().into(),
            l2::info::BlocIndex::DataChunk(l2::info::DataChunk::Bytes0_127),
        )?;

        let resp: l2::Response<{ l2::info::GET_INFO_RISCV_FW_SIZE }> =
            self.transport.request(&req).await?.try_into()?;

        Ok(l2::info::FirmwareVersion {
            r#type,
            version: resp.data,
        })
    }

    pub async fn get_firmware_boot_header(
        &mut self,
        bank_id: l2::info::BankId,
    ) -> Result<l2::info::FirmwareBootHeader, Error> {
        let req = l2::info::GetInfoReq::create(
            l2::info::GetInfoObjectId::FwBank,
            l2::info::BlocIndex::BankId(bank_id),
        )?;

        Ok(l2_io::request::<l2::info::FirmwareBootHeader, _, _>(&mut self.transport, &req).await?)
    }

    pub async fn get_riscv_firmware_log(&mut self) -> Result<l2::log::GetLogResp, Error> {
        let req = l2::log::GetLogReq::create()?;

        Ok(l2_io::request::<l2::log::GetLogResp, _, _>(&mut self.transport, &req).await?)
    }

    pub async fn get_cert_store<'a>(
        &mut self,
        certificate_buffer: &'a mut [u8],
    ) -> Result<l2::cert_store::CertStore<CDEC::Cert<'a>>, Error> {
        let cert_store =
            l2_io::request_cert_store::<T, CDEC>(&mut self.transport, certificate_buffer).await?;

        Ok(cert_store)
    }

    pub async fn sleep(&mut self, kind: l2::sleep::SleepKind) -> Result<l2::Status, Error> {
        let req = l2::sleep::SleepReq::create(kind)?;
        Ok(
            l2_io::request::<l2::sleep::SleepResp, _, _>(&mut self.transport, &req)
                .await?
                .status,
        )
    }

    pub async fn restart(&mut self, mode: l2::startup::RestartMode) -> Result<l2::Status, Error> {
        let req = l2::startup::StartupReq::create(mode)?;
        Ok(
            l2_io::request::<l2::startup::StartupResp, _, _>(&mut self.transport, &req)
                .await?
                .status,
        )
    }

    pub async fn resend_response<const N: usize, R>(&mut self) -> Result<R, Error>
    where
        R: ReceiveResponseL2<N>,
        <R as core::convert::TryFrom<l2::Response<N>>>::Error: Into<l2::Error>,
    {
        let req = l2::resend::ResendReq::create()?;
        Ok(l2_io::request::<R, _, _>(&mut self.transport, &req).await?)
    }

    pub async fn mutable_firmware_erase(
        &mut self,
        bank_id: info::BankId,
    ) -> Result<l2::mutable_firmware::EraseResp, Error> {
        let req = l2::mutable_firmware::EraseReq::create(bank_id)?;

        Ok(
            l2_io::request::<l2::mutable_firmware::EraseResp, _, _>(&mut self.transport, &req)
                .await?,
        )
    }

    #[cfg(feature = "acab")]
    pub async fn mutable_firmware_update(
        &mut self,
        fw_update: &[u8],
    ) -> Result<l2::mutable_firmware::acab::UpdateResp, Error> {
        let req = l2::mutable_firmware::acab::UpdateReq::create(fw_update)?;

        let mut resp = l2_io::request::<l2::mutable_firmware::acab::UpdateResp, _, _>(
            &mut self.transport,
            &req,
        )
        .await?;

        let req_chunks = l2::mutable_firmware::acab::UpdateDataReq::create(fw_update)?;
        for i in 0..req_chunks.count {
            let next_req = req_chunks.chunks[i].command()?;
            self.transport.write(&next_req).await?;

            resp = l2_io::request::<l2::mutable_firmware::acab::UpdateResp, _, _>(
                &mut self.transport,
                &req,
            )
            .await?;
        }
        Ok(resp)
    }

    pub async fn get_handshake<R: rand_core::RngCore + rand_core::CryptoRng>(
        &mut self,
        mut rng: R,
        pairing_key_slot: common::PairingKeySlot,
    ) -> Result<(l2::handshake::HandshakeResp, StaticSecret), Error> {
        let (eh_secret, eh_pubkey) = l3::session::generate_key_pair(&mut rng);
        let req = l2::handshake::HandshakeReq::create(eh_pubkey, pairing_key_slot)?;

        Ok((
            l2_io::request::<l2::handshake::HandshakeResp, _, _>(&mut self.transport, &req).await?,
            eh_secret,
        ))
    }

    pub async fn create_session<R: rand_core::RngCore + rand_core::CryptoRng>(
        &mut self,
        rng: R,
        sh_secret: &StaticSecret,
        pairing_key_slot: common::PairingKeySlot,
        st_pubkey: &x25519_dalek::PublicKey,
    ) -> Result<l3::session::EncSession, Error> {
        let (handshake_resp, eh_secret) = self.get_handshake(rng, pairing_key_slot.clone()).await?;

        let session = EncSession::create_session(
            sh_secret,
            pairing_key_slot,
            st_pubkey,
            &eh_secret,
            &handshake_resp.et_pubkey,
            &handshake_resp.auth_tag,
        )
        .map_err(l3::Error::Session)?;

        Ok(session)
    }

    pub async fn abort_session(&mut self) -> Result<l2::Status, Error> {
        let req = l2::enc_session::SessionAbortReq::create()?;

        Ok(
            l2_io::request::<l2::enc_session::SessionAbortResp, _, _>(&mut self.transport, &req)
                .await?
                .status,
        )
    }

    pub async fn ping(
        &mut self,
        session: &mut EncSession,
        msg: &[u8],
    ) -> Result<l3::ping::PingResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::ping::PingCmd::create(msg)?,
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn pairing_key_read(
        &mut self,
        session: &mut EncSession,
        slot: PairingKeySlot,
    ) -> Result<l3::payring_key::PairingKeyReadResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::payring_key::PairingKeyReadCmd::create(slot),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn pairing_key_write(
        &mut self,
        session: &mut EncSession,
        slot: PairingKeySlot,
        key: &x25519_dalek::PublicKey,
    ) -> Result<l3::payring_key::PairingKeyWriteResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::payring_key::PairingKeyWriteCmd::create(slot, key),
            session,
        )
        .await?;

        Ok(
            l3_io::receive_as::<l3::payring_key::PairingKeyWriteResp, _, _>(
                &mut self.transport,
                session,
            )
            .await?,
        )
    }

    pub async fn pairing_key_invalidate(
        &mut self,
        session: &mut EncSession,
        slot: PairingKeySlot,
    ) -> Result<l3::payring_key::PairingKeyInvalidateResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::payring_key::PairingKeyInvalidateCmd::create(slot),
            session,
        )
        .await?;

        Ok(
            l3_io::receive_as::<l3::payring_key::PairingKeyInvalidateResp, _, _>(
                &mut self.transport,
                session,
            )
            .await?,
        )
    }

    pub async fn r_config_read_value<R: RegisterAddr>(
        &mut self,
        session: &mut EncSession,
        addr: &R,
    ) -> Result<l3::reversable_config::ConfigReadResp<R::Item>, Error> {
        l3_io::send(
            &mut self.transport,
            l3::reversable_config::ConfigReadCmd::create(addr),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session)
            .await?
            .try_into()?)
    }
    pub async fn r_config_write_value<R: RegisterAddr>(
        &mut self,
        session: &mut EncSession,
        addr: R,
        value: R::Item,
    ) -> Result<l3::reversable_config::ConfigWriteResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::reversable_config::ConfigWriteCmd::create(addr, value),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn r_config_read(
        &mut self,
        session: &mut EncSession,
    ) -> Result<common::config::Config, Error> {
        let whole_r_config = config_io::read_whole_i_or_r_config(
            &mut self.transport,
            session,
            common::config::ConfigType::Reversable,
        )
        .await?;
        Ok(whole_r_config)
    }

    pub async fn r_config_erase(
        &mut self,
        session: &mut EncSession,
    ) -> Result<l3::reversable_config::ConfigEraseResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::reversable_config::ConfigEraseCmd::create(),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn r_config_write(
        &mut self,
        session: &mut EncSession,
        config: &common::config::Config,
    ) -> Result<l3::reversable_config::ConfigWriteResp, Error> {
        let resp = config_io::write_whole_r_config(&mut self.transport, session, config).await?;
        Ok(resp)
    }

    pub async fn i_config_read_value<R: RegisterAddr>(
        &mut self,
        session: &mut EncSession,
        addr: &R,
    ) -> Result<l3::irreversable_config::ConfigReadResp<R::Item>, Error> {
        l3_io::send(
            &mut self.transport,
            l3::irreversable_config::ConfigReadCmd::create(addr),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session)
            .await?
            .try_into()?)
    }

    pub async fn i_config_read(
        &mut self,
        session: &mut EncSession,
    ) -> Result<common::config::Config, Error> {
        let whole_r_config = config_io::read_whole_i_or_r_config(
            &mut self.transport,
            session,
            common::config::ConfigType::Irreverasable,
        )
        .await?;
        Ok(whole_r_config)
    }

    pub async fn i_config_write_bit_index<R: RegisterAddr>(
        &mut self,
        session: &mut EncSession,
        addr: &R,
        bit_index: common::config::IConfigBitIndex,
    ) -> Result<l3::irreversable_config::ConfigWriteResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::irreversable_config::ConfigWriteCmd::create(addr, bit_index),
            session,
        )
        .await?;

        Ok(
            l3_io::receive_as::<l3::irreversable_config::ConfigWriteResp, _, _>(
                &mut self.transport,
                session,
            )
            .await?,
        )
    }

    pub async fn i_config_write(
        &mut self,
        session: &mut EncSession,
        config: &common::config::Config,
    ) -> Result<Option<l3::irreversable_config::ConfigWriteResp>, Error> {
        let resp = config_io::write_whole_i_config(&mut self.transport, session, config).await?;
        Ok(resp)
    }

    pub async fn r_mem_data_read(
        &mut self,
        session: &mut EncSession,
        slot: common::UserDataSlot,
    ) -> Result<l3::r_mem_data::RMemDataReadResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::r_mem_data::RMemDataReadCmd::create(slot),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session)
            .await?
            .try_into()?)
    }

    pub async fn r_mem_data_erase(
        &mut self,
        session: &mut EncSession,
        slot: common::UserDataSlot,
    ) -> Result<l3::r_mem_data::RMemDataEraseResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::r_mem_data::RMemDataEraseCmd::create(slot),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn r_mem_data_write(
        &mut self,
        session: &mut EncSession,
        slot: common::UserDataSlot,
        data: &[u8],
    ) -> Result<l3::r_mem_data::RMemDataWriteResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::r_mem_data::RMemDataWriteCmd::create(slot, data)?,
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn random_value(
        &mut self,
        session: &mut EncSession,
        n_bytes: u8,
    ) -> Result<l3::random::RandomValueGetResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::random::RandomValueGetCmd::create(n_bytes)?,
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn ecc_key_generate(
        &mut self,
        session: &mut EncSession,
        ecc_key_slot: common::ecc::EccKeySlot,
        curve: common::ecc::EccCurve,
    ) -> Result<l3::ecc_key::EccKeyGenerateResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::ecc_key::EccKeyGenerateCmd::create(ecc_key_slot, curve),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn ecc_key_store(
        &mut self,
        session: &mut EncSession,
        ecc_key_slot: common::ecc::EccKeySlot,
        curve: common::ecc::EccCurve,
        // TODO: add a feature that uses rust crypto traits
        //  - use ed25519-dalek-fiat or ed25519-dalek for ed25519 key verification
        //  - use p256 for p256 key verification
        secret_key: &[u8; l3::CMD_SECRET_KEY_LEN],
    ) -> Result<l3::ecc_key::EccKeyStoreResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::ecc_key::EccKeyStoreCmd::create(ecc_key_slot, curve, secret_key),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn ecc_key_read_pubkey(
        &mut self,
        session: &mut EncSession,
        ecc_key_slot: common::ecc::EccKeySlot,
    ) -> Result<l3::ecc_key::EccKeyReadResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::ecc_key::EccKeyReadCmd::create(ecc_key_slot),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session)
            .await?
            .try_into()?)
    }

    pub async fn ecc_key_erase(
        &mut self,
        session: &mut EncSession,
        ecc_key_slot: common::ecc::EccKeySlot,
    ) -> Result<l3::ecc_key::EccKeyEraseResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::ecc_key::EccKeyEraseCmd::create(ecc_key_slot),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn ecc_ecdsa_sign(
        &mut self,
        session: &mut EncSession,
        ecc_key_slot: common::ecc::EccKeySlot,
        message: &[u8],
    ) -> Result<l3::ecc_sign::EcdsaSignResp, Error> {
        let hash = sha2::Sha256::digest(message).into();
        l3_io::send(
            &mut self.transport,
            l3::ecc_sign::EcdsaSignCmd::create(ecc_key_slot, &hash),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn ecc_eddsa_sign(
        &mut self,
        session: &mut EncSession,
        ecc_key_slot: common::ecc::EccKeySlot,
        message: &[u8],
    ) -> Result<l3::ecc_sign::EddsaSignResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::ecc_sign::EddsaSignCmd::create(ecc_key_slot, message)?,
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn mcounter_init(
        &mut self,
        session: &mut EncSession,
        index: common::MCounterIndex,
        value: u32,
    ) -> Result<l3::mcounter::MCounterInitResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::mcounter::MCounterInitCmd::create(index, value),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn mcounter_update(
        &mut self,
        session: &mut EncSession,
        index: common::MCounterIndex,
    ) -> Result<l3::mcounter::MCounterUpdateResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::mcounter::MCounterUpdateCmd::create(index),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn mcounter_get(
        &mut self,
        session: &mut EncSession,
        index: common::MCounterIndex,
    ) -> Result<l3::mcounter::MCounterGetResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::mcounter::MCounterGetCmd::create(index),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn mac_and_destroy(
        &mut self,
        session: &mut EncSession,
        slot: &common::MacAndDestroySlot,
        data_in: &[u8; 32],
    ) -> Result<l3::mac_and_destroy::MacAndDestroyResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::mac_and_destroy::MacAndDestroyCmd::create(slot, data_in),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }

    pub async fn serial_code_get(
        &mut self,
        session: &mut EncSession,
    ) -> Result<l3::serial_code::GetSerialCodeResp, Error> {
        l3_io::send(
            &mut self.transport,
            l3::serial_code::GetSerialCodeCmd::create(),
            session,
        )
        .await?;

        Ok(l3_io::receive(&mut self.transport, session).await?.into())
    }
}
