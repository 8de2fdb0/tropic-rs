use super::{dual, l3 as l3_io, transport::TropicTransport};
use crate::{
    common::config::{
        Config, ConfigType, RegisterAddr, RegisterValue, application, application_uap, bootloader,
    },
    l3,
};

#[dual(AFIT)]
async fn read_config_register<T: TropicTransport, R: RegisterAddr>(
    transport: &mut T,

    session: &mut impl l3::Session,
    addr: R,
    config_type: &ConfigType,
) -> Result<R::Item, l3::Error> {
    if *config_type == ConfigType::Reversable {
        l3_io::send(
            transport,
            l3::reversable_config::ConfigReadCmd::create(&addr),
            session,
        )
        .await?;
        let resp: l3::reversable_config::ConfigReadResp<R::Item> =
            l3_io::receive(transport, session).await?.try_into()?;

        Ok(resp.value)
    } else {
        l3_io::send(
            transport,
            l3::irreversable_config::ConfigReadCmd::create(&addr),
            session,
        )
        .await?;
        let resp: l3::irreversable_config::ConfigReadResp<R::Item> =
            l3_io::receive(transport, session).await?.try_into()?;
        Ok(resp.value)
    }
}

#[dual(AFIT)]
pub(crate) async fn read_whole_i_or_r_config<T: TropicTransport>(
    transport: &mut T,
    session: &mut impl l3::Session,
    config_type: ConfigType,
) -> Result<Config, l3::Error> {
    let start_up =
        read_config_register(transport, session, bootloader::StartUpRegAddr, &config_type).await?;

    let sensor =
        read_config_register(transport, session, bootloader::SensorRegAddr, &config_type).await?;
    let debug =
        read_config_register(transport, session, bootloader::DebugRegAddr, &config_type).await?;

    let gpo =
        read_config_register(transport, session, application::GpoRegAddr, &config_type).await?;
    let sleep_mode = read_config_register(
        transport,
        session,
        application::SleepModeRegAddr,
        &config_type,
    )
    .await?;

    let pairing_key_write = read_config_register(
        transport,
        session,
        application_uap::PairingKeyWriteRegAddr,
        &config_type,
    )
    .await?;
    let pairing_key_read = read_config_register(
        transport,
        session,
        application_uap::PairingKeyReadRegAddr,
        &config_type,
    )
    .await?;
    let pairing_key_invalidate = read_config_register(
        transport,
        session,
        application_uap::PairingKeyInvalidateRegAddr,
        &config_type,
    )
    .await?;
    let r_config_write_erase = read_config_register(
        transport,
        session,
        application_uap::RConfigWriteEraseRegAddr,
        &config_type,
    )
    .await?;
    let r_config_read = read_config_register(
        transport,
        session,
        application_uap::RConfigReadRegAddr,
        &config_type,
    )
    .await?;
    let i_config_write = read_config_register(
        transport,
        session,
        application_uap::IConfigWriteRegAddr,
        &config_type,
    )
    .await?;
    let i_config_read = read_config_register(
        transport,
        session,
        application_uap::IConfigReadRegAddr,
        &config_type,
    )
    .await?;
    let ping = read_config_register(
        transport,
        session,
        application_uap::PingRegAddr,
        &config_type,
    )
    .await?;
    let r_mem_data_write = read_config_register(
        transport,
        session,
        application_uap::RMemDataWriteRegAddr,
        &config_type,
    )
    .await?;
    let r_mem_data_read = read_config_register(
        transport,
        session,
        application_uap::RMemDataReadRegAddr,
        &config_type,
    )
    .await?;
    let r_mem_data_erase = read_config_register(
        transport,
        session,
        application_uap::RMemDataEraseRegAddr,
        &config_type,
    )
    .await?;
    let random_value_get = read_config_register(
        transport,
        session,
        application_uap::RandomValueGetRegAddr,
        &config_type,
    )
    .await?;
    let ecc_key_generate = read_config_register(
        transport,
        session,
        application_uap::EccKeyGenerateRegAddr,
        &config_type,
    )
    .await?;

    let ecc_key_store = read_config_register(
        transport,
        session,
        application_uap::EccKeyStoreRegAddr,
        &config_type,
    )
    .await?;

    let ecc_key_read = read_config_register(
        transport,
        session,
        application_uap::EccKeyReadRegAddr,
        &config_type,
    )
    .await?;

    let ecc_key_erase = read_config_register(
        transport,
        session,
        application_uap::EccKeyEraseRegAddr,
        &config_type,
    )
    .await?;

    let ecdsa_sign = read_config_register(
        transport,
        session,
        application_uap::EcdsaSignRegAddr,
        &config_type,
    )
    .await?;

    let eddsa_sign = read_config_register(
        transport,
        session,
        application_uap::EddsaSignRegAddr,
        &config_type,
    )
    .await?;

    let mcounter_init = read_config_register(
        transport,
        session,
        application_uap::McounterInitRegAddr,
        &config_type,
    )
    .await?;

    let mcounter_get = read_config_register(
        transport,
        session,
        application_uap::McounterGetRegAddr,
        &config_type,
    )
    .await?;

    let mcounter_update = read_config_register(
        transport,
        session,
        application_uap::McounterUpdateRegAddr,
        &config_type,
    )
    .await?;
    let mac_and_destroy = read_config_register(
        transport,
        session,
        application_uap::MacAndDestroyRegAddr,
        &config_type,
    )
    .await?;

    Ok(Config {
        bootloader: bootloader::Bootloader {
            start_up,
            sensor,
            debug,
        },
        application: application::Application { gpo, sleep_mode },
        application_uap: application_uap::ApplicationUap {
            pairing_key_write,
            pairing_key_read,
            pairing_key_invalidate,
            r_config_write_erase,
            r_config_read,
            i_config_write,
            i_config_read,
            ping,
            r_mem_data_write,
            r_mem_data_read,
            r_mem_data_erase,
            random_value_get,
            ecc_key_generate,
            ecc_key_store,
            ecc_key_read,
            ecc_key_erase,
            ecdsa_sign,
            eddsa_sign,
            mcounter_init,
            mcounter_get,
            mcounter_update,
            mac_and_destroy,
        },
    })
}

#[dual(AFIT)]
async fn write_r_config_register<T: TropicTransport, R: RegisterAddr>(
    transport: &mut T,
    session: &mut impl l3::Session,
    addr: R,
    value: R::Item,
) -> Result<l3::reversable_config::ConfigWriteResp, l3::Error> {
    l3_io::send(
        transport,
        l3::reversable_config::ConfigWriteCmd::create(addr, value),
        session,
    )
    .await?;

    l3_io::receive_as::<l3::reversable_config::ConfigWriteResp, _, _>(transport, session).await
}

#[dual(AFIT)]
pub(crate) async fn write_whole_r_config<T: TropicTransport>(
    transport: &mut T,
    session: &mut impl l3::Session,
    config: &Config,
) -> Result<l3::reversable_config::ConfigWriteResp, l3::Error> {
    let _ = write_r_config_register(
        transport,
        session,
        bootloader::StartUpRegAddr,
        config.bootloader.start_up,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        bootloader::SensorRegAddr,
        config.bootloader.sensor,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        bootloader::DebugRegAddr,
        config.bootloader.debug,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application::GpoRegAddr,
        config.application.gpo,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application::SleepModeRegAddr,
        config.application.sleep_mode,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::PairingKeyWriteRegAddr,
        config.application_uap.pairing_key_write,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::PairingKeyReadRegAddr,
        config.application_uap.pairing_key_read,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::PairingKeyInvalidateRegAddr,
        config.application_uap.pairing_key_invalidate,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::RConfigWriteEraseRegAddr,
        config.application_uap.r_config_write_erase,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::RConfigReadRegAddr,
        config.application_uap.r_config_read,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::IConfigWriteRegAddr,
        config.application_uap.i_config_write,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::IConfigReadRegAddr,
        config.application_uap.i_config_read,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::PingRegAddr,
        config.application_uap.ping,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::RMemDataWriteRegAddr,
        config.application_uap.r_mem_data_write,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::RMemDataReadRegAddr,
        config.application_uap.r_mem_data_read,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::RMemDataEraseRegAddr,
        config.application_uap.r_mem_data_erase,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::RandomValueGetRegAddr,
        config.application_uap.random_value_get,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::EccKeyGenerateRegAddr,
        config.application_uap.ecc_key_generate,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::EccKeyStoreRegAddr,
        config.application_uap.ecc_key_store,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::EccKeyReadRegAddr,
        config.application_uap.ecc_key_read,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::EccKeyEraseRegAddr,
        config.application_uap.ecc_key_erase,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::EcdsaSignRegAddr,
        config.application_uap.ecdsa_sign,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::EddsaSignRegAddr,
        config.application_uap.eddsa_sign,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::McounterInitRegAddr,
        config.application_uap.mcounter_init,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::McounterGetRegAddr,
        config.application_uap.mcounter_get,
    )
    .await?;
    let _ = write_r_config_register(
        transport,
        session,
        application_uap::McounterUpdateRegAddr,
        config.application_uap.mcounter_update,
    )
    .await?;
    let last_resp = write_r_config_register(
        transport,
        session,
        application_uap::MacAndDestroyRegAddr,
        config.application_uap.mac_and_destroy,
    )
    .await?;

    Ok(last_resp)
}

#[dual(AFIT)]
async fn write_i_config_register<T: TropicTransport, R: RegisterAddr>(
    transport: &mut T,
    session: &mut impl l3::Session,
    addr: R,
    value: R::Item,
) -> Result<Option<l3::irreversable_config::ConfigWriteResp>, l3::Error> {
    let value_u32 = value.to_u32();
    let mut last_resp = None;

    // Check that value is either 0 or 1 for each bit
    for bit_index in 0_u8..32 {
        let bit_value = ((value_u32 >> bit_index) & 0x01) as u8;
        // if bit is 0 write it (all i_config bits are 1 by default)
        if bit_value == 0 {
            l3_io::send(
                transport,
                l3::irreversable_config::ConfigWriteCmd::create(
                    &addr,
                    bit_index.try_into().map_err(l3::Error::Config)?,
                ),
                session,
            )
            .await?;

            last_resp = Some(
                l3_io::receive_as::<l3::irreversable_config::ConfigWriteResp, _, _>(
                    transport, session,
                )
                .await?,
            );
        }
    }
    Ok(last_resp)
}

#[dual(AFIT)]
pub(crate) async fn write_whole_i_config<T: TropicTransport>(
    transport: &mut T,
    session: &mut impl l3::Session,
    config: &Config,
) -> Result<Option<l3::irreversable_config::ConfigWriteResp>, l3::Error> {
    let _ = write_i_config_register(
        transport,
        session,
        bootloader::StartUpRegAddr,
        config.bootloader.start_up,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        bootloader::SensorRegAddr,
        config.bootloader.sensor,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        bootloader::DebugRegAddr,
        config.bootloader.debug,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application::GpoRegAddr,
        config.application.gpo,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application::SleepModeRegAddr,
        config.application.sleep_mode,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::PairingKeyWriteRegAddr,
        config.application_uap.pairing_key_write,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::PairingKeyReadRegAddr,
        config.application_uap.pairing_key_read,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::PairingKeyInvalidateRegAddr,
        config.application_uap.pairing_key_invalidate,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::RConfigWriteEraseRegAddr,
        config.application_uap.r_config_write_erase,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::RConfigReadRegAddr,
        config.application_uap.r_config_read,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::IConfigWriteRegAddr,
        config.application_uap.i_config_write,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::IConfigReadRegAddr,
        config.application_uap.i_config_read,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::PingRegAddr,
        config.application_uap.ping,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::RMemDataWriteRegAddr,
        config.application_uap.r_mem_data_write,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::RMemDataReadRegAddr,
        config.application_uap.r_mem_data_read,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::RMemDataEraseRegAddr,
        config.application_uap.r_mem_data_erase,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::RandomValueGetRegAddr,
        config.application_uap.random_value_get,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::EccKeyGenerateRegAddr,
        config.application_uap.ecc_key_generate,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::EccKeyStoreRegAddr,
        config.application_uap.ecc_key_store,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::EccKeyReadRegAddr,
        config.application_uap.ecc_key_read,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::EccKeyEraseRegAddr,
        config.application_uap.ecc_key_erase,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::EcdsaSignRegAddr,
        config.application_uap.ecdsa_sign,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::EddsaSignRegAddr,
        config.application_uap.eddsa_sign,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::McounterInitRegAddr,
        config.application_uap.mcounter_init,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::McounterGetRegAddr,
        config.application_uap.mcounter_get,
    )
    .await?;
    let _ = write_i_config_register(
        transport,
        session,
        application_uap::McounterUpdateRegAddr,
        config.application_uap.mcounter_update,
    )
    .await?;
    let last_resp = write_i_config_register(
        transport,
        session,
        application_uap::MacAndDestroyRegAddr,
        config.application_uap.mac_and_destroy,
    )
    .await?;

    Ok(last_resp)
}
