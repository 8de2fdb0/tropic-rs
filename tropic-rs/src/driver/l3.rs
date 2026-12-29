use super::{dual, l2 as l2_io, transport::TropicTransport};
use crate::{
    l1, l2,
    l3::{
        Error, FRAME_MAX_LEN, PlaintextCmd, ReceiveResponseL3, Request, Response, Session,
        decode_response,
    },
};

#[dual(AFIT)]
pub(crate) async fn receive<T: TropicTransport, const N: usize>(
    transport: &mut T,
    session: &mut impl Session,
) -> Result<Response<N>, Error> {
    if N > FRAME_MAX_LEN {
        return Err(Error::MaxFrameSize);
    }

    let mut buf = [0_u8; FRAME_MAX_LEN];
    l2_io::receive_encrypted(transport, &mut buf).await?;
    decode_response(&buf, session)
}

/// Receives a response and converts it.
#[dual(AFIT)]
pub(crate) async fn receive_as<R, T, const N: usize>(
    transport: &mut T,
    session: &mut impl Session,
) -> Result<R, Error>
where
    R: ReceiveResponseL3<N>,
    <R as TryFrom<Response<N>>>::Error: Into<Error>,
    T: TropicTransport,
{
    receive(transport, session)
        .await?
        .try_into()
        .map_err(Into::into)
}

#[dual(AFIT)]
pub async fn send<T: TropicTransport, const N: usize, P: PlaintextCmd<N>>(
    transport: &mut T,
    plaintext_cmd: P,
    session: &mut impl Session,
) -> Result<(), Error> {
    // The unchunked command must not be alive while waiting, it would be stored in the future.
    let enc_cmd_chunks = {
        let enc_cmd = Request::<N>::create(plaintext_cmd, session)?;
        l2::enc_session::EncryptedCmdReq::create(&enc_cmd)?
    };

    for i in 0..enc_cmd_chunks.count {
        let is_last_chunk = i == enc_cmd_chunks.count - 1;

        let req = if is_last_chunk {
            &enc_cmd_chunks.chunks[i][..enc_cmd_chunks.last_len]
        } else {
            &enc_cmd_chunks.chunks[i]
        };

        // verify l2 resp status
        let resp: l2::Response<{ l1::LEN_MAX }> = transport
            .request(req)
            .await
            .map_err(|err| Error::L2(l2::Error::Transport(err)))?
            .try_into()?;

        if is_last_chunk {
            if resp.status != l2::Status::RequestOk {
                return Err(Error::L2(l2::Error::RespErr(resp.status)));
            }
        } else if resp.status != l2::Status::RequestCont {
            return Err(Error::L2(l2::Error::RespErr(resp.status)));
        }
    }
    Ok(())
}
