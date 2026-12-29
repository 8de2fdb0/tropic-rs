use super::{dual, transport::TropicTransport};
use crate::{
    cert_store::{CertDecoder, Error as _},
    l2::{
        self, Error, ReceiveResponseL2, Response, Status,
        cert_store::{
            self, CERT_STORE_RSP_LEN, CERT_STORE_VERSION, CertStore, HEADER_OFFSET,
            NUM_CERTIFICATES,
        },
        enc_session::{EncryptedCmdResp, MAX_LOOPS},
        info,
    },
};

#[dual(AFIT)]
async fn receive<T: TropicTransport, const N: usize>(
    transport: &mut T,
) -> Result<Response<N>, Error> {
    transport.read().await?.try_into()
}

/// Sends a request and converts the response to it.
#[dual(AFIT)]
pub(crate) async fn request<R, T, const N: usize>(transport: &mut T, req: &[u8]) -> Result<R, Error>
where
    R: ReceiveResponseL2<N>,
    <R as TryFrom<Response<N>>>::Error: Into<Error>,
    T: TropicTransport,
{
    let resp: Response<N> = transport.request(req).await?.try_into()?;
    R::try_from(resp).map_err(Into::into)
}

/// Collects all chunks of an encrypted L3 response.
#[dual(AFIT)]
pub(crate) async fn receive_encrypted<T: TropicTransport, const N: usize>(
    transport: &mut T,
    buff: &mut [u8; N],
) -> Result<(), Error> {
    let mut offset: usize = 0;
    let mut seek: usize = 0;

    let mut loops: usize = 0;
    loop {
        loops += 1;
        if loops > MAX_LOOPS {
            return Err(Error::RespMaxLoops);
        }

        let resp: EncryptedCmdResp = receive(transport).await?.into();

        if buff.len() < offset + resp.len as usize {
            // make sure buff is large enough
            return Err(Error::EncCmdRespSize(
                buff.len(),
                offset + resp.len as usize,
            ));
        }
        match resp.status {
            Status::ResultCont => {
                seek += resp.len as usize;
                buff[offset..seek].copy_from_slice(&resp.data[..resp.len as usize]);
                offset += resp.len as usize;
            }
            Status::ResultOk => {
                seek += resp.len as usize;
                buff[offset..seek].copy_from_slice(&resp.data[..resp.len as usize]);
                return Ok(());
            }
            _ => return Err(Error::RespErr(resp.status)),
        }
    }
}

#[dual(AFIT)]
pub(crate) async fn request_cert_store<'a, T: TropicTransport, C: CertDecoder>(
    transport: &mut T,
    certificate_buffer: &'a mut [u8],
) -> Result<CertStore<C::Cert<'a>>, l2::Error> {
    // 1. Parse the header from the first packet (p0).
    let req = info::GetInfoReq::create(
        info::GetInfoObjectId::X509Certificate,
        info::BlocIndex::CertStore(0),
    )?;

    let l2_resp: l2::Response<{ CERT_STORE_RSP_LEN }> =
        transport.request(&req).await?.try_into()?;

    let l2_get_info_resp: info::GetInfoResp<{ CERT_STORE_RSP_LEN }> = l2_resp.into();
    let p0 = l2_get_info_resp.object;

    let version = p0[0];
    let num_certs = p0[1] as usize;

    if version != CERT_STORE_VERSION {
        return Err(l2::Error::CertStore(cert_store::Error::StoreVersion));
    }

    if num_certs != NUM_CERTIFICATES {
        return Err(l2::Error::CertStore(cert_store::Error::NumCerts));
    }

    // Read the lengths of the certificates from p0.
    let mut cert_lengths = [0_u16; NUM_CERTIFICATES];
    for i in 0..NUM_CERTIFICATES {
        let len_bytes = &p0[HEADER_OFFSET + i * 2..HEADER_OFFSET + i * 2 + 2];
        cert_lengths[i] = u16::from_be_bytes([len_bytes[0], len_bytes[1]]);
    }

    // Version (1) + Num_Certs (1) + ( Num_Certs * Cert_Size(2))
    let header_end_offset = HEADER_OFFSET + num_certs * 2;

    // 2. Collect all packets into a fixed-size array on the stack.
    let total_data_size =
        cert_lengths.iter().take(num_certs).sum::<u16>() as usize + header_end_offset;
    let total_packets_needed =
        (total_data_size + CERT_STORE_RSP_LEN - 1).div_ceil(CERT_STORE_RSP_LEN);

    if certificate_buffer.len() < total_data_size {
        return Err(l2::Error::CertStore(cert_store::Error::BufferTooSmall));
    }
    certificate_buffer[..CERT_STORE_RSP_LEN].copy_from_slice(&p0);

    // Request and copy remaining packets.
    for i in 1..total_packets_needed {
        let req = info::GetInfoReq::create(
            info::GetInfoObjectId::X509Certificate,
            info::BlocIndex::CertStore(i as u8),
        )?;

        let l2_resp: l2::Response<{ CERT_STORE_RSP_LEN }> = transport
            .request(&req)
            .await
            .map_err(|e| l2::Error::CertStore(cert_store::Error::Transport(e)))?
            .try_into()?;

        let l2_get_info_resp: info::GetInfoResp<{ CERT_STORE_RSP_LEN }> = l2_resp.into();

        let offset = i * CERT_STORE_RSP_LEN;
        certificate_buffer[offset..offset + CERT_STORE_RSP_LEN]
            .clone_from_slice(&l2_get_info_resp.object);
    }

    // Create a single, contiguous slice from the buffer.
    let full_data_slice = &certificate_buffer[..total_data_size];

    // Move a cursor over the slice.
    let mut current_offset = header_end_offset;

    // 3. Loop through and parse each certificate.
    let mut certificates: [Option<C::Cert<'a>>; NUM_CERTIFICATES] =
        [const { None }; NUM_CERTIFICATES];

    for i in 0..NUM_CERTIFICATES {
        let cert_len = cert_lengths[i] as usize;
        let end_offset = current_offset + cert_len;

        // Check bounds.
        if end_offset > full_data_slice.len() {
            return Err(l2::Error::CertStore(cert_store::Error::NotEnoughData));
        }

        // Get the slice for the current certificate.
        let cert_data = &full_data_slice[current_offset..end_offset];

        // Parse and store in certificates array
        certificates[i] = Some(
            C::from_der_and_kind(cert_data, i.into())
                .map_err(|e| l2::Error::CertStore(cert_store::Error::CertDecoder(e.kind())))?,
        );

        current_offset = end_offset;
    }

    Ok(CertStore {
        version,
        num_certs: num_certs as u8,
        cert_lengths,
        total_packets_needed,
        certificates,
    })
}
