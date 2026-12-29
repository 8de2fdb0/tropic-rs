//! Tests of the session API against a chip which does the real handshake and encryption.

extern crate alloc;

use alloc::vec::Vec;

use super::*;
use crate::{
    Tropic01, crc16,
    l1::{self, ChipStatus},
    l2::Status as L2Status,
    l3::{self, Status},
    mocks::MockDecoder,
    transport::{self, TropicTransport},
};

const PING_CMD_ID: u8 = 0x01;

#[derive(Default)]
struct Chip {
    session: Option<EncSession>,
    /// L2 status and data of the pending responses
    responses: Vec<(L2Status, Vec<u8>)>,
    /// Result of the next L3 command
    next_result: Option<Status>,
    /// Number of reads until one fails
    fail_read: Option<usize>,
    handshakes: usize,
    aborts: usize,
}

fn secret(id: u8) -> StaticSecret {
    StaticSecret::from([id; 32])
}

fn host_secret() -> StaticSecret {
    secret(1)
}

fn chip_pubkey() -> PublicKey {
    (&secret(2)).into()
}

impl Chip {
    fn handshake(&mut self, eh_pubkey: [u8; 32], slot: u8) {
        assert_eq!(slot, 0);
        self.handshakes += 1;

        let (st, et) = (secret(2), secret(2 + self.handshakes as u8));
        let (sh_pubkey, eh_pubkey) = ((&host_secret()).into(), eh_pubkey.into());
        let et_pubkey = PublicKey::from(&et);
        let h = generate_hash(
            &sh_pubkey,
            PairingKeySlot::Index0,
            &chip_pubkey(),
            &eh_pubkey,
            &et_pubkey,
        );

        let mut ck = PROTOCOL_NAME;
        for shared in [et.diffie_hellman(&eh_pubkey), et.diffie_hellman(&sh_pubkey)] {
            ck = tropic_hkdf(&ck, shared.as_bytes()).unwrap().0;
        }
        let shared = st.diffie_hellman(&eh_pubkey);
        let (ck, k_auth) = tropic_hkdf(&ck, shared.as_bytes()).unwrap();
        let (k_cmd, k_res) = tropic_hkdf(&ck, &[]).unwrap();

        let tag = Aes256Gcm::new(&k_auth.into())
            .encrypt_in_place_detached(&[0; 12].into(), &h, &mut [])
            .unwrap();
        self.responses.push((
            L2Status::RequestOk,
            [&et_pubkey.as_bytes()[..], &tag[..]].concat(),
        ));

        // the chip sends what the host receives
        self.session = Some(EncSession {
            nonce_cmd: TropicNonce::default(),
            nonce_res: TropicNonce::default(),
            k_auth,
            k_cmd: k_res,
            k_res: k_cmd,
            handshake_hash: h,
        });
    }

    fn command(&mut self, frame: &[u8]) {
        self.responses.push((L2Status::RequestOk, Vec::new()));

        let (cmd, tag) = frame[2..].split_at(frame.len() - 2 - TAG_LEN);
        let mut cmd = cmd.to_vec();
        let session = self.session.as_mut().expect("no session");
        if session
            .decrypt_response(&mut cmd, tag.try_into().unwrap())
            .is_err()
        {
            self.responses.push((L2Status::TagErr, Vec::new()));
            return;
        }

        let mut res = Vec::new();
        if let Some(status) = self.next_result.take() {
            res.push(status as u8);
        } else {
            assert_eq!(cmd[0], PING_CMD_ID);
            res.push(Status::Ok as u8);
            res.extend_from_slice(&cmd[1..]);
        }
        let len = (res.len() as u16).to_le_bytes();
        let tag = session.encrypt_request(&mut res).unwrap();
        self.responses
            .push((L2Status::ResultOk, [&len[..], &res, &tag].concat()));
    }
}

impl TropicTransport for &mut Chip {
    fn transfer_in_place(&mut self, _buf: &mut [u8]) -> Result<(), transport::Error> {
        unimplemented!()
    }

    fn write(&mut self, req: &[u8]) -> Result<(), transport::Error> {
        self.responses.clear();
        let data = &req[2..req.len() - 2];
        match req[0] {
            0x02 => self.handshake(data[..32].try_into().unwrap(), data[32]),
            0x04 => self.command(data),
            0x08 => {
                self.aborts += 1;
                self.session = None;
                self.responses.push((L2Status::RequestOk, Vec::new()));
            }
            id => panic!("unexpected request {id}"),
        }
        Ok(())
    }

    fn read<const N: usize>(&mut self) -> Result<l1::Response<N>, transport::Error> {
        self.fail_read = match self.fail_read {
            Some(0) => {
                self.fail_read = None;
                return Err(transport::Error::ChipBusy);
            }
            reads => reads.map(|n| n - 1),
        };
        let (status, resp) = self.responses.remove(0);
        let (status, len) = (status as u8, resp.len() as u8);
        let mut data = [0; N];
        data[..resp.len()].copy_from_slice(&resp);
        Ok(l1::Response {
            chip_status: ChipStatus::from_values(true, false, false),
            status,
            len,
            data,
            crc: crc16::crc16(&resp, Some(&[status, len])).to_be_bytes(),
        })
    }
}

fn invalid() -> crate::Error {
    l3::Error::Session(Error::Invalid).into()
}

macro_rules! start {
    ($tropic:expr) => {
        $tropic.start_session(
            rand::rng(),
            &host_secret(),
            PairingKeySlot::Index0,
            &chip_pubkey(),
        )
    };
}

#[test]
fn start_use_and_abort() {
    let mut chip = Chip::default();
    let mut tropic = Tropic01::<_, MockDecoder>::new(&mut chip);

    let mut session = start!(tropic).expect("failed to start");
    for msg in [&b"first"[..], b"", b"third"] {
        assert_eq!(session.ping(msg).expect("ping failed").msg(), msg);
    }
    session.abort().expect("failed to abort");

    assert_eq!((chip.handshakes, chip.aborts), (1, 1));
}

#[test]
fn new_session_after_scope() {
    let mut chip = Chip::default();
    let mut tropic = Tropic01::<_, MockDecoder>::new(&mut chip);
    {
        let mut session = start!(tropic).expect("failed to start");
        session.ping(b"a").expect("ping failed");
    }
    let mut session = start!(tropic).expect("failed to start again");
    session.ping(b"b").expect("ping failed");

    assert_eq!((chip.handshakes, chip.aborts), (2, 0));
}

#[test]
fn wrong_chip_key() {
    let mut chip = Chip::default();
    let mut tropic = Tropic01::<_, MockDecoder>::new(&mut chip);
    let wrong_key = (&secret(9)).into();
    let res = tropic.start_session(
        rand::rng(),
        &host_secret(),
        PairingKeySlot::Index0,
        &wrong_key,
    );
    assert!(matches!(
        res.err(),
        Some(crate::Error::L3(l3::Error::Session(Error::AesAead(_))))
    ));
    // the driver is free again
    assert!(start!(tropic).is_ok());
}

#[test]
fn chip_and_argument_errors_keep_session() {
    let mut chip = Chip {
        next_result: Some(Status::HardwareFail),
        ..Default::default()
    };
    let mut tropic = Tropic01::<_, MockDecoder>::new(&mut chip);
    let mut session = start!(tropic).expect("failed to start");

    assert_eq!(
        session.random_value(4).err(),
        Some(l3::Error::RespErr(Status::HardwareFail).into())
    );
    assert!(session.is_valid());
    assert_eq!(
        session.ping(&[0; 4097]).err(),
        Some(l3::Error::MaxPingMsgSize.into())
    );
    assert!(session.is_valid());
    assert_eq!(session.ping(b"ok").expect("ping failed").msg(), b"ok");
}

#[test]
fn transport_error_breaks_session() {
    // reads of the handshake and the acknowledged ping command succeed
    let mut chip = Chip {
        fail_read: Some(2),
        ..Default::default()
    };
    let mut tropic = Tropic01::<_, MockDecoder>::new(&mut chip);
    let mut session = start!(tropic).expect("failed to start");

    assert!(session.ping(b"lost").is_err());
    assert!(!session.is_valid());
    assert_eq!(session.ping(b"x").err(), Some(invalid()));
    drop(session);

    let mut session = start!(tropic).expect("failed to start again");
    assert_eq!(session.ping(b"new").expect("ping failed").msg(), b"new");
}

#[cfg(feature = "async")]
mod asynch {
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    use super::*;
    use crate::asynch;

    /// Chip which is pending once in every read.
    struct AsyncChip<'a>(&'a mut Chip);

    impl asynch::TropicTransport for AsyncChip<'_> {
        async fn transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), transport::Error> {
            self.0.transfer_in_place(buf)
        }

        async fn write(&mut self, req: &[u8]) -> Result<(), transport::Error> {
            self.0.write(req)
        }

        async fn read<const N: usize>(&mut self) -> Result<l1::Response<N>, transport::Error> {
            let mut done = false;
            core::future::poll_fn(|_| {
                if core::mem::replace(&mut done, true) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            self.0.read()
        }
    }

    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut fut = pin!(fut);
        loop {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                return out;
            }
        }
    }

    #[test]
    fn cancelled_command_breaks_session() {
        let mut chip = Chip::default();
        let mut tropic = asynch::Tropic01::<_, MockDecoder>::new(AsyncChip(&mut chip));
        block_on(async {
            let mut session = start!(tropic).await.expect("failed to start");
            let resp = session.ping(b"async").await.expect("ping failed");
            assert_eq!(resp.msg(), b"async");

            {
                let mut fut = pin!(session.ping(b"cancelled"));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(fut.as_mut().poll(&mut cx).is_pending());
            }
            assert!(!session.is_valid());
            assert_eq!(session.ping(b"x").await.err(), Some(invalid()));
            drop(session);

            let mut session = start!(tropic).await.expect("failed to start again");
            let resp = session.ping(b"new").await.expect("ping failed");
            assert_eq!(resp.msg(), b"new");
            session.abort().await.expect("failed to abort");
        });
        assert_eq!((chip.handshakes, chip.aborts), (2, 1));
    }
}
