//! The requests AuthKit makes of the daemon, and their answers.

use crate::Adi;

/// The identity of no account in particular, as a sign-in uses.
const NO_ACCOUNT: i64 = -2;

const IS_PROVISIONED: u32 = 0xb0ed_a7af;
const START: u32 = 0x716b_d86c;
const FINISH: u32 = 0x0b2b_3196;
const CANCEL: u32 = 0x55a6_37c0;
const ONE_TIME_PASSWORD: u32 = 0xcfe0_b46a;
const SYNCHRONIZE: u32 = 0xa549_51ec;
const ERASE: u32 = 0x7715_488c;
const GET_ROUTING: u32 = 0x85fe_63b0;
const SET_ROUTING: u32 = 0x632b_8d6e;

/// ADI's answer for a machine Apple hasn't provisioned.
pub const NOT_PROVISIONED: i32 = -45061;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// ADI's own status.
    Status(i32),
    /// The daemon or the interpreter failed.
    Engine(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Status(NOT_PROVISIONED) => write!(f, "this identity isn't provisioned ({NOT_PROVISIONED})"),
            Error::Status(n) => write!(f, "ADI answered {n}"),
            Error::Engine(e) => write!(f, "{e}"),
        }
    }
}

fn with_length(out: &mut Vec<u8>, data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    out.extend(data);
}

struct Reader(Vec<u8>, usize);

impl Reader {
    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        let end = self.1.checked_add(n).filter(|&e| e <= self.0.len());
        let end = end.ok_or_else(|| Error::Engine("the ADI daemon's answer is cut short".into()))?;
        let part = &self.0[self.1..end];
        self.1 = end;
        Ok(part)
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn data(&mut self) -> Result<Vec<u8>, Error> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
}

/// What a sign-in's headers are made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passwords {
    /// `X-Apple-I-MD-M`, before Base64.
    pub machine: Vec<u8>,
    /// `X-Apple-I-MD`, before Base64.
    pub one_time: Vec<u8>,
}

impl Adi {
    fn call(&mut self, code: u32, body: &[u8]) -> Result<Reader, Error> {
        let mut q = Vec::with_capacity(12 + body.len());
        for v in [1, code, 1] {
            q.extend(v.to_be_bytes());
        }
        q.extend(body);
        let mut r = Reader(self.request(&q).map_err(Error::Engine)?, 0);
        match r.u32()? as i32 {
            0 => Ok(r),
            n => Err(Error::Status(n)),
        }
    }

    pub fn is_provisioned(&mut self) -> Result<bool, Error> {
        match self.call(IS_PROVISIONED, &NO_ACCOUNT.to_be_bytes()) {
            Ok(_) => Ok(true),
            Err(Error::Status(NOT_PROVISIONED)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// From Apple's `spim`: the `cpim` to answer with, and the session to finish.
    pub fn start_provisioning(&mut self, spim: &[u8]) -> Result<(Vec<u8>, u32), Error> {
        let mut body = NO_ACCOUNT.to_be_bytes().to_vec();
        with_length(&mut body, spim);
        let mut r = self.call(START, &body)?;
        Ok((r.data()?, r.u32()?))
    }

    pub fn finish_provisioning(&mut self, session: u32, ptm: &[u8], tk: &[u8]) -> Result<(), Error> {
        let mut body = session.to_be_bytes().to_vec();
        with_length(&mut body, ptm);
        with_length(&mut body, tk);
        self.call(FINISH, &body).map(|_| ())
    }

    pub fn cancel_provisioning(&mut self, session: u32) -> Result<(), Error> {
        self.call(CANCEL, &session.to_be_bytes()).map(|_| ())
    }

    pub fn passwords(&mut self) -> Result<Passwords, Error> {
        let mut r = self.call(ONE_TIME_PASSWORD, &NO_ACCOUNT.to_be_bytes())?;
        Ok(Passwords { machine: r.data()?, one_time: r.data()? })
    }

    /// Applies what Apple sends as `X-Apple-I-MD-DATA` (hsc 434) when this
    /// machine has to be brought back in step; new passwords are asked for next.
    pub fn synchronize(&mut self, sim: &[u8]) -> Result<(), Error> {
        let mut body = NO_ACCOUNT.to_be_bytes().to_vec();
        with_length(&mut body, sim);
        self.call(SYNCHRONIZE, &body).map(|_| ())
    }

    /// Forgets the identity: it has to be provisioned again.
    pub fn erase(&mut self) -> Result<(), Error> {
        self.call(ERASE, &NO_ACCOUNT.to_be_bytes()).map(|_| ())
    }

    /// `X-Apple-I-MD-RINFO`.
    pub fn routing(&mut self) -> Result<u64, Error> {
        self.call(GET_ROUTING, &NO_ACCOUNT.to_be_bytes())?.u64()
    }

    pub fn set_routing(&mut self, routing: u64) -> Result<(), Error> {
        let mut body = NO_ACCOUNT.to_be_bytes().to_vec();
        body.extend(routing.to_be_bytes());
        self.call(SET_ROUTING, &body).map(|_| ())
    }
}
