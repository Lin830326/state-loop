//! Binary framing between engine and sandbox worker: 1-byte kind, 8-byte number, 4-byte length, then payload.

use std::io::{self, Read, Write};

const MAX_BODY: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Kind {
    /// Worker is ready; `number` carries retained memory in bytes from the previous job.
    Ready = b'R',
    /// Job request or return value; `number` is the job sequence number.
    Returned = b'=',
    /// First line is the refusal reason; remaining lines are the message.
    Refused = b'!',
    TooLong = b'>',
}

pub struct Frame {
    pub kind: Kind,
    pub number: u64,
    pub body: Vec<u8>,
}

impl Frame {
    pub fn write(&self, output: &mut impl Write) -> io::Result<()> {
        let length = u32::try_from(self.body.len()).map_err(io::Error::other)?;
        let mut bytes = Vec::with_capacity(self.body.len() + 13);
        bytes.push(self.kind as u8);
        bytes.extend_from_slice(&self.number.to_le_bytes());
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(&self.body);
        output.write_all(&bytes)?;
        output.flush()
    }

    pub fn read(input: &mut impl Read) -> io::Result<Frame> {
        let (mut kind, mut number, mut length) = ([0; 1], [0; 8], [0; 4]);
        input.read_exact(&mut kind)?;
        input.read_exact(&mut number)?;
        input.read_exact(&mut length)?;
        let known = [Kind::Ready, Kind::Returned, Kind::Refused, Kind::TooLong];
        let kind = known.into_iter().find(|known| *known as u8 == kind[0]);
        let length = u32::from_le_bytes(length) as usize;
        let (Some(kind), true) = (kind, length <= MAX_BODY) else { return Err(io::ErrorKind::InvalidData.into()) };
        let mut body = vec![0; length];
        input.read_exact(&mut body)?;
        Ok(Frame { kind, number: u64::from_le_bytes(number), body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_survive_the_trip() {
        let mut bytes = Vec::new();
        for (kind, number, body) in [(Kind::Ready, 7, ""), (Kind::Refused, u64::MAX, "throws\nerror")] {
            Frame { kind, number, body: body.into() }.write(&mut bytes).unwrap();
        }
        let mut input = bytes.as_slice();
        let first = Frame::read(&mut input).unwrap();
        assert_eq!((first.kind, first.number, first.body.len()), (Kind::Ready, 7, 0));
        let second = Frame::read(&mut input).unwrap();
        assert_eq!((second.kind, second.number, second.body), (Kind::Refused, u64::MAX, "throws\nerror".into()));
        assert!(Frame::read(&mut input).is_err());
    }

    #[test]
    fn broken_frames_are_errors() {
        let head = |kind: u8, length: u32| [&[kind][..], &[0; 8], &length.to_le_bytes()].concat();
        for bytes in [head(b'x', 0), head(b'=', 5), head(b'=', u32::MAX), b"=12".to_vec()] {
            assert!(Frame::read(&mut bytes.as_slice()).is_err());
        }
    }
}
