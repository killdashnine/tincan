//! SSH binary encoding (RFC 4251 section 5): `uint32` and length-prefixed `string`.

use super::Error;

/// Reads SSH wire values from a byte slice.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.rest.len() < n {
            return Err(Error::Truncated);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn string(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u32()? as usize;
        self.bytes(n)
    }

    pub fn utf8(&mut self) -> Result<&'a str, Error> {
        std::str::from_utf8(self.string()?).map_err(|_| Error::InvalidUtf8)
    }

    /// Reads a string that must be exactly `N` bytes long.
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.string()?.try_into().map_err(|_| Error::InvalidLength)
    }

    /// Fails if anything is left unread.
    pub fn finish(self) -> Result<(), Error> {
        if self.rest.is_empty() { Ok(()) } else { Err(Error::TrailingBytes) }
    }
}

pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_string(out: &mut Vec<u8>, data: &[u8]) -> Result<(), Error> {
    let n = u32::try_from(data.len()).map_err(|_| Error::InvalidLength)?;
    put_u32(out, n);
    out.extend_from_slice(data);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4251_examples() {
        // RFC 4251 section 5: "testing" as string, and uint32 699921578.
        let mut out = Vec::new();
        put_string(&mut out, b"testing").unwrap();
        assert_eq!(out, b"\x00\x00\x00\x07testing");
        let mut out = Vec::new();
        put_u32(&mut out, 699_921_578);
        assert_eq!(out, [0x29, 0xb7, 0xf4, 0xaa]);
    }

    #[test]
    fn reads_back() {
        let mut r = Reader::new(b"\x00\x00\x00\x02hi\x07\x00\x00\x00\x05");
        assert_eq!(r.string().unwrap(), b"hi");
        assert_eq!(r.u8().unwrap(), 7);
        assert_eq!(r.u32().unwrap(), 5);
        r.finish().unwrap();
    }

    #[test]
    fn truncated_and_trailing() {
        assert_eq!(Reader::new(b"\x00\x00\x00\x05hi").string(), Err(Error::Truncated));
        assert_eq!(Reader::new(b"\x00\x00").u32(), Err(Error::Truncated));
        assert_eq!(Reader::new(b"x").finish(), Err(Error::TrailingBytes));
        assert_eq!(Reader::new(b"\x00\x00\x00\x01x").fixed::<2>(), Err(Error::InvalidLength));
    }
}
