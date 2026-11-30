//! The tincan binary object format (docs/design.md section 7.1).
//!
//! ```text
//! object = magic[3] version:u8 *( tag:u8 length:varint value )
//! ```
//! Tags are strictly ascending and appear at most once, so every object has
//! exactly one encoding and the signed bytes are unambiguous. `varint` is
//! unsigned LEB128, minimal, at most 4 bytes. Tags below 0x80 are critical:
//! an unknown one makes the object invalid. Tags from 0x80 are optional and
//! skipped when unknown.
//!
//! Signed objects end with [`SIGNATURE`], tag 0xff. Being the highest tag it
//! is always last, so the signature covers every byte of the object before
//! it, optional fields included. It is critical regardless of its value.

/// Tag of the trailing signature field of signed objects.
pub const SIGNATURE: u8 = 0xff;
const OPTIONAL: u8 = 0x80;
const MAX_VARINT_BYTES: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    BadMagic,
    UnsupportedVersion(u8),
    Truncated,
    /// A length that is not minimally encoded or longer than 4 bytes.
    BadLength,
    /// Tags out of order or repeated.
    TagOrder(u8),
    UnknownCriticalTag(u8),
    MissingField(u8),
    /// A field has the wrong size or content for its tag.
    BadField(u8),
    TooLarge,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::BadMagic => f.write_str("not a tincan object of the expected type"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported object version {v}"),
            Error::Truncated => f.write_str("truncated object"),
            Error::BadLength => f.write_str("badly encoded field length"),
            Error::TagOrder(t) => write!(f, "field 0x{t:02x} out of order or repeated"),
            Error::UnknownCriticalTag(t) => write!(f, "unknown critical field 0x{t:02x}"),
            Error::MissingField(t) => write!(f, "missing field 0x{t:02x}"),
            Error::BadField(t) => write!(f, "invalid field 0x{t:02x}"),
            Error::TooLarge => f.write_str("field too large"),
        }
    }
}

impl std::error::Error for Error {}

/// Builds an object field by field.
pub struct Writer {
    out: Vec<u8>,
    last: Option<u8>,
}

impl Writer {
    pub fn new(magic: &[u8; 3], version: u8) -> Self {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(magic);
        out.push(version);
        Self { out, last: None }
    }

    pub fn field(&mut self, tag: u8, value: &[u8]) -> Result<&mut Self, Error> {
        if self.last.is_some_and(|last| tag <= last) {
            return Err(Error::TagOrder(tag));
        }
        let mut n = u32::try_from(value.len()).map_err(|_| Error::TooLarge)?;
        if n >= 1 << (7 * MAX_VARINT_BYTES) {
            return Err(Error::TooLarge);
        }
        self.out.push(tag);
        loop {
            let byte = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                self.out.push(byte);
                break;
            }
            self.out.push(byte | 0x80);
        }
        self.out.extend_from_slice(value);
        self.last = Some(tag);
        Ok(self)
    }

    pub fn u64(&mut self, tag: u8, value: u64) -> Result<&mut Self, Error> {
        self.field(tag, &value.to_be_bytes())
    }

    /// The encoded bytes so far: the part a signature covers.
    pub fn bytes(&self) -> &[u8] {
        &self.out
    }

    pub fn finish(self) -> Vec<u8> {
        self.out
    }
}

/// A parsed object: its fields, plus the offset where the signature field
/// starts (the end of the signed bytes) if there is one.
#[derive(Debug)]
pub struct Fields<'a> {
    fields: Vec<(u8, &'a [u8])>,
    signed_len: usize,
}

impl<'a> Fields<'a> {
    pub fn get(&self, tag: u8) -> Option<&'a [u8]> {
        self.fields.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v)
    }

    pub fn require(&self, tag: u8) -> Result<&'a [u8], Error> {
        self.get(tag).ok_or(Error::MissingField(tag))
    }

    pub fn fixed<const N: usize>(&self, tag: u8) -> Result<[u8; N], Error> {
        self.require(tag)?.try_into().map_err(|_| Error::BadField(tag))
    }

    pub fn u64(&self, tag: u8) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.fixed(tag)?))
    }

    pub fn utf8(&self, tag: u8) -> Result<&'a str, Error> {
        std::str::from_utf8(self.require(tag)?).map_err(|_| Error::BadField(tag))
    }

    /// Number of leading bytes covered by the signature field.
    pub fn signed_len(&self) -> usize {
        self.signed_len
    }
}

/// Parses an object. `known` lists the critical tags this object type defines.
pub fn parse<'a>(data: &'a [u8], magic: &[u8; 3], version: u8, known: &[u8]) -> Result<Fields<'a>, Error> {
    if data.len() < 4 {
        return Err(Error::Truncated);
    }
    if &data[..3] != magic {
        return Err(Error::BadMagic);
    }
    if data[3] != version {
        return Err(Error::UnsupportedVersion(data[3]));
    }
    let mut pos = 4;
    let mut last: Option<u8> = None;
    let mut fields = Vec::new();
    let mut signed_len = data.len();
    while pos < data.len() {
        let start = pos;
        let tag = data[pos];
        pos += 1;
        if last.is_some_and(|l| tag <= l) {
            return Err(Error::TagOrder(tag));
        }
        last = Some(tag);
        let mut len: usize = 0;
        let mut i = 0;
        loop {
            let byte = *data.get(pos).ok_or(Error::Truncated)?;
            pos += 1;
            len |= usize::from(byte & 0x7f) << (7 * i);
            i += 1;
            if byte & 0x80 == 0 {
                // A final zero byte after the first would be a non-minimal encoding.
                if byte == 0 && i > 1 {
                    return Err(Error::BadLength);
                }
                break;
            }
            if i == MAX_VARINT_BYTES {
                return Err(Error::BadLength);
            }
        }
        let end = pos.checked_add(len).ok_or(Error::Truncated)?;
        let value = data.get(pos..end).ok_or(Error::Truncated)?;
        pos = end;
        if tag == SIGNATURE {
            signed_len = start;
        }
        if known.contains(&tag) {
            fields.push((tag, value));
        } else if tag < OPTIONAL || tag == SIGNATURE {
            return Err(Error::UnknownCriticalTag(tag));
        }
    }
    Ok(Fields { fields, signed_len })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAGIC: &[u8; 3] = b"TST";

    #[test]
    fn encodes_known_answer() {
        let mut w = Writer::new(MAGIC, 1);
        w.field(0x01, b"ab").unwrap().u64(0x02, 0x0102).unwrap().field(0x03, &[0u8; 200]).unwrap();
        let out = w.finish();
        assert_eq!(&out[..12], b"TST\x01\x01\x02ab\x02\x08\x00\x00");
        // 200 = 0xc8 -> LEB128 0xc8 0x01
        assert_eq!(&out[18..21], &[0x03, 0xc8, 0x01]);
        assert_eq!(out.len(), 21 + 200);
    }

    #[test]
    fn parses_what_it_writes() {
        let mut w = Writer::new(MAGIC, 1);
        w.field(0x01, b"name").unwrap().u64(0x05, 42).unwrap().field(0x90, b"skip me").unwrap();
        let signed = w.bytes().len();
        w.field(SIGNATURE, b"sig").unwrap();
        let out = w.finish();
        let f = parse(&out, MAGIC, 1, &[0x01, 0x05, SIGNATURE]).unwrap();
        assert_eq!(f.utf8(0x01).unwrap(), "name");
        assert_eq!(f.u64(0x05).unwrap(), 42);
        assert_eq!(f.get(0x90), None);
        assert_eq!(f.require(SIGNATURE).unwrap(), b"sig");
        assert_eq!(f.signed_len(), signed);
        assert_eq!(f.require(0x02), Err(Error::MissingField(0x02)));
    }

    #[test]
    fn writer_refuses_misordered_tags() {
        let mut w = Writer::new(MAGIC, 1);
        w.field(0x02, b"").unwrap();
        assert!(matches!(w.field(0x02, b""), Err(Error::TagOrder(0x02))));
        assert!(matches!(w.field(0x01, b""), Err(Error::TagOrder(0x01))));
    }

    #[test]
    fn rejects_bad_objects() {
        let ok = b"TST\x01\x01\x01a\x02\x01b";
        assert!(parse(ok, MAGIC, 1, &[1, 2]).is_ok());
        assert_eq!(parse(b"XST\x01", MAGIC, 1, &[]).unwrap_err(), Error::BadMagic);
        assert_eq!(parse(b"TST\x02", MAGIC, 1, &[]).unwrap_err(), Error::UnsupportedVersion(2));
        assert_eq!(parse(b"TS", MAGIC, 1, &[]).unwrap_err(), Error::Truncated);
        assert_eq!(parse(b"TST\x01\x02\x01b\x01\x01a", MAGIC, 1, &[1, 2]).unwrap_err(), Error::TagOrder(1));
        assert_eq!(parse(b"TST\x01\x01\x01a\x01\x01a", MAGIC, 1, &[1]).unwrap_err(), Error::TagOrder(1));
        assert_eq!(parse(b"TST\x01\x01\x05a", MAGIC, 1, &[1]).unwrap_err(), Error::Truncated);
        assert_eq!(parse(b"TST\x01\x01", MAGIC, 1, &[1]).unwrap_err(), Error::Truncated);
        assert_eq!(parse(ok, MAGIC, 1, &[1]).unwrap_err(), Error::UnknownCriticalTag(2));
        // 0x81 0x00 encodes 1 non-minimally.
        assert_eq!(parse(b"TST\x01\x01\x81\x00a", MAGIC, 1, &[1]).unwrap_err(), Error::BadLength);
        assert_eq!(parse(b"TST\x01\x01\x80\x80\x80\x80\x01", MAGIC, 1, &[1]).unwrap_err(), Error::BadLength);
        let f = parse(b"TST\x01\x01\x01a", MAGIC, 1, &[1]).unwrap();
        assert_eq!(f.u64(1), Err(Error::BadField(1)));
    }

    #[test]
    fn signature_is_last_and_never_optional() {
        // An optional field cannot come after the signature.
        assert_eq!(parse(b"TST\x01\xff\x01s\x90\x01z", MAGIC, 1, &[SIGNATURE]).unwrap_err(), Error::TagOrder(0x90));
        // An unexpected signature is not silently skipped.
        assert_eq!(parse(b"TST\x01\xff\x01s", MAGIC, 1, &[]).unwrap_err(), Error::UnknownCriticalTag(SIGNATURE));
    }

    #[test]
    fn unknown_optional_tag_is_skipped() {
        let f = parse(b"TST\x01\x01\x01a\x80\x01z", MAGIC, 1, &[1]).unwrap();
        assert_eq!(f.require(1).unwrap(), b"a");
    }
}
