//! KMIP's TTLV encoding (tag, type, length, value; every value padded to 8
//! bytes), the request message of one operation and the reading of a
//! response — the part of KMIP 1.4 the driver speaks.

use zeroize::Zeroize;

use crate::Refusal;

/// The tags the driver writes and reads.
pub mod tag {
    pub const ATTRIBUTE: u32 = 0x420008;
    pub const ATTRIBUTE_INDEX: u32 = 0x420009;
    pub const ATTRIBUTE_NAME: u32 = 0x42000A;
    pub const ATTRIBUTE_VALUE: u32 = 0x42000B;
    pub const BATCH_COUNT: u32 = 0x42000D;
    pub const BATCH_ITEM: u32 = 0x42000F;
    pub const BLOCK_CIPHER_MODE: u32 = 0x420011;
    pub const CRYPTOGRAPHIC_ALGORITHM: u32 = 0x420028;
    pub const CRYPTOGRAPHIC_PARAMETERS: u32 = 0x42002B;
    pub const IV_COUNTER_NONCE: u32 = 0x42003D;
    pub const NAME_TYPE: u32 = 0x420054;
    pub const NAME_VALUE: u32 = 0x420055;
    pub const OBJECT_TYPE: u32 = 0x420057;
    pub const OPERATION: u32 = 0x42005C;
    pub const PROTOCOL_VERSION: u32 = 0x420069;
    pub const PROTOCOL_VERSION_MAJOR: u32 = 0x42006A;
    pub const PROTOCOL_VERSION_MINOR: u32 = 0x42006B;
    pub const REQUEST_HEADER: u32 = 0x420077;
    pub const REQUEST_MESSAGE: u32 = 0x420078;
    pub const REQUEST_PAYLOAD: u32 = 0x420079;
    pub const RESPONSE_MESSAGE: u32 = 0x42007B;
    pub const RESPONSE_PAYLOAD: u32 = 0x42007C;
    pub const RESULT_MESSAGE: u32 = 0x42007D;
    pub const RESULT_REASON: u32 = 0x42007E;
    pub const RESULT_STATUS: u32 = 0x42007F;
    pub const REVOCATION_REASON: u32 = 0x420081;
    pub const REVOCATION_REASON_CODE: u32 = 0x420082;
    pub const TEMPLATE_ATTRIBUTE: u32 = 0x420091;
    pub const UNIQUE_IDENTIFIER: u32 = 0x420094;
    pub const DATA: u32 = 0x4200C2;
    pub const TAG_LENGTH: u32 = 0x4200CE;
    pub const AEAD_DATA: u32 = 0x4200FE;
    pub const AEAD_TAG: u32 = 0x4200FF;
}

const STRUCTURE: u8 = 0x01;
const INTEGER: u8 = 0x02;
const LONG_INTEGER: u8 = 0x03;
const ENUMERATION: u8 = 0x05;
const BOOLEAN: u8 = 0x06;
const TEXT_STRING: u8 = 0x07;
const BYTE_STRING: u8 = 0x08;
const DATE_TIME: u8 = 0x09;
const INTERVAL: u8 = 0x0A;

/// A value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V {
    Structure(Vec<T>),
    Integer(i32),
    LongInteger(i64),
    Enumeration(u32),
    Boolean(bool),
    Text(String),
    Bytes(Vec<u8>),
    DateTime(i64),
    Interval(u32),
    /// a type the driver does not read (kept raw)
    Other(u8, Vec<u8>),
}

/// A tagged value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct T {
    pub tag: u32,
    pub v: V,
}

impl Drop for T {
    /// a byte string may be a key: gone with its item
    fn drop(&mut self) {
        if let V::Bytes(b) = &mut self.v {
            b.zeroize();
        }
    }
}

impl T {
    pub fn structure(tag: u32, items: Vec<T>) -> T {
        T { tag, v: V::Structure(items) }
    }
    pub fn int(tag: u32, v: i32) -> T {
        T { tag, v: V::Integer(v) }
    }
    pub fn enumeration(tag: u32, v: u32) -> T {
        T { tag, v: V::Enumeration(v) }
    }
    pub fn text(tag: u32, v: &str) -> T {
        T { tag, v: V::Text(v.to_string()) }
    }
    pub fn bytes(tag: u32, v: Vec<u8>) -> T {
        T { tag, v: V::Bytes(v) }
    }

    /// The first child with `tag` of a structure.
    pub fn child(&self, tag: u32) -> Option<&T> {
        match &self.v {
            V::Structure(items) => items.iter().find(|t| t.tag == tag),
            _ => None,
        }
    }
    pub fn items(&self) -> &[T] {
        match &self.v {
            V::Structure(items) => items,
            _ => &[],
        }
    }
    pub fn as_text(&self) -> Option<&str> {
        match &self.v {
            V::Text(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match &self.v {
            V::Bytes(b) => Some(b),
            _ => None,
        }
    }
    pub fn as_enum(&self) -> Option<u32> {
        match &self.v {
            V::Enumeration(e) => Some(*e),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i32> {
        match &self.v {
            V::Integer(i) => Some(*i),
            _ => None,
        }
    }

    /// The item as TTLV.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.tag.to_be_bytes()[1..]);
        let (ty, body): (u8, std::borrow::Cow<[u8]>) = match &self.v {
            V::Structure(items) => {
                let mut b = Vec::new();
                for i in items {
                    i.write(&mut b);
                }
                (STRUCTURE, b.into())
            }
            V::Integer(i) => (INTEGER, i.to_be_bytes().to_vec().into()),
            V::LongInteger(i) => (LONG_INTEGER, i.to_be_bytes().to_vec().into()),
            V::Enumeration(e) => (ENUMERATION, e.to_be_bytes().to_vec().into()),
            V::Boolean(b) => (BOOLEAN, (*b as u64).to_be_bytes().to_vec().into()),
            V::Text(s) => (TEXT_STRING, s.as_bytes().into()),
            V::Bytes(b) => (BYTE_STRING, b.as_slice().into()),
            V::DateTime(t) => (DATE_TIME, t.to_be_bytes().to_vec().into()),
            V::Interval(i) => (INTERVAL, i.to_be_bytes().to_vec().into()),
            V::Other(t, b) => (*t, b.as_slice().into()),
        };
        out.push(ty);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out.extend(std::iter::repeat_n(0u8, (8 - body.len() % 8) % 8));
    }
}

/// Read a sequence of items.
pub fn decode(b: &[u8]) -> Result<Vec<T>, String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        if b.len() - i < 8 {
            return Err(format!("{} bytes left, an item needs 8", b.len() - i));
        }
        let tag = u32::from_be_bytes([0, b[i], b[i + 1], b[i + 2]]);
        let ty = b[i + 3];
        let n = u32::from_be_bytes([b[i + 4], b[i + 5], b[i + 6], b[i + 7]]) as usize;
        let start = i + 8;
        let end = start.checked_add(n).filter(|e| *e <= b.len()).ok_or_else(|| format!("the item {tag:06X} is longer than the message"))?;
        let body = &b[start..end];
        let fixed = |want: usize| if n == want { Ok(()) } else { Err(format!("the item {tag:06X} of type {ty} has {n} bytes, not {want}")) };
        let v = match ty {
            STRUCTURE => V::Structure(decode(body)?),
            INTEGER => {
                fixed(4)?;
                V::Integer(i32::from_be_bytes(body.try_into().unwrap_or_default()))
            }
            ENUMERATION => {
                fixed(4)?;
                V::Enumeration(u32::from_be_bytes(body.try_into().unwrap_or_default()))
            }
            INTERVAL => {
                fixed(4)?;
                V::Interval(u32::from_be_bytes(body.try_into().unwrap_or_default()))
            }
            LONG_INTEGER => {
                fixed(8)?;
                V::LongInteger(i64::from_be_bytes(body.try_into().unwrap_or_default()))
            }
            DATE_TIME => {
                fixed(8)?;
                V::DateTime(i64::from_be_bytes(body.try_into().unwrap_or_default()))
            }
            BOOLEAN => {
                fixed(8)?;
                V::Boolean(body.iter().any(|x| *x != 0))
            }
            TEXT_STRING => V::Text(String::from_utf8(body.to_vec()).map_err(|_| format!("the text {tag:06X} is no UTF-8"))?),
            BYTE_STRING => V::Bytes(body.to_vec()),
            other => V::Other(other, body.to_vec()),
        };
        out.push(T { tag, v });
        let pad = (8 - n % 8) % 8;
        i = end + pad.min(b.len() - end);
    }
    Ok(out)
}

/// The request message of one operation (KMIP 1.4, one batch item).
pub fn request(operation: u32, payload: Vec<T>) -> T {
    let header = T::structure(
        tag::REQUEST_HEADER,
        vec![T::structure(tag::PROTOCOL_VERSION, vec![T::int(tag::PROTOCOL_VERSION_MAJOR, 1), T::int(tag::PROTOCOL_VERSION_MINOR, 4)]), T::int(tag::BATCH_COUNT, 1)],
    );
    let item = T::structure(tag::BATCH_ITEM, vec![T::enumeration(tag::OPERATION, operation), T::structure(tag::REQUEST_PAYLOAD, payload)]);
    T::structure(tag::REQUEST_MESSAGE, vec![header, item])
}

/// The payload of a response's one batch item, or the refusal it carries.
pub fn response(msg: &[T]) -> Result<Result<Vec<T>, Refusal>, String> {
    let m = msg.iter().find(|t| t.tag == tag::RESPONSE_MESSAGE).ok_or("no response message")?;
    let item = m.child(tag::BATCH_ITEM).ok_or("no batch item")?;
    let status = item.child(tag::RESULT_STATUS).and_then(T::as_enum).ok_or("no result status")?;
    if status != 0 {
        return Ok(Err(Refusal {
            reason: item.child(tag::RESULT_REASON).and_then(T::as_enum).unwrap_or(0),
            message: item.child(tag::RESULT_MESSAGE).and_then(T::as_text).unwrap_or("").chars().take(300).collect(),
        }));
    }
    Ok(Ok(item.child(tag::RESPONSE_PAYLOAD).map(|p| p.items().to_vec()).unwrap_or_default()))
}

/// An attribute: its name, its index (of a multi-valued one), its value
/// (the value's tag is ATTRIBUTE_VALUE).
pub fn attribute(name: &str, index: Option<i32>, value: T) -> T {
    let mut items = vec![T::text(tag::ATTRIBUTE_NAME, name)];
    if let Some(i) = index {
        items.push(T::int(tag::ATTRIBUTE_INDEX, i));
    }
    items.push(value);
    T::structure(tag::ATTRIBUTE, items)
}

/// The Name attribute (an uninterpreted text string).
pub fn name_attribute(name: &str, index: Option<i32>) -> T {
    attribute("Name", index, T::structure(tag::ATTRIBUTE_VALUE, vec![T::text(tag::NAME_VALUE, name), T::enumeration(tag::NAME_TYPE, super::NAME_TEXT)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_item_is_tag_type_length_and_a_value_padded_to_eight() {
        // KMIP 1.4 test vectors (section 9.1.2): an Integer 8, an Enumeration 255, a Text String "Hello World"
        assert_eq!(T::int(0x420020, 8).encode(), hex("42002002000000040000000800000000"));
        assert_eq!(T::enumeration(0x420020, 255).encode(), hex("42002005000000040000 00FF00000000"));
        assert_eq!(T::text(0x420020, "Hello World").encode(), hex("420020070000000B48656C6C6F20576F726C640000000000"));
        assert_eq!(T::bytes(0x420020, vec![1, 2, 3]).encode(), hex("42002008000000030102030000000000"));
        let s = T::structure(0x420020, vec![T::enumeration(0x420004, 254), T::int(0x420005, 255)]);
        assert_eq!(s.encode(), hex("42002001000000204200040500000004000000FE000000004200050200000004000000FF00000000"));
        assert_eq!(decode(&s.encode()).unwrap(), vec![s]);
    }

    #[test]
    fn a_request_and_a_response_round_trip_and_a_refusal_is_read() {
        let r = request(0x08, vec![name_attribute("ao-safe:kek/x", None)]);
        let back = decode(&r.encode()).unwrap();
        assert_eq!(back[0].child(tag::BATCH_ITEM).and_then(|b| b.child(tag::OPERATION)).and_then(T::as_enum), Some(8));
        let ok = T::structure(tag::RESPONSE_MESSAGE, vec![T::structure(tag::BATCH_ITEM, vec![T::enumeration(tag::RESULT_STATUS, 0), T::structure(tag::RESPONSE_PAYLOAD, vec![T::text(tag::UNIQUE_IDENTIFIER, "7")])])]);
        assert_eq!(response(&decode(&ok.encode()).unwrap()).unwrap().unwrap()[0].as_text(), Some("7"));
        let no = T::structure(tag::RESPONSE_MESSAGE, vec![T::structure(tag::BATCH_ITEM, vec![T::enumeration(tag::RESULT_STATUS, 1), T::enumeration(tag::RESULT_REASON, 12), T::text(tag::RESULT_MESSAGE, "not active")])]);
        assert_eq!(response(&decode(&no.encode()).unwrap()).unwrap().unwrap_err(), Refusal { reason: 12, message: "not active".into() });
    }

    #[test]
    fn a_broken_message_is_an_error_not_a_panic() {
        for b in [&b"\x42\x00"[..], &hex("4200200200000004000000"), &hex("42002002000000FF00000008"), &hex("42002002000000050000000800000000")] {
            assert!(decode(b).is_err(), "{b:?}");
        }
        assert!(response(&[]).is_err());
    }

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
