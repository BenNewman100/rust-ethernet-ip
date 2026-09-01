//! EtherNet/IP encapsulation and CIP wire codecs.

use bytes::{Buf, BytesMut};

/// Common Industrial Protocol request and response codecs.
pub mod cip;
/// Class 1 cyclic implicit I/O datagram framing.
pub mod class1;
/// Connection Manager ForwardOpen and ForwardClose codecs.
pub mod connection_manager;
/// EtherNet/IP encapsulation packet codecs.
pub mod encap;
/// Logical EPath segment builders.
pub mod epath;
/// Logix value type codes and payload codecs.
pub mod values;

/// Error returned when protocol data is invalid or unsupported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    message: String,
}

impl ProtocolError {
    /// Creates a protocol error with a human-readable explanation.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ProtocolError {}

/// Result type used by protocol codecs.
pub type Result<T> = std::result::Result<T, ProtocolError>;

/// Encodes a value into an existing byte buffer.
pub trait Encode {
    /// Appends this value's wire representation to `buf`.
    fn encode(&self, buf: &mut BytesMut);
}

/// Decodes a value from a byte buffer.
pub trait Decode: Sized {
    /// Consumes and decodes one value from `buf`.
    fn decode(buf: &mut impl Buf) -> Result<Self>;
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod test_support {
    /// Parses whitespace-separated hex byte pairs into bytes, so wire
    /// vectors read in tests the way a packet capture prints them.
    pub fn parse_hex(text: &str) -> Vec<u8> {
        let mut bytes = Vec::new();

        for field in text.split_whitespace() {
            let byte = u8::from_str_radix(field, 16)
                .unwrap_or_else(|_| panic!("`{field}` is not a hex byte"));
            bytes.push(byte);
        }

        bytes
    }
}
