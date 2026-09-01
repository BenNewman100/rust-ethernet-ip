//! Class 1 (cyclic implicit I/O) datagram framing.
//!
//! Once a [`crate::connection_manager`] ForwardOpen succeeds, data flows as
//! UDP datagrams rather than over the TCP session. Each datagram is a bare
//! Common Packet Format item list — an item count followed by the items,
//! with none of the interface handle and timeout that
//! [`crate::cip::SendDataRequest`] prefixes onto encapsulated explicit
//! messages.
//!
//! A Class 1 datagram carries two items:
//!
//! 1. A Sequenced Address Item (`0x8002`) naming the connection and a
//!    rolling 32-bit sequence number.
//! 2. A Connected Data Item (`0x00B1`) whose payload begins with a 16-bit
//!    sequence count, optionally followed by a 32-bit Run/Idle header, then
//!    the application data.
//!
//! The two counters are independent and are both incremented once per
//! produced datagram. The 32-bit sequence number lives in the address item
//! and is what a receiver uses to detect gaps; the 16-bit sequence count
//! lives inside the data item and is part of the connection's negotiated
//! packet size.
//!
//! Whether a direction carries the Run/Idle header is a property of the
//! connection, configured on the device and agreed at ForwardOpen time
//! through the connection size. It is common for an adapter to expect the
//! header on data it consumes while sending none on data it produces, so
//! the two directions are configured separately here.

use bytes::{BufMut, BytesMut};

use crate::cip::CpfItem;
use crate::{ProtocolError, Result};

/// Sequenced Address Item CPF type id, carrying connection id and sequence
/// number for a Class 0/1 datagram.
pub const SEQUENCED_ADDRESS_ITEM: u16 = 0x8002;

/// Connected Data Item CPF type id, carrying a connected transport payload.
pub const CONNECTED_DATA_ITEM: u16 = 0x00B1;

/// Well-known UDP port for Class 0/1 implicit I/O messaging.
pub const IMPLICIT_IO_PORT: u16 = 2222;

/// Bytes the Class 1 sequence count adds to every connected data payload.
pub const SEQUENCE_COUNT_BYTES: u16 = 2;

/// Bytes the 32-bit Run/Idle header adds to a direction that carries it.
pub const RUN_IDLE_HEADER_BYTES: u16 = 4;

/// Run/Idle header value meaning the originator's application is running.
pub const RUN_IDLE_RUN: u32 = 1;

/// Run/Idle header value meaning the originator's application is idle.
pub const RUN_IDLE_IDLE: u32 = 0;

/// Encoded length of a Sequenced Address Item's payload.
const SEQUENCED_ADDRESS_LEN: usize = 8;

/// Returns the total wire size one direction's packets occupy, which is what
/// a ForwardOpen's network connection parameters must advertise.
///
/// This is the application data plus the 2-byte sequence count plus, when
/// the direction carries one, the 4-byte Run/Idle header. Advertising the
/// bare application size instead is a common way to have a target reject an
/// otherwise correct ForwardOpen.
#[must_use]
pub fn connection_size(data_size: u16, run_idle_header: bool) -> u16 {
    let header = if run_idle_header {
        RUN_IDLE_HEADER_BYTES
    } else {
        0
    };
    data_size + SEQUENCE_COUNT_BYTES + header
}

/// The Sequenced Address Item's payload: a connection id and its rolling
/// sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequencedAddress {
    /// Connection id assigned by the ForwardOpen reply for this direction.
    pub connection_id: u32,
    /// Rolling sequence number, incremented once per produced datagram.
    pub sequence_number: u32,
}

impl SequencedAddress {
    /// Creates an address item payload.
    #[must_use]
    pub fn new(connection_id: u32, sequence_number: u32) -> Self {
        Self {
            connection_id,
            sequence_number,
        }
    }

    /// Encodes the payload to its 8 wire bytes.
    #[must_use]
    pub fn to_bytes(self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(SEQUENCED_ADDRESS_LEN);
        buf.extend_from_slice(&self.connection_id.to_le_bytes());
        buf.extend_from_slice(&self.sequence_number.to_le_bytes());
        buf
    }

    /// Decodes the payload from an item's data bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when fewer than 8 bytes are supplied.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < SEQUENCED_ADDRESS_LEN {
            return Err(ProtocolError::new(format!(
                "Sequenced Address Item too short: {} bytes, expected {SEQUENCED_ADDRESS_LEN}",
                bytes.len()
            )));
        }

        let mut connection_id_bytes = [0u8; 4];
        connection_id_bytes.copy_from_slice(&bytes[0..4]);
        let mut sequence_number_bytes = [0u8; 4];
        sequence_number_bytes.copy_from_slice(&bytes[4..8]);

        Ok(Self {
            connection_id: u32::from_le_bytes(connection_id_bytes),
            sequence_number: u32::from_le_bytes(sequence_number_bytes),
        })
    }

    /// Builds the complete CPF item.
    #[must_use]
    pub fn to_item(self) -> CpfItem {
        CpfItem {
            type_id: SEQUENCED_ADDRESS_ITEM,
            data: self.to_bytes(),
        }
    }
}

/// One decoded target-to-originator Class 1 datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputFrame {
    /// Connection id the datagram was produced on.
    pub connection_id: u32,
    /// Sequence number from the Sequenced Address Item.
    pub sequence_number: u32,
    /// Sequence count from the head of the connected data payload.
    pub sequence_count: u16,
    /// Application data, with the sequence count and any Run/Idle header
    /// already stripped.
    pub data: Vec<u8>,
}

impl InputFrame {
    /// Builds a frame from an already-decoded address item and the raw
    /// connected data payload.
    ///
    /// Splitting decoding this way lets a receiver that serves several
    /// connections on one socket read the address first, look up which
    /// connection the datagram belongs to, and only then strip the framing
    /// with that connection's own Run/Idle setting.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload is shorter than the sequence count
    /// and Run/Idle header it is supposed to carry.
    pub fn from_parts(
        address: SequencedAddress,
        payload: &[u8],
        run_idle_header: bool,
    ) -> Result<Self> {
        let header_len = usize::from(connection_size(0, run_idle_header));
        if payload.len() < header_len {
            return Err(ProtocolError::new(format!(
                "Class 1 connected data payload too short: {} bytes, expected at least {header_len}",
                payload.len()
            )));
        }

        let mut sequence_count_bytes = [0u8; 2];
        sequence_count_bytes.copy_from_slice(&payload[0..2]);

        Ok(Self {
            connection_id: address.connection_id,
            sequence_number: address.sequence_number,
            sequence_count: u16::from_le_bytes(sequence_count_bytes),
            data: payload[header_len..].to_vec(),
        })
    }
}

/// Encodes an originator-to-target Class 1 datagram.
///
/// `run_idle` supplies the 32-bit Run/Idle header when the connection's
/// originator-to-target direction was negotiated with one; pass `None` when
/// it was not. Usually [`RUN_IDLE_RUN`] while the application is producing
/// real values.
#[must_use]
pub fn encode_output_datagram(
    address: SequencedAddress,
    sequence_count: u16,
    run_idle: Option<u32>,
    data: &[u8],
) -> Vec<u8> {
    let address_bytes = address.to_bytes();

    let mut payload = BytesMut::with_capacity(2 + 4 + data.len());
    payload.put_u16_le(sequence_count);
    if let Some(run_idle_value) = run_idle {
        payload.put_u32_le(run_idle_value);
    }
    payload.put_slice(data);

    let mut buf = BytesMut::with_capacity(2 + 4 + address_bytes.len() + 4 + payload.len());
    buf.put_u16_le(2); // item count
    buf.put_u16_le(SEQUENCED_ADDRESS_ITEM);
    buf.put_u16_le(address_bytes.len() as u16);
    buf.put_slice(&address_bytes);
    buf.put_u16_le(CONNECTED_DATA_ITEM);
    buf.put_u16_le(payload.len() as u16);
    buf.put_slice(&payload);

    buf.to_vec()
}

/// Decodes a target-to-originator Class 1 datagram.
///
/// `run_idle_header` says whether the connection's target-to-originator
/// direction carries a Run/Idle header; when it does, those 4 bytes are
/// stripped along with the sequence count. Many adapters produce no header
/// in this direction even while requiring one in the other.
///
/// # Errors
///
/// Returns an error when the item list is malformed, either required item is
/// missing, or the connected data payload is shorter than its own framing.
pub fn decode_input_datagram(datagram: &[u8], run_idle_header: bool) -> Result<InputFrame> {
    let (address, payload) = decode_input_parts(datagram)?;
    InputFrame::from_parts(address, &payload, run_idle_header)
}

/// Decodes a target-to-originator datagram as far as its address, returning
/// the Sequenced Address Item and the raw connected data payload.
///
/// The payload still carries its sequence count and any Run/Idle header;
/// [`InputFrame::from_parts`] strips those. A receiver serving several
/// connections on one socket needs the split, because which framing to strip
/// depends on which connection the address names.
///
/// # Errors
///
/// Returns an error when the item list is malformed or either required item
/// is missing.
pub fn decode_input_parts(datagram: &[u8]) -> Result<(SequencedAddress, Vec<u8>)> {
    let items = decode_item_list(datagram)?;

    let address_item = items
        .iter()
        .find(|item| item.type_id == SEQUENCED_ADDRESS_ITEM)
        .ok_or_else(|| {
            ProtocolError::new(
                "Class 1 datagram has no Sequenced Address Item (0x8002)".to_string(),
            )
        })?;
    let address = SequencedAddress::from_bytes(&address_item.data)?;

    let data_item = items
        .iter()
        .find(|item| item.type_id == CONNECTED_DATA_ITEM)
        .ok_or_else(|| {
            ProtocolError::new("Class 1 datagram has no Connected Data Item (0x00B1)".to_string())
        })?;

    Ok((address, data_item.data.clone()))
}

/// Decodes a bare Common Packet Format item list, the framing a Class 1 UDP
/// datagram uses.
///
/// # Errors
///
/// Returns an error when the item count or any item's header or data is
/// truncated.
pub fn decode_item_list(buf: &[u8]) -> Result<Vec<CpfItem>> {
    if buf.len() < 2 {
        return Err(ProtocolError::new(
            "CPF item list too short for its item count".to_string(),
        ));
    }

    let mut count_bytes = [0u8; 2];
    count_bytes.copy_from_slice(&buf[0..2]);
    let count = usize::from(u16::from_le_bytes(count_bytes));

    let mut items = Vec::with_capacity(count);
    let mut position = 2usize;

    for _ in 0..count {
        if buf.len() < position + 4 {
            return Err(ProtocolError::new("CPF item header truncated".to_string()));
        }

        let mut type_bytes = [0u8; 2];
        type_bytes.copy_from_slice(&buf[position..position + 2]);
        let mut length_bytes = [0u8; 2];
        length_bytes.copy_from_slice(&buf[position + 2..position + 4]);

        let type_id = u16::from_le_bytes(type_bytes);
        let length = usize::from(u16::from_le_bytes(length_bytes));
        position += 4;

        if buf.len() < position + length {
            return Err(ProtocolError::new("CPF item data truncated".to_string()));
        }

        items.push(CpfItem {
            type_id,
            data: buf[position..position + length].to_vec(),
        });
        position += length;
    }

    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::parse_hex;

    /// A real target-to-originator payload captured from a Wago 750-363's
    /// assembly instance 104: four analog input words (little-endian, bytes
    /// 0-7), a digital input byte, and a status byte.
    const CAPTURED_INSTANCE_104: &str = "88 2D 03 00 03 00 03 00 00 08";

    #[test]
    fn connection_size_counts_the_sequence_count() {
        // Assembly 104 inbound: 10 data bytes, no Run/Idle header.
        assert_eq!(connection_size(10, false), 12);
    }

    #[test]
    fn connection_size_counts_the_run_idle_header_when_present() {
        // Assembly 102 outbound: 1 data byte plus header and count.
        assert_eq!(connection_size(1, true), 7);
    }

    #[test]
    fn sequenced_address_round_trips() {
        let address = SequencedAddress::new(0x387C_B65D, 0x0000_002A);

        let bytes = address.to_bytes();
        assert_eq!(bytes, parse_hex("5D B6 7C 38 2A 00 00 00"));

        let decoded = SequencedAddress::from_bytes(&bytes).expect("the address decodes");
        assert_eq!(decoded, address);
    }

    #[test]
    fn sequenced_address_rejects_a_short_payload() {
        let error =
            SequencedAddress::from_bytes(&[0u8; 7]).expect_err("a short payload is rejected");
        assert!(error.to_string().contains("too short"));
    }

    #[test]
    fn output_datagram_with_run_idle_header_matches_the_bench_bytes() {
        // First tick of the bench connection: both counters at 1, the
        // Run/Idle header saying "run", one digital output byte.
        let datagram = encode_output_datagram(
            SequencedAddress::new(0x1234_5679, 1),
            1,
            Some(RUN_IDLE_RUN),
            &[0xA5],
        );

        assert_eq!(
            datagram,
            parse_hex(
                "02 00 02 80 08 00 79 56 34 12 01 00 00 00
                 B1 00 07 00 01 00 01 00 00 00 A5"
            )
        );
    }

    #[test]
    fn output_datagram_without_run_idle_header_omits_it() {
        let datagram =
            encode_output_datagram(SequencedAddress::new(0x1234_5679, 1), 1, None, &[0xA5]);

        assert_eq!(
            datagram,
            parse_hex("02 00 02 80 08 00 79 56 34 12 01 00 00 00 B1 00 03 00 01 00 A5")
        );
    }

    #[test]
    fn input_datagram_decodes_a_captured_frame() {
        // The wire form: address item, then a connected data item whose
        // payload is a 2-byte sequence count ahead of the 10 captured bytes.
        let mut datagram = parse_hex("02 00 02 80 08 00 5D B6 7C 38 2A 00 00 00 B1 00 0C 00 07 00");
        datagram.extend_from_slice(&parse_hex(CAPTURED_INSTANCE_104));

        let frame = decode_input_datagram(&datagram, false).expect("the datagram decodes");

        assert_eq!(frame.connection_id, 0x387C_B65D);
        assert_eq!(frame.sequence_number, 42);
        assert_eq!(frame.sequence_count, 7);
        assert_eq!(frame.data, parse_hex(CAPTURED_INSTANCE_104));
        assert_eq!(frame.data.len(), 10);

        // The captured layout: analog inputs first, then the digital input
        // byte, then the status byte.
        assert_eq!(u16::from_le_bytes([frame.data[0], frame.data[1]]), 0x2D88);
        assert_eq!(frame.data[8], 0x00);
        assert_eq!(frame.data[9], 0x08);
    }

    #[test]
    fn input_datagram_strips_a_run_idle_header_when_the_direction_carries_one() {
        let datagram = parse_hex(
            "02 00 02 80 08 00 5D B6 7C 38 2A 00 00 00
             B1 00 07 00 07 00 01 00 00 00 5A",
        );

        let frame = decode_input_datagram(&datagram, true).expect("the datagram decodes");

        assert_eq!(frame.sequence_count, 7);
        assert_eq!(frame.data, vec![0x5A]);
    }

    #[test]
    fn input_datagram_rejects_a_missing_address_item() {
        let datagram = parse_hex("01 00 B1 00 02 00 07 00");

        let error = decode_input_datagram(&datagram, false)
            .expect_err("a datagram without an address item is rejected");
        assert!(error.to_string().contains("Sequenced Address Item"));
    }

    #[test]
    fn input_datagram_rejects_a_missing_data_item() {
        let datagram = parse_hex("01 00 02 80 08 00 5D B6 7C 38 2A 00 00 00");

        let error = decode_input_datagram(&datagram, false)
            .expect_err("a datagram without a data item is rejected");
        assert!(error.to_string().contains("Connected Data Item"));
    }

    #[test]
    fn input_datagram_rejects_a_payload_shorter_than_its_framing() {
        let datagram = parse_hex("02 00 02 80 08 00 5D B6 7C 38 2A 00 00 00 B1 00 01 00 07");

        let error = decode_input_datagram(&datagram, false)
            .expect_err("a payload without a full sequence count is rejected");
        assert!(error.to_string().contains("too short"));
    }

    #[test]
    fn input_parts_expose_the_address_before_the_framing_is_stripped() {
        // What a receiver serving several connections does: read the address
        // to learn which connection the datagram belongs to, then strip that
        // connection's own framing.
        let mut datagram = parse_hex("02 00 02 80 08 00 5D B6 7C 38 2A 00 00 00 B1 00 0C 00 07 00");
        datagram.extend_from_slice(&parse_hex(CAPTURED_INSTANCE_104));

        let (address, payload) = decode_input_parts(&datagram).expect("the parts decode");

        assert_eq!(address.connection_id, 0x387C_B65D);
        assert_eq!(address.sequence_number, 42);
        assert_eq!(payload.len(), 12, "the payload keeps its sequence count");

        let frame = InputFrame::from_parts(address, &payload, false).expect("the frame builds");
        assert_eq!(
            frame,
            decode_input_datagram(&datagram, false).expect("decodes")
        );
    }

    #[test]
    fn item_list_rejects_truncated_item_data() {
        let datagram = parse_hex("01 00 B1 00 08 00 01 02");

        let error = decode_item_list(&datagram).expect_err("a truncated item list is rejected");
        assert!(error.to_string().contains("truncated"));
    }
}
