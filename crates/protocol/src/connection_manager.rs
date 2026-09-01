//! Connection Manager services: ForwardOpen (0x54) and ForwardClose (0x4E).
//!
//! These two services negotiate and tear down CIP connections. A Class 1
//! (cyclic implicit I/O) connection is opened with ForwardOpen over an
//! explicit TCP session, after which data flows as UDP datagrams framed by
//! [`crate::class1`].
//!
//! Only the standard ForwardOpen is implemented. The Large variant
//! (service 0x5B) widens the network connection parameters to 32 bits so a
//! connection can carry more than 511 bytes per direction; remote-I/O
//! assemblies are typically a handful of bytes, well inside the standard
//! ceiling.

use bytes::{Buf, BufMut, BytesMut};

use crate::epath::{self, LOGICAL_CLASS_8BIT};
use crate::{Decode, ProtocolError, Result};

/// ForwardOpen service code (standard, 16-bit connection parameters).
pub const FORWARD_OPEN: u8 = 0x54;
/// ForwardClose service code.
pub const FORWARD_CLOSE: u8 = 0x4E;

/// Connection Manager object class code.
pub const CONNECTION_MANAGER_CLASS: u8 = 0x06;
/// The Connection Manager instance that carries connection services.
pub const CONNECTION_MANAGER_INSTANCE: u8 = 0x01;

/// Assembly object class code, addressed by every I/O connection path.
pub const ASSEMBLY_CLASS: u8 = 0x04;

/// Priority / time-tick byte used for the unconnected transaction that
/// carries a ForwardOpen or ForwardClose. `0x03` selects a 2^3 = 8 ms tick.
pub const DEFAULT_PRIORITY_TIME_TICK: u8 = 0x03;

/// Timeout-ticks byte paired with [`DEFAULT_PRIORITY_TIME_TICK`]: 250 ticks
/// of 8 ms is roughly a 2 s ceiling on the unconnected transaction itself.
/// This bounds the ForwardOpen request, not the connection it opens.
pub const DEFAULT_TIMEOUT_TICKS: u8 = 0xFA;

/// Encoded length of the fixed portion of a ForwardOpen request, before the
/// connection path.
const FORWARD_OPEN_FIXED_LEN: usize = 36;

/// Minimum encoded length of a successful ForwardOpen reply, before the
/// application reply data.
const FORWARD_OPEN_REPLY_MIN_LEN: usize = 26;

/// Minimum encoded length of a successful ForwardClose reply.
const FORWARD_CLOSE_REPLY_MIN_LEN: usize = 10;

/// Builds the Connection Manager request path, `20 06 24 01`.
#[must_use]
pub fn connection_manager_path() -> Vec<u8> {
    epath::logical_class_instance(CONNECTION_MANAGER_CLASS, CONNECTION_MANAGER_INSTANCE)
}

/// Builds an I/O connection path naming two Assembly-object connection
/// points: `20 04 2C <o2t_instance> 2C <t2o_instance>`.
///
/// The originator-to-target instance is the assembly the target *consumes*
/// (the originator's outputs); the target-to-originator instance is the one
/// it *produces* (the originator's inputs).
///
/// Note the Connection Point segment type (`0x2C`) rather than the Instance
/// segment type (`0x24`) — an I/O connection binds to a connection point.
/// Vendor EDS files spell this path out literally in their connection
/// macros, which is the surest way to confirm the form a given adapter
/// expects.
#[must_use]
pub fn assembly_connection_path(o2t_instance: u8, t2o_instance: u8) -> Vec<u8> {
    let mut path = Vec::with_capacity(6);
    path.push(LOGICAL_CLASS_8BIT);
    path.push(ASSEMBLY_CLASS);
    path.extend_from_slice(&epath::logical_connection_point(o2t_instance));
    path.extend_from_slice(&epath::logical_connection_point(t2o_instance));
    path
}

/// How a connection's data is addressed on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionType {
    /// No connection in this direction.
    Null,
    /// One producer, many consumers.
    Multicast,
    /// One producer, one consumer.
    PointToPoint,
}

impl ConnectionType {
    /// Returns this type's contribution to the network connection parameter word.
    #[must_use]
    pub fn bits(self) -> u16 {
        match self {
            ConnectionType::Null => 0,
            ConnectionType::Multicast => 1 << 13,
            ConnectionType::PointToPoint => 2 << 13,
        }
    }
}

/// Scheduling priority requested for a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionPriority {
    /// Low priority.
    Low,
    /// High priority.
    High,
    /// Scheduled priority.
    Scheduled,
    /// Urgent priority.
    Urgent,
}

impl ConnectionPriority {
    /// Returns this priority's contribution to the network connection parameter word.
    #[must_use]
    pub fn bits(self) -> u16 {
        match self {
            ConnectionPriority::Low => 0,
            ConnectionPriority::High => 1 << 10,
            ConnectionPriority::Scheduled => 2 << 10,
            ConnectionPriority::Urgent => 3 << 10,
        }
    }
}

/// Whether every packet on a connection is the same size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionSizeType {
    /// Every packet carries exactly the negotiated size.
    Fixed,
    /// Packets may be shorter than the negotiated size.
    Variable,
}

impl ConnectionSizeType {
    /// Returns this size type's contribution to the network connection parameter word.
    #[must_use]
    pub fn bits(self) -> u16 {
        match self {
            ConnectionSizeType::Fixed => 0,
            ConnectionSizeType::Variable => 1 << 9,
        }
    }
}

/// The 16-bit network connection parameters word carried once per direction
/// in a standard ForwardOpen.
///
/// `size` is the **total wire size** for one packet in that direction, not
/// the application payload alone: it counts the application data plus the
/// 2-byte Class 1 sequence count plus, where the direction carries one, the
/// 4-byte 32-bit Run/Idle header. [`crate::class1::connection_size`] does
/// that arithmetic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkConnectionParameters {
    /// Whether the connection tolerates a redundant owner.
    pub redundant_owner: bool,
    /// How the connection's data is addressed.
    pub connection_type: ConnectionType,
    /// Requested scheduling priority.
    pub priority: ConnectionPriority,
    /// Whether every packet is the negotiated size.
    pub size_type: ConnectionSizeType,
    /// Total wire size of one packet in this direction, in bytes.
    pub size: u16,
}

impl NetworkConnectionParameters {
    /// Creates exclusive-owner point-to-point parameters at low priority with
    /// a fixed packet size — the shape an originator uses to own a remote
    /// I/O adapter's assemblies.
    #[must_use]
    pub fn exclusive_owner(size: u16) -> Self {
        Self {
            redundant_owner: false,
            connection_type: ConnectionType::PointToPoint,
            priority: ConnectionPriority::Low,
            size_type: ConnectionSizeType::Fixed,
            size,
        }
    }

    /// Packs the parameters into their 16-bit wire word.
    #[must_use]
    pub fn to_word(self) -> u16 {
        let redundant_owner_bit = if self.redundant_owner { 1 << 15 } else { 0 };
        redundant_owner_bit
            | self.connection_type.bits()
            | self.priority.bits()
            | self.size_type.bits()
            | (self.size & 0x01FF)
    }
}

/// Which end of a connection produces data on the originator's behalf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportDirection {
    /// The originator acts as client (bit clear).
    Client,
    /// The originator acts as server (bit set).
    Server,
}

/// What causes the producing end to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductionTrigger {
    /// Produce on a fixed cycle.
    Cyclic,
    /// Produce when the data changes.
    ChangeOfState,
    /// Produce when the application asks.
    Application,
}

impl ProductionTrigger {
    /// Returns this trigger's contribution to the transport type/trigger byte.
    #[must_use]
    pub fn bits(self) -> u8 {
        match self {
            ProductionTrigger::Cyclic => 0 << 4,
            ProductionTrigger::ChangeOfState => 1 << 4,
            ProductionTrigger::Application => 2 << 4,
        }
    }
}

/// The transport type/trigger byte of a ForwardOpen request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportTypeTrigger {
    /// Which end the originator plays.
    pub direction: TransportDirection,
    /// What causes production.
    pub trigger: ProductionTrigger,
    /// CIP transport class (0-15); Class 1 is cyclic implicit I/O.
    pub transport_class: u8,
}

impl TransportTypeTrigger {
    /// Returns the byte an originator uses for a cyclic Class 1 I/O
    /// connection: direction Client, trigger Cyclic, transport class 1 —
    /// encoding to `0x01`.
    ///
    /// Reading the direction bit as "we produce, therefore we are the
    /// server" yields `0x81` instead, and that value is a trap: bench
    /// testing against a Wago 750-363 showed an adapter will *accept* the
    /// ForwardOpen, and will correctly consume originator-to-target data,
    /// while never producing target-to-originator data at all. The failure
    /// is silent and looks exactly like a dropped or firewalled inbound
    /// datagram. Use `0x01`.
    #[must_use]
    pub fn cyclic_class1_client() -> Self {
        Self {
            direction: TransportDirection::Client,
            trigger: ProductionTrigger::Cyclic,
            transport_class: 1,
        }
    }

    /// Packs the fields into their wire byte.
    #[must_use]
    pub fn to_byte(self) -> u8 {
        let direction_bit = match self.direction {
            TransportDirection::Client => 0,
            TransportDirection::Server => 0x80,
        };
        direction_bit | self.trigger.bits() | (self.transport_class & 0x0F)
    }
}

/// The identifiers that name one connection between an originator and a
/// target.
///
/// A target tells one originator's connections from another's by the vendor
/// id, serial number, and connection serial number together, so all three
/// must stay fixed for a connection's lifetime and must not collide with
/// anything else talking to the same target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionIdentity {
    /// Connection id proposed for the originator-to-target direction. The
    /// ForwardOpen reply's ids are authoritative.
    pub o2t_connection_id: u32,
    /// Connection id proposed for the target-to-originator direction.
    pub t2o_connection_id: u32,
    /// Originator-chosen serial number distinguishing this connection.
    pub connection_serial_number: u16,
    /// The originator's CIP vendor id.
    ///
    /// A product shipping to a customer site should use its ODVA-assigned
    /// vendor id; any distinctive value works on a closed network.
    pub originator_vendor_id: u16,
    /// The originator's device serial number.
    pub originator_serial_number: u32,
}

impl ConnectionIdentity {
    /// Derives a complete identity from one seed, so a caller that wants
    /// reproducible connection identifiers can supply its own.
    #[must_use]
    pub fn from_seed(originator_vendor_id: u16, seed: u32) -> Self {
        Self {
            o2t_connection_id: seed.wrapping_add(1),
            t2o_connection_id: seed.wrapping_add(2),
            connection_serial_number: (seed & 0xFFFF) as u16,
            originator_vendor_id,
            originator_serial_number: seed,
        }
    }

    /// Derives an identity from the current clock.
    ///
    /// Enough when one process opens connections one at a time. A caller
    /// opening several at once, or needing identifiers stable across
    /// restarts, should use [`Self::from_seed`] with a seed it controls.
    #[must_use]
    pub fn from_clock(originator_vendor_id: u16) -> Self {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.subsec_nanos())
            .unwrap_or(0);
        Self::from_seed(originator_vendor_id, seed)
    }
}

/// What one direction of a connection requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionDirection {
    /// Requested packet interval in microseconds. The target may grant a
    /// different interval; pace by the granted one.
    pub rpi_us: u32,
    /// Network connection parameters for this direction.
    pub parameters: NetworkConnectionParameters,
}

impl ConnectionDirection {
    /// Pairs a requested interval with its connection parameters.
    #[must_use]
    pub fn new(rpi_us: u32, parameters: NetworkConnectionParameters) -> Self {
        Self { rpi_us, parameters }
    }
}

/// Every field of a standard ForwardOpen request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardOpenParameters {
    /// Priority and time-tick byte for the unconnected transaction.
    pub priority_time_tick: u8,
    /// Timeout ticks for the unconnected transaction.
    pub timeout_ticks: u8,
    /// Connection id proposed for the originator-to-target direction.
    ///
    /// The reply's ids are authoritative; a target may assign different ones.
    pub o2t_connection_id: u32,
    /// Connection id proposed for the target-to-originator direction.
    pub t2o_connection_id: u32,
    /// Originator-chosen serial number distinguishing this connection.
    pub connection_serial_number: u16,
    /// Originator's CIP vendor id.
    pub originator_vendor_id: u16,
    /// Originator's device serial number.
    pub originator_serial_number: u32,
    /// Watchdog multiplier exponent: the connection times out after
    /// `(4 << multiplier) x API`. Zero therefore means four times the actual
    /// packet interval, not one times it.
    pub connection_timeout_multiplier: u8,
    /// Requested packet interval, originator to target, in microseconds.
    pub o2t_rpi_us: u32,
    /// Network connection parameters, originator to target.
    pub o2t_parameters: NetworkConnectionParameters,
    /// Requested packet interval, target to originator, in microseconds.
    pub t2o_rpi_us: u32,
    /// Network connection parameters, target to originator.
    pub t2o_parameters: NetworkConnectionParameters,
    /// Transport type and production trigger.
    pub transport_type_trigger: TransportTypeTrigger,
    /// Raw connection path bytes; must be word-aligned (even length).
    ///
    /// [`assembly_connection_path`] builds the usual I/O form, but any
    /// path a target documents can be supplied directly.
    pub connection_path: Vec<u8>,
}

impl ForwardOpenParameters {
    /// Creates a cyclic Class 1 request with the default
    /// unconnected-transaction timing and a watchdog multiplier of zero,
    /// which is four times the granted packet interval.
    #[must_use]
    pub fn new(
        connection_path: Vec<u8>,
        identity: ConnectionIdentity,
        o2t: ConnectionDirection,
        t2o: ConnectionDirection,
    ) -> Self {
        Self {
            priority_time_tick: DEFAULT_PRIORITY_TIME_TICK,
            timeout_ticks: DEFAULT_TIMEOUT_TICKS,
            o2t_connection_id: identity.o2t_connection_id,
            t2o_connection_id: identity.t2o_connection_id,
            connection_serial_number: identity.connection_serial_number,
            originator_vendor_id: identity.originator_vendor_id,
            originator_serial_number: identity.originator_serial_number,
            connection_timeout_multiplier: 0,
            o2t_rpi_us: o2t.rpi_us,
            o2t_parameters: o2t.parameters,
            t2o_rpi_us: t2o.rpi_us,
            t2o_parameters: t2o.parameters,
            transport_type_trigger: TransportTypeTrigger::cyclic_class1_client(),
            connection_path,
        }
    }

    /// Checks that the connection path is present and word-aligned.
    ///
    /// # Errors
    ///
    /// Returns an error when the path is empty, has an odd byte length, or
    /// is longer than the one-byte word count can express.
    pub fn validate(&self) -> Result<()> {
        if self.connection_path.is_empty() {
            return Err(ProtocolError::new(
                "invalid ForwardOpen connection path: path must not be empty",
            ));
        }

        if !self.connection_path.len().is_multiple_of(2) {
            return Err(ProtocolError::new(format!(
                "invalid ForwardOpen connection path: length {} is not word-aligned",
                self.connection_path.len()
            )));
        }

        if self.connection_path.len() / 2 > usize::from(u8::MAX) {
            return Err(ProtocolError::new(format!(
                "invalid ForwardOpen connection path: length {} bytes exceeds the 510-byte CIP limit",
                self.connection_path.len()
            )));
        }

        Ok(())
    }

    /// Validates and appends the encoded request body to `buf`.
    ///
    /// # Errors
    ///
    /// Returns an error when [`Self::validate`] rejects the connection path.
    pub fn encode(&self, buf: &mut BytesMut) -> Result<()> {
        self.validate()?;

        let start = buf.len();
        buf.put_u8(self.priority_time_tick);
        buf.put_u8(self.timeout_ticks);
        buf.put_u32_le(self.o2t_connection_id);
        buf.put_u32_le(self.t2o_connection_id);
        buf.put_u16_le(self.connection_serial_number);
        buf.put_u16_le(self.originator_vendor_id);
        buf.put_u32_le(self.originator_serial_number);
        buf.put_u8(self.connection_timeout_multiplier);
        buf.put_slice(&[0u8; 3]); // reserved
        buf.put_u32_le(self.o2t_rpi_us);
        buf.put_u16_le(self.o2t_parameters.to_word());
        buf.put_u32_le(self.t2o_rpi_us);
        buf.put_u16_le(self.t2o_parameters.to_word());
        buf.put_u8(self.transport_type_trigger.to_byte());

        debug_assert_eq!(buf.len() - start, FORWARD_OPEN_FIXED_LEN - 1);

        let path_words = u8::try_from(self.connection_path.len() / 2)
            .expect("validated connection path word count fits in u8");
        buf.put_u8(path_words);
        buf.put_slice(&self.connection_path);

        Ok(())
    }

    /// Encodes the request body into a fresh buffer.
    ///
    /// # Errors
    ///
    /// Returns an error when [`Self::validate`] rejects the connection path.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = BytesMut::with_capacity(FORWARD_OPEN_FIXED_LEN + self.connection_path.len());
        self.encode(&mut buf)?;
        Ok(buf.to_vec())
    }
}

/// A successful ForwardOpen reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardOpenReply {
    /// Connection id the target assigned to the originator-to-target
    /// direction. Authoritative: frame outgoing data with this, not with
    /// whatever the request proposed.
    pub o2t_connection_id: u32,
    /// Connection id the target assigned to the target-to-originator
    /// direction. Incoming datagrams carry this id.
    pub t2o_connection_id: u32,
    /// Connection serial number echoed from the request.
    pub connection_serial_number: u16,
    /// Originator vendor id echoed from the request.
    pub originator_vendor_id: u16,
    /// Originator serial number echoed from the request.
    pub originator_serial_number: u32,
    /// Actual packet interval granted, originator to target, in microseconds.
    /// May differ from the requested interval; pace sending by this.
    pub o2t_api_us: u32,
    /// Actual packet interval granted, target to originator, in microseconds.
    pub t2o_api_us: u32,
    /// Application reply data, if the target attached any.
    pub application_reply: Vec<u8>,
}

impl Decode for ForwardOpenReply {
    fn decode(buf: &mut impl Buf) -> Result<Self> {
        if buf.remaining() < FORWARD_OPEN_REPLY_MIN_LEN {
            return Err(ProtocolError::new(format!(
                "ForwardOpen reply too short: {} bytes, expected at least {FORWARD_OPEN_REPLY_MIN_LEN}",
                buf.remaining()
            )));
        }

        let o2t_connection_id = buf.get_u32_le();
        let t2o_connection_id = buf.get_u32_le();
        let connection_serial_number = buf.get_u16_le();
        let originator_vendor_id = buf.get_u16_le();
        let originator_serial_number = buf.get_u32_le();
        let o2t_api_us = buf.get_u32_le();
        let t2o_api_us = buf.get_u32_le();
        let application_reply_words = buf.get_u8() as usize;
        let _reserved = buf.get_u8();

        let application_reply_len = (application_reply_words * 2).min(buf.remaining());
        let application_reply = buf.copy_to_bytes(application_reply_len).to_vec();

        Ok(Self {
            o2t_connection_id,
            t2o_connection_id,
            connection_serial_number,
            originator_vendor_id,
            originator_serial_number,
            o2t_api_us,
            t2o_api_us,
            application_reply,
        })
    }
}

/// Every field of a ForwardClose request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardCloseParameters {
    /// Priority and time-tick byte for the unconnected transaction.
    pub priority_time_tick: u8,
    /// Timeout ticks for the unconnected transaction.
    pub timeout_ticks: u8,
    /// Connection serial number of the connection being closed.
    pub connection_serial_number: u16,
    /// Originator vendor id of the connection being closed.
    pub originator_vendor_id: u16,
    /// Originator serial number of the connection being closed.
    pub originator_serial_number: u32,
    /// The same connection path the ForwardOpen used.
    pub connection_path: Vec<u8>,
}

impl ForwardCloseParameters {
    /// Creates a ForwardClose for a connection, reusing the identity it was
    /// opened with and the default unconnected-transaction timing.
    ///
    /// The connection serial number should be the one the ForwardOpen reply
    /// echoed back, which is what the target has on record.
    #[must_use]
    pub fn new(identity: ConnectionIdentity, connection_path: Vec<u8>) -> Self {
        Self {
            priority_time_tick: DEFAULT_PRIORITY_TIME_TICK,
            timeout_ticks: DEFAULT_TIMEOUT_TICKS,
            connection_serial_number: identity.connection_serial_number,
            originator_vendor_id: identity.originator_vendor_id,
            originator_serial_number: identity.originator_serial_number,
            connection_path,
        }
    }

    /// Checks that the connection path is present and word-aligned.
    ///
    /// # Errors
    ///
    /// Returns an error when the path is empty, has an odd byte length, or
    /// is longer than the one-byte word count can express.
    pub fn validate(&self) -> Result<()> {
        if self.connection_path.is_empty() {
            return Err(ProtocolError::new(
                "invalid ForwardClose connection path: path must not be empty",
            ));
        }

        if !self.connection_path.len().is_multiple_of(2) {
            return Err(ProtocolError::new(format!(
                "invalid ForwardClose connection path: length {} is not word-aligned",
                self.connection_path.len()
            )));
        }

        if self.connection_path.len() / 2 > usize::from(u8::MAX) {
            return Err(ProtocolError::new(format!(
                "invalid ForwardClose connection path: length {} bytes exceeds the 510-byte CIP limit",
                self.connection_path.len()
            )));
        }

        Ok(())
    }

    /// Validates and appends the encoded request body to `buf`.
    ///
    /// # Errors
    ///
    /// Returns an error when [`Self::validate`] rejects the connection path.
    pub fn encode(&self, buf: &mut BytesMut) -> Result<()> {
        self.validate()?;

        buf.put_u8(self.priority_time_tick);
        buf.put_u8(self.timeout_ticks);
        buf.put_u16_le(self.connection_serial_number);
        buf.put_u16_le(self.originator_vendor_id);
        buf.put_u32_le(self.originator_serial_number);

        let path_words = u8::try_from(self.connection_path.len() / 2)
            .expect("validated connection path word count fits in u8");
        buf.put_u8(path_words);
        buf.put_u8(0); // reserved
        buf.put_slice(&self.connection_path);

        Ok(())
    }

    /// Encodes the request body into a fresh buffer.
    ///
    /// # Errors
    ///
    /// Returns an error when [`Self::validate`] rejects the connection path.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = BytesMut::with_capacity(10 + self.connection_path.len());
        self.encode(&mut buf)?;
        Ok(buf.to_vec())
    }
}

/// A successful ForwardClose reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardCloseReply {
    /// Connection serial number echoed from the request.
    pub connection_serial_number: u16,
    /// Originator vendor id echoed from the request.
    pub originator_vendor_id: u16,
    /// Originator serial number echoed from the request.
    pub originator_serial_number: u32,
    /// Application reply data, if the target attached any.
    pub application_reply: Vec<u8>,
}

impl Decode for ForwardCloseReply {
    fn decode(buf: &mut impl Buf) -> Result<Self> {
        if buf.remaining() < FORWARD_CLOSE_REPLY_MIN_LEN {
            return Err(ProtocolError::new(format!(
                "ForwardClose reply too short: {} bytes, expected at least {FORWARD_CLOSE_REPLY_MIN_LEN}",
                buf.remaining()
            )));
        }

        let connection_serial_number = buf.get_u16_le();
        let originator_vendor_id = buf.get_u16_le();
        let originator_serial_number = buf.get_u32_le();
        let application_reply_words = buf.get_u8() as usize;
        let _reserved = buf.get_u8();

        let application_reply_len = (application_reply_words * 2).min(buf.remaining());
        let application_reply = buf.copy_to_bytes(application_reply_len).to_vec();

        Ok(Self {
            connection_serial_number,
            originator_vendor_id,
            originator_serial_number,
            application_reply,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cip::{CipRequest, CipResponse};
    use crate::test_support::parse_hex;

    /// The bench parameter set that opened a working exclusive-owner
    /// connection to a Wago 750-363 fieldbus coupler: assembly 102 out
    /// (1 byte plus a Run/Idle header), assembly 104 in (10 bytes, no
    /// header), 50 ms in both directions.
    ///
    /// The seed derives the connection identifiers the way the bench
    /// program did, so these vectors are reproducible rather than captured
    /// from one particular run.
    const BENCH_SEED: u32 = 0x1234_5678;
    const BENCH_VENDOR_ID: u16 = 0xC0DE;
    const BENCH_RPI_US: u32 = 50_000;

    fn bench_identity() -> ConnectionIdentity {
        ConnectionIdentity::from_seed(BENCH_VENDOR_ID, BENCH_SEED)
    }

    fn bench_forward_open() -> ForwardOpenParameters {
        ForwardOpenParameters::new(
            assembly_connection_path(102, 104),
            bench_identity(),
            ConnectionDirection::new(
                BENCH_RPI_US,
                NetworkConnectionParameters::exclusive_owner(7),
            ),
            ConnectionDirection::new(
                BENCH_RPI_US,
                NetworkConnectionParameters::exclusive_owner(12),
            ),
        )
    }

    #[test]
    fn identity_from_seed_derives_distinct_connection_ids() {
        let identity = bench_identity();

        assert_eq!(identity.o2t_connection_id, 0x1234_5679);
        assert_eq!(identity.t2o_connection_id, 0x1234_567A);
        assert_eq!(identity.connection_serial_number, 0x5678);
        assert_eq!(identity.originator_vendor_id, 0xC0DE);
        assert_eq!(identity.originator_serial_number, 0x1234_5678);
    }

    #[test]
    fn assembly_connection_path_uses_connection_point_segments() {
        assert_eq!(
            assembly_connection_path(102, 104),
            parse_hex("20 04 2C 66 2C 68")
        );
    }

    #[test]
    fn connection_manager_path_addresses_instance_one() {
        assert_eq!(connection_manager_path(), parse_hex("20 06 24 01"));
    }

    #[test]
    fn exclusive_owner_parameters_pack_to_the_bench_words() {
        // Point-to-point, low priority, fixed size, total size in the low
        // nine bits.
        assert_eq!(
            NetworkConnectionParameters::exclusive_owner(7).to_word(),
            0x4007
        );
        assert_eq!(
            NetworkConnectionParameters::exclusive_owner(12).to_word(),
            0x400C
        );
    }

    #[test]
    fn network_connection_parameter_bits_are_independent() {
        let parameters = NetworkConnectionParameters {
            redundant_owner: true,
            connection_type: ConnectionType::Multicast,
            priority: ConnectionPriority::High,
            size_type: ConnectionSizeType::Variable,
            size: 1,
        };

        assert_eq!(parameters.to_word(), 0x8000 | 0x2000 | 0x0400 | 0x0200 | 1);
    }

    #[test]
    fn cyclic_class1_client_trigger_is_0x01() {
        assert_eq!(TransportTypeTrigger::cyclic_class1_client().to_byte(), 0x01);
    }

    #[test]
    fn server_direction_sets_the_high_bit() {
        // 0x81 is the value a target will accept while never producing any
        // data back; the default must not build it.
        let server = TransportTypeTrigger {
            direction: TransportDirection::Server,
            ..TransportTypeTrigger::cyclic_class1_client()
        };

        assert_eq!(server.to_byte(), 0x81);
    }

    #[test]
    fn forward_open_request_matches_the_bench_bytes() {
        let encoded = bench_forward_open()
            .to_bytes()
            .expect("the bench connection path is valid");

        assert_eq!(
            encoded,
            parse_hex(
                "03 FA 79 56 34 12 7A 56 34 12 78 56 DE C0 78 56 34 12 00 00 00 00
                 50 C3 00 00 07 40 50 C3 00 00 0C 40 01 03 20 04 2C 66 2C 68"
            )
        );
        assert_eq!(encoded.len(), 42);
    }

    #[test]
    fn forward_open_message_router_request_matches_the_bench_bytes() {
        let body = bench_forward_open()
            .to_bytes()
            .expect("the bench connection path is valid");
        let request = CipRequest::new(FORWARD_OPEN, connection_manager_path(), body);

        let mut encoded = BytesMut::new();
        request.encode(&mut encoded).expect("the request encodes");

        assert_eq!(
            encoded.to_vec(),
            parse_hex(
                "54 02 20 06 24 01 03 FA 79 56 34 12 7A 56 34 12 78 56 DE C0 78 56 34 12
                 00 00 00 00 50 C3 00 00 07 40 50 C3 00 00 0C 40 01 03 20 04 2C 66 2C 68"
            )
        );
        assert_eq!(encoded.len(), 48);
    }

    #[test]
    fn forward_close_request_matches_the_bench_bytes() {
        let parameters =
            ForwardCloseParameters::new(bench_identity(), assembly_connection_path(102, 104));
        let body = parameters
            .to_bytes()
            .expect("the bench connection path is valid");

        assert_eq!(
            body,
            parse_hex("03 FA 78 56 DE C0 78 56 34 12 03 00 20 04 2C 66 2C 68")
        );

        let request = CipRequest::new(FORWARD_CLOSE, connection_manager_path(), body);
        let mut encoded = BytesMut::new();
        request.encode(&mut encoded).expect("the request encodes");

        assert_eq!(
            encoded.to_vec(),
            parse_hex("4E 02 20 06 24 01 03 FA 78 56 DE C0 78 56 34 12 03 00 20 04 2C 66 2C 68")
        );
    }

    #[test]
    fn forward_open_rejects_an_odd_length_connection_path() {
        let mut parameters = bench_forward_open();
        parameters.connection_path = vec![0x20, 0x04, 0x2C];

        let error = parameters.to_bytes().expect_err("an odd path is rejected");
        assert!(error.to_string().contains("word-aligned"));
    }

    #[test]
    fn forward_open_reply_decodes_granted_ids_and_intervals() {
        let mut reply = BytesMut::new();
        reply.put_u32_le(0x8001_0001); // O->T id assigned by the target
        reply.put_u32_le(0x387C_B65D); // T->O id assigned by the target
        reply.put_u16_le(0x5678);
        reply.put_u16_le(0xC0DE);
        reply.put_u32_le(0x1234_5678);
        reply.put_u32_le(50_000);
        reply.put_u32_le(50_000);
        reply.put_u8(0); // application reply size, in words
        reply.put_u8(0); // reserved

        let mut bytes = &reply[..];
        let decoded = ForwardOpenReply::decode(&mut bytes).expect("the reply decodes");

        assert_eq!(decoded.o2t_connection_id, 0x8001_0001);
        assert_eq!(decoded.t2o_connection_id, 0x387C_B65D);
        assert_eq!(decoded.connection_serial_number, 0x5678);
        assert_eq!(decoded.originator_vendor_id, 0xC0DE);
        assert_eq!(decoded.originator_serial_number, 0x1234_5678);
        assert_eq!(decoded.o2t_api_us, 50_000);
        assert_eq!(decoded.t2o_api_us, 50_000);
        assert!(decoded.application_reply.is_empty());
    }

    #[test]
    fn forward_open_reply_keeps_application_reply_bytes() {
        let mut reply = BytesMut::new();
        reply.put_u32_le(1);
        reply.put_u32_le(2);
        reply.put_u16_le(3);
        reply.put_u16_le(4);
        reply.put_u32_le(5);
        reply.put_u32_le(6);
        reply.put_u32_le(7);
        reply.put_u8(1); // one word of application reply
        reply.put_u8(0);
        reply.put_slice(&[0xAA, 0xBB]);

        let mut bytes = &reply[..];
        let decoded = ForwardOpenReply::decode(&mut bytes).expect("the reply decodes");

        assert_eq!(decoded.application_reply, vec![0xAA, 0xBB]);
    }

    #[test]
    fn forward_open_reply_rejects_a_truncated_body() {
        let mut bytes = &[0u8; 12][..];
        let error = ForwardOpenReply::decode(&mut bytes).expect_err("a short reply is rejected");
        assert!(error.to_string().contains("too short"));
    }

    #[test]
    fn refused_forward_open_surfaces_status_and_extended_status() {
        // A refused ForwardOpen: reply service 0xD4, general status 0x01
        // (connection failure), carrying one extended status word.
        let raw = parse_hex("D4 00 01 01 00 03");

        let mut bytes = &raw[..];
        let response = CipResponse::decode(&mut bytes).expect("the response decodes");

        assert_eq!(response.service, 0xD4);
        assert_eq!(response.status, 0x01);
        assert_eq!(response.additional_status, vec![0x0300]);
    }

    #[test]
    fn forward_close_reply_decodes_echoed_identifiers() {
        let mut reply = BytesMut::new();
        reply.put_u16_le(0x5678);
        reply.put_u16_le(0xC0DE);
        reply.put_u32_le(0x1234_5678);
        reply.put_u8(0);
        reply.put_u8(0);

        let mut bytes = &reply[..];
        let decoded = ForwardCloseReply::decode(&mut bytes).expect("the reply decodes");

        assert_eq!(decoded.connection_serial_number, 0x5678);
        assert_eq!(decoded.originator_vendor_id, 0xC0DE);
        assert_eq!(decoded.originator_serial_number, 0x1234_5678);
    }
}
