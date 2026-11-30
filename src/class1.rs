//! Class 1 cyclic implicit I/O, and direct explicit messaging for generic
//! CIP devices.
//!
//! [`EipClient`](crate::EipClient) speaks the symbolic tag protocol that
//! Logix controllers expose. Remote-I/O adapters, drives, and other generic
//! CIP devices have no tag database: they expose numbered objects read and
//! written by attribute, and they exchange process data on a Class 1
//! connection — a cyclic stream of UDP datagrams negotiated by a ForwardOpen
//! over the explicit TCP session.
//!
//! This module provides both halves:
//!
//! - [`DirectSession`] — explicit messaging with generic CIP objects.
//! - [`Class1Connection`] — a cyclic implicit I/O connection, negotiated over
//!   a short-lived [`DirectSession`] and carried by UDP alone from then on.
//! - [`Class1SocketHub`] — one shared implicit I/O socket serving several
//!   connections at once.
//!
//! # Explicit sessions are ephemeral
//!
//! The TCP session is needed only to carry the ForwardOpen, the ForwardClose,
//! and any explicit reads or writes. The Class 1 exchange itself is UDP with
//! its own watchdog: it neither notices nor cares whether a TCP session is
//! open, and a target keeps producing for as long as it keeps receiving.
//!
//! A session is also not something a target lets an originator hold idle. The
//! encapsulation layer has an inactivity timeout — the TCP/IP Interface
//! object's "Encapsulation Inactivity Timeout" attribute — after which the
//! target closes a session that has carried nothing; two minutes is a common
//! default. A session held from open to close, and touched only at those two
//! moments, is therefore dead by the time the close needs it.
//!
//! [`Class1Connection`] consequently stores no session.
//! [`Class1Connection::open_with_hub`] registers one for the ForwardOpen and
//! unregisters it as soon as the connection is up;
//! [`Class1Connection::close`] registers a fresh one for the ForwardClose.
//! Callers with explicit work of their own at those moments — a settings check
//! before the ForwardOpen, a readback before the ForwardClose — can supply the
//! session instead through [`Class1Connection::open_over`] and
//! [`Class1Connection::close_over`], so one session carries the whole step.
//!
//! # Why explicit messages here are not wrapped in Unconnected Send
//!
//! An Unconnected Send (service `0x52`) exists to carry a message *through*
//! a routing device to a target further along a CIP path. When the target is
//! the device you already have a session with, there are no hops to route
//! through, and the wrapper is not merely redundant — some devices reject
//! it outright. A Wago 750-363 fieldbus coupler answers a wrapped
//! `Get_Attributes_All` or `Get_Attribute_Single` with general status
//! `0x08`, "Service not supported", while the identical request sent
//! directly as the Message Router payload succeeds immediately.
//!
//! [`DirectSession`] therefore sends every request as a bare Message Router
//! request in the encapsulation's Unconnected Data Item. Callers who need
//! routing through a backplane should use [`EipClient`](crate::EipClient)
//! with a [`RoutePath`](crate::RoutePath) instead.
//!
//! # Sockets
//!
//! Class 1 data flows on UDP port 2222 in both directions. A target decides
//! where to send its produced data at ForwardOpen time and generally uses
//! the well-known port, so [`Class1Config::local_udp_port`] defaults to 2222
//! rather than an ephemeral port.
//!
//! That means every target on a host delivers to the same local port, and
//! only one socket can hold it. Talking to more than one target therefore
//! needs a [`Class1SocketHub`]: it binds the port once and routes each
//! datagram to the right connection by the connection id in the datagram's
//! Sequenced Address Item. [`Class1Connection::open`] is the single-target
//! shortcut and simply keeps a hub of its own.
//!
//! # Example
//!
//! ```no_run
//! use std::net::{IpAddr, Ipv4Addr, SocketAddr};
//! use std::time::Duration;
//!
//! use rust_ethernet_ip::class1::{
//!     Class1Config, Class1Connection, DirectionParameters, EXPLICIT_MESSAGING_PORT,
//! };
//! use rust_ethernet_ip_protocol::connection_manager::{
//!     ConnectionIdentity, assembly_connection_path,
//! };
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let address = SocketAddr::new(
//!         IpAddr::V4(Ipv4Addr::new(192, 168, 1, 90)),
//!         EXPLICIT_MESSAGING_PORT,
//!     );
//!
//!     let config = Class1Config::new(
//!         address,
//!         assembly_connection_path(102, 104),
//!         DirectionParameters::new(50_000, 1, true),
//!         DirectionParameters::new(50_000, 10, false),
//!         ConnectionIdentity::from_clock(0xC0DE),
//!     );
//!
//!     let mut connection = Class1Connection::open(config).await?;
//!
//!     connection.send_output(&[0x00]).await?;
//!     if let Some(frame) = connection.receive_input(Duration::from_millis(200)).await? {
//!         println!("inputs: {:02X?}", frame.data);
//!     }
//!
//!     connection.close().await?;
//!     Ok(())
//! }
//! ```

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use rust_ethernet_ip_protocol::cip::{CipRequest, CipResponse, SendDataRequest};
use rust_ethernet_ip_protocol::class1::{
    self, IMPLICIT_IO_PORT, InputFrame, RUN_IDLE_RUN, SequencedAddress,
};
use rust_ethernet_ip_protocol::connection_manager::{
    self, ConnectionDirection, ConnectionIdentity, FORWARD_CLOSE, FORWARD_OPEN,
    ForwardCloseParameters, ForwardOpenParameters, ForwardOpenReply, NetworkConnectionParameters,
};
use rust_ethernet_ip_protocol::encap::{EncapsulationHeader, REGISTER_SESSION, UNREGISTER_SESSION};
use rust_ethernet_ip_protocol::epath;
use rust_ethernet_ip_protocol::{Decode, Encode};

use crate::error::{EtherNetIpError, Result};

/// Well-known TCP port for EtherNet/IP explicit messaging.
pub const EXPLICIT_MESSAGING_PORT: u16 = 44818;

/// Get_Attributes_All service code.
pub const GET_ATTRIBUTES_ALL: u8 = 0x01;
/// Get_Attribute_Single service code.
pub const GET_ATTRIBUTE_SINGLE: u8 = 0x0E;
/// Set_Attribute_Single service code.
pub const SET_ATTRIBUTE_SINGLE: u8 = 0x10;

/// Unconnected Data Item CPF type id, which carries explicit messages.
const UNCONNECTED_DATA_ITEM: u16 = 0x00B2;

/// Largest Class 1 datagram this module will read in one receive.
const MAX_DATAGRAM_LEN: usize = 1500;

/// How long to wait for a session registration reply.
const REGISTER_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to wait for an explicit request reply.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// What one direction of a Class 1 connection carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectionParameters {
    /// Requested packet interval in microseconds. The target may grant a
    /// different interval; pace by the granted one.
    pub rpi_us: u32,
    /// Application data bytes per packet, excluding the sequence count and
    /// any Run/Idle header.
    pub data_size: u16,
    /// Whether this direction carries a 32-bit Run/Idle header.
    ///
    /// This must match how the target is configured. It is common for an
    /// adapter to want the header on data it consumes and send none on data
    /// it produces.
    pub run_idle_header: bool,
    /// Network connection parameters, defaulting to exclusive-owner
    /// point-to-point at low priority with a fixed size.
    pub network_parameters: NetworkConnectionParameters,
}

impl DirectionParameters {
    /// Creates parameters for one direction, sizing the connection from the
    /// application data size and the Run/Idle header setting.
    #[must_use]
    pub fn new(rpi_us: u32, data_size: u16, run_idle_header: bool) -> Self {
        let size = class1::connection_size(data_size, run_idle_header);
        Self {
            rpi_us,
            data_size,
            run_idle_header,
            network_parameters: NetworkConnectionParameters::exclusive_owner(size),
        }
    }

    /// Returns the total wire size of one packet in this direction.
    #[must_use]
    pub fn connection_size(&self) -> u16 {
        class1::connection_size(self.data_size, self.run_idle_header)
    }

    /// Reduces these parameters to what a ForwardOpen carries for one
    /// direction, dropping the framing detail the request does not encode.
    #[must_use]
    pub fn to_connection_direction(&self) -> ConnectionDirection {
        ConnectionDirection::new(self.rpi_us, self.network_parameters)
    }
}

/// Everything needed to open a Class 1 connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Class1Config {
    /// The target's explicit-messaging address, normally port 44818.
    pub address: SocketAddr,
    /// Raw connection path bytes.
    ///
    /// [`assembly_connection_path`](rust_ethernet_ip_protocol::connection_manager::assembly_connection_path)
    /// builds the usual form naming two assembly connection points.
    pub connection_path: Vec<u8>,
    /// The originator-to-target direction, which the target consumes.
    pub o2t: DirectionParameters,
    /// The target-to-originator direction, which the target produces.
    pub t2o: DirectionParameters,
    /// The identity this originator presents.
    pub identity: ConnectionIdentity,
    /// Watchdog multiplier exponent: the connection times out after
    /// `(4 << multiplier) x` the granted packet interval. Zero, the default,
    /// therefore means four times that interval.
    pub connection_timeout_multiplier: u8,
    /// Local UDP port to bind for implicit I/O. Defaults to 2222, which is
    /// where targets normally send produced data.
    pub local_udp_port: u16,
    /// Target UDP port for implicit I/O. Defaults to 2222.
    pub peer_udp_port: u16,
}

impl Class1Config {
    /// Creates a configuration with the usual watchdog multiplier and the
    /// well-known implicit I/O port on both ends.
    #[must_use]
    pub fn new(
        address: SocketAddr,
        connection_path: Vec<u8>,
        o2t: DirectionParameters,
        t2o: DirectionParameters,
        identity: ConnectionIdentity,
    ) -> Self {
        Self {
            address,
            connection_path,
            o2t,
            t2o,
            identity,
            connection_timeout_multiplier: 0,
            local_udp_port: IMPLICIT_IO_PORT,
            peer_udp_port: IMPLICIT_IO_PORT,
        }
    }
}

/// An explicit-messaging session that sends Message Router requests
/// directly, with no Unconnected Send wrapper.
///
/// See the [module documentation](self) for why the wrapper is omitted.
#[derive(Debug)]
pub struct DirectSession {
    stream: TcpStream,
    session_handle: u32,
    sender_context_counter: u64,
}

impl DirectSession {
    /// Opens a TCP connection to the target and registers a session.
    ///
    /// # Errors
    ///
    /// Returns an error when the connection cannot be made, the reply does
    /// not arrive in time, or the target refuses the registration.
    pub async fn connect(address: SocketAddr) -> Result<Self> {
        let stream = TcpStream::connect(address).await?;
        Self::from_stream(stream).await
    }

    /// Registers a session over a TCP stream the caller already connected.
    ///
    /// [`connect`](Self::connect) is the usual entry point. This one is for
    /// a caller that needs the TCP connect and the RegisterSession exchange
    /// as separate steps: to bound each on its own, or to tell which of the
    /// two stalled.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream cannot be configured, the reply does
    /// not arrive in time, or the target refuses the registration.
    pub async fn from_stream(stream: TcpStream) -> Result<Self> {
        stream.set_nodelay(true)?;

        let mut session = Self {
            stream,
            session_handle: 0,
            sender_context_counter: 1,
        };
        session.register().await?;

        Ok(session)
    }

    /// Returns the session handle the target assigned.
    #[must_use]
    pub fn session_handle(&self) -> u32 {
        self.session_handle
    }

    /// Sends a Message Router request directly and returns the decoded reply.
    ///
    /// The reply is returned whatever its general status; use
    /// [`Self::send_checked_request`] to have a non-zero status become an
    /// error instead.
    ///
    /// # Errors
    ///
    /// Returns an error when the path is malformed, the exchange fails or
    /// times out, or the reply cannot be decoded.
    pub async fn send_message_router_request(
        &mut self,
        service: u8,
        path: &[u8],
        data: &[u8],
    ) -> Result<CipResponse> {
        let request = CipRequest::new(service, path.to_vec(), data.to_vec());
        let mut request_bytes = BytesMut::new();
        request.encode(&mut request_bytes)?;

        let reply = self.send_rr_data(&request_bytes).await?;
        let mut reply_bytes = &reply[..];
        let response = CipResponse::decode(&mut reply_bytes)?;

        Ok(response)
    }

    /// Sends a Message Router request and turns a non-zero general status
    /// into an [`EtherNetIpError::CipStatus`].
    ///
    /// # Errors
    ///
    /// Returns an error when the exchange fails or the target reports a
    /// non-zero general status.
    pub async fn send_checked_request(
        &mut self,
        service: u8,
        path: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let response = self
            .send_message_router_request(service, path, data)
            .await?;

        if response.status != 0 {
            return Err(EtherNetIpError::CipStatus {
                service,
                general_status: response.status,
                additional_status: response.additional_status,
            });
        }

        Ok(response.data)
    }

    /// Reads one attribute of one object instance.
    ///
    /// # Errors
    ///
    /// Returns an error when the exchange fails or the target reports a
    /// non-zero general status.
    pub async fn get_attribute_single(
        &mut self,
        class: u8,
        instance: u8,
        attribute: u8,
    ) -> Result<Vec<u8>> {
        let path = epath::logical_class_instance_attribute(class, instance, attribute);
        self.send_checked_request(GET_ATTRIBUTE_SINGLE, &path, &[])
            .await
    }

    /// Writes one attribute of one object instance.
    ///
    /// # Errors
    ///
    /// Returns an error when the exchange fails or the target reports a
    /// non-zero general status.
    pub async fn set_attribute_single(
        &mut self,
        class: u8,
        instance: u8,
        attribute: u8,
        data: &[u8],
    ) -> Result<()> {
        let path = epath::logical_class_instance_attribute(class, instance, attribute);
        self.send_checked_request(SET_ATTRIBUTE_SINGLE, &path, data)
            .await?;
        Ok(())
    }

    /// Reads every attribute of one object instance as one packed reply.
    ///
    /// The reply's layout is defined per class by the device's
    /// documentation; this returns the bytes unparsed.
    ///
    /// # Errors
    ///
    /// Returns an error when the exchange fails or the target reports a
    /// non-zero general status.
    pub async fn get_attributes_all(&mut self, class: u8, instance: u8) -> Result<Vec<u8>> {
        let path = epath::logical_class_instance(class, instance);
        self.send_checked_request(GET_ATTRIBUTES_ALL, &path, &[])
            .await
    }

    /// Unregisters the session and closes the connection.
    ///
    /// UnRegisterSession is a one-way notification; no reply is expected.
    ///
    /// # Errors
    ///
    /// Returns an error when the notification cannot be written.
    pub async fn close(mut self) -> Result<()> {
        let mut packet = BytesMut::with_capacity(24);
        EncapsulationHeader::new(UNREGISTER_SESSION, 0, self.session_handle).encode(&mut packet);
        self.stream.write_all(&packet).await?;
        Ok(())
    }

    async fn register(&mut self) -> Result<()> {
        let mut packet = BytesMut::with_capacity(28);
        EncapsulationHeader::new(REGISTER_SESSION, 4, 0).encode(&mut packet);
        packet.extend_from_slice(&[0x01, 0x00]); // protocol version 1
        packet.extend_from_slice(&[0x00, 0x00]); // option flags

        self.stream.write_all(&packet).await?;
        let (header, _body) = self.read_reply(REGISTER_TIMEOUT).await?;

        if header.status != 0 {
            return Err(EtherNetIpError::Protocol(format!(
                "RegisterSession failed with encapsulation status 0x{:08X}",
                header.status
            )));
        }

        self.session_handle = header.session_handle;
        tracing::debug!(
            session_handle = format_args!("0x{:08X}", self.session_handle),
            "registered direct CIP session"
        );

        Ok(())
    }

    /// Sends one Message Router request inside SendRRData and returns the
    /// Unconnected Data Item from the reply.
    async fn send_rr_data(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        let mut payload = BytesMut::new();
        SendDataRequest::unconnected(request).encode(&mut payload);

        let sender_context = self.next_sender_context();
        let payload_len = u16::try_from(payload.len()).map_err(|_| {
            EtherNetIpError::Protocol(format!(
                "SendRRData payload of {} bytes exceeds the encapsulation length field",
                payload.len()
            ))
        })?;

        let mut packet = BytesMut::with_capacity(24 + payload.len());
        EncapsulationHeader::send_rr_data_with_context(
            payload_len,
            self.session_handle,
            sender_context,
        )
        .encode(&mut packet);
        packet.extend_from_slice(&payload);

        self.stream.write_all(&packet).await?;
        let (header, body) = self.read_reply(REQUEST_TIMEOUT).await?;

        if header.sender_context != sender_context {
            return Err(EtherNetIpError::Protocol(format!(
                "SendRRData sender context mismatch: expected {sender_context:02X?}, got {:02X?}",
                header.sender_context
            )));
        }

        if header.status != 0 {
            return Err(EtherNetIpError::Protocol(format!(
                "SendRRData failed with encapsulation status 0x{:08X}",
                header.status
            )));
        }

        let mut body_bytes = &body[..];
        let reply = SendDataRequest::decode(&mut body_bytes)?;

        // A ForwardOpen reply commonly carries socket-address items beyond
        // the message reply, so select the data item by type rather than by
        // position.
        for item in reply.items {
            if item.type_id == UNCONNECTED_DATA_ITEM {
                return Ok(item.data);
            }
        }

        Err(EtherNetIpError::Protocol(
            "SendRRData reply carried no Unconnected Data Item (0x00B2)".to_string(),
        ))
    }

    async fn read_reply(&mut self, wait: Duration) -> Result<(EncapsulationHeader, Vec<u8>)> {
        let mut header_bytes = [0u8; 24];
        match timeout(wait, self.stream.read_exact(&mut header_bytes)).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => return Err(EtherNetIpError::Io(error)),
            Err(_) => return Err(EtherNetIpError::Timeout(wait)),
        }

        let mut header_slice = &header_bytes[..];
        let header = EncapsulationHeader::decode(&mut header_slice)?;

        let mut body = vec![0u8; header.length as usize];
        if !body.is_empty() {
            match timeout(wait, self.stream.read_exact(&mut body)).await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => return Err(EtherNetIpError::Io(error)),
                Err(_) => return Err(EtherNetIpError::Timeout(wait)),
            }
        }

        Ok((header, body))
    }

    fn next_sender_context(&mut self) -> [u8; 8] {
        let value = self.sender_context_counter;
        self.sender_context_counter = self.sender_context_counter.wrapping_add(1);
        value.to_le_bytes()
    }
}

/// One connection's routing entry inside a hub.
#[derive(Debug)]
struct Registration {
    frames: watch::Sender<Option<InputFrame>>,
    run_idle_header: bool,
}

/// State shared between a hub, its receive task, and every handle.
#[derive(Debug)]
struct HubState {
    socket: Arc<UdpSocket>,
    connections: Mutex<HashMap<u32, Registration>>,
    unmatched_datagrams: AtomicU64,
}

/// One UDP socket shared by every Class 1 connection on this host, routing
/// each inbound datagram to the connection it belongs to.
///
/// Targets send their produced data to the well-known implicit I/O port
/// (2222) on the originator, so several targets all deliver to the same
/// local port. Binding a socket per connection therefore does not work past
/// the first one. The hub binds that port once and demultiplexes by the
/// target-to-originator connection id in each datagram's Sequenced Address
/// Item, which is unique per connection.
///
/// The hub owns the socket and a background receive task; connections hold
/// [`Class1SocketHandle`]s. Dropping the hub stops the task, so keep it
/// alive for as long as any connection using it.
///
/// # Example
///
/// ```no_run
/// use rust_ethernet_ip::class1::{Class1Connection, Class1SocketHub};
/// # use rust_ethernet_ip::class1::Class1Config;
/// # async fn run(first: Class1Config, second: Class1Config) -> Result<(), Box<dyn std::error::Error>> {
/// let hub = Class1SocketHub::bind(2222).await?;
///
/// let coupler_a = Class1Connection::open_with_hub(first, hub.handle()).await?;
/// let coupler_b = Class1Connection::open_with_hub(second, hub.handle()).await?;
/// # let _ = (coupler_a, coupler_b);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Class1SocketHub {
    state: Arc<HubState>,
    receive_task: JoinHandle<()>,
}

impl Class1SocketHub {
    /// Binds the given UDP port on every interface and starts routing.
    ///
    /// Pass 2222 for the well-known implicit I/O port, or 0 for an ephemeral
    /// port when a target is known to send elsewhere, as in tests.
    ///
    /// # Errors
    ///
    /// Returns an error when the port cannot be bound.
    pub async fn bind(port: u16) -> Result<Self> {
        let socket = UdpSocket::bind(("0.0.0.0", port)).await?;
        Ok(Self::from_socket(socket))
    }

    /// Binds a specific local address and starts routing.
    ///
    /// # Errors
    ///
    /// Returns an error when the address cannot be bound.
    pub async fn bind_to(address: SocketAddr) -> Result<Self> {
        let socket = UdpSocket::bind(address).await?;
        Ok(Self::from_socket(socket))
    }

    fn from_socket(socket: UdpSocket) -> Self {
        let state = Arc::new(HubState {
            socket: Arc::new(socket),
            connections: Mutex::new(HashMap::new()),
            unmatched_datagrams: AtomicU64::new(0),
        });

        let receive_state = Arc::clone(&state);
        let receive_task = tokio::spawn(async move {
            route_inbound_datagrams(receive_state).await;
        });

        Self {
            state,
            receive_task,
        }
    }

    /// Returns a handle connections use to send and to register.
    #[must_use]
    pub fn handle(&self) -> Class1SocketHandle {
        Class1SocketHandle {
            state: Arc::clone(&self.state),
        }
    }

    /// Returns the local address the shared socket is bound to.
    ///
    /// # Errors
    ///
    /// Returns an error when the socket's address cannot be read.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.state.socket.local_addr()?)
    }

    /// Returns how many datagrams arrived naming a connection id no
    /// registered connection claims.
    ///
    /// A steadily rising count usually means a target is still producing on
    /// a connection this host thinks it closed.
    #[must_use]
    pub fn unmatched_datagram_count(&self) -> u64 {
        self.state.unmatched_datagrams.load(Ordering::Relaxed)
    }

    /// Returns how many connections are currently registered for routing.
    #[must_use]
    pub fn registered_connection_count(&self) -> usize {
        match self.state.connections.lock() {
            Ok(connections) => connections.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }
}

impl Drop for Class1SocketHub {
    fn drop(&mut self) {
        self.receive_task.abort();
    }
}

/// A cloneable handle to a [`Class1SocketHub`]'s shared socket.
#[derive(Debug, Clone)]
pub struct Class1SocketHandle {
    state: Arc<HubState>,
}

impl Class1SocketHandle {
    /// Sends one datagram to a target over the shared socket.
    ///
    /// # Errors
    ///
    /// Returns an error when the socket fails.
    pub async fn send_to(&self, peer: SocketAddr, datagram: &[u8]) -> Result<()> {
        self.state.socket.send_to(datagram, peer).await?;
        Ok(())
    }

    /// Routes datagrams carrying `t2o_connection_id` to the returned
    /// receiver, stripping `run_idle_header` bytes from each payload.
    ///
    /// Registering an id that is already registered replaces the previous
    /// entry, which orphans the earlier receiver.
    #[must_use]
    pub fn register(&self, t2o_connection_id: u32, run_idle_header: bool) -> Class1FrameReceiver {
        let (sender, receiver) = watch::channel(None);

        let mut connections = match self.state.connections.lock() {
            Ok(connections) => connections,
            Err(poisoned) => poisoned.into_inner(),
        };
        connections.insert(
            t2o_connection_id,
            Registration {
                frames: sender,
                run_idle_header,
            },
        );

        Class1FrameReceiver { frames: receiver }
    }

    /// Stops routing datagrams for a connection id.
    pub fn unregister(&self, t2o_connection_id: u32) {
        let mut connections = match self.state.connections.lock() {
            Ok(connections) => connections,
            Err(poisoned) => poisoned.into_inner(),
        };
        connections.remove(&t2o_connection_id);
    }

    /// Returns how many connections are currently registered for routing.
    #[must_use]
    pub fn registered_connection_count(&self) -> usize {
        match self.state.connections.lock() {
            Ok(connections) => connections.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// Returns the local address the shared socket is bound to.
    ///
    /// # Errors
    ///
    /// Returns an error when the socket's address cannot be read.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.state.socket.local_addr()?)
    }
}

/// One connection's stream of input frames from a hub.
///
/// The channel holds the latest frame only: a slow reader sees the newest
/// values rather than a backlog of stale ones, which is what cyclic process
/// data wants. A frame overwritten before it was read is simply skipped, and
/// the sequence number on each frame lets a caller measure that.
#[derive(Debug)]
pub struct Class1FrameReceiver {
    frames: watch::Receiver<Option<InputFrame>>,
}

impl Class1FrameReceiver {
    /// Waits up to `wait` for the next frame this connection has not seen.
    ///
    /// Returns `None` when nothing new arrived in time, or when the hub has
    /// shut down.
    pub async fn receive(&mut self, wait: Duration) -> Option<InputFrame> {
        match timeout(wait, self.frames.changed()).await {
            Ok(Ok(())) => self.frames.borrow_and_update().clone(),
            // The hub was dropped, so no further frames can arrive.
            Ok(Err(_)) => None,
            Err(_) => None,
        }
    }
}

/// Reads the shared socket forever, handing each datagram to the connection
/// its address item names.
async fn route_inbound_datagrams(state: Arc<HubState>) {
    let mut buffer = vec![0u8; MAX_DATAGRAM_LEN];

    loop {
        let received = match state.socket.recv_from(&mut buffer).await {
            Ok((length, _source)) => length,
            Err(error) => {
                tracing::debug!(%error, "Class 1 socket receive failed, stopping the hub");
                return;
            }
        };

        let (address, payload) = match class1::decode_input_parts(&buffer[..received]) {
            Ok(parts) => parts,
            Err(error) => {
                tracing::debug!(%error, "skipping undecodable Class 1 datagram");
                continue;
            }
        };

        // Look up the connection and build the frame while holding the lock,
        // so the run/idle setting used is the registered one. No await here,
        // and `send` on a watch channel never blocks.
        let connections = match state.connections.lock() {
            Ok(connections) => connections,
            Err(poisoned) => poisoned.into_inner(),
        };

        let Some(registration) = connections.get(&address.connection_id) else {
            drop(connections);
            state.unmatched_datagrams.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                connection_id = format_args!("0x{:08X}", address.connection_id),
                "dropping Class 1 datagram for an unregistered connection"
            );
            continue;
        };

        match InputFrame::from_parts(address, &payload, registration.run_idle_header) {
            Ok(frame) => {
                // Ignoring the result: a closed receiver only means the
                // connection went away, and unregistration handles that.
                let _ = registration.frames.send(Some(frame));
            }
            Err(error) => {
                tracing::debug!(%error, "skipping malformed Class 1 payload");
            }
        }
    }
}

/// A live Class 1 cyclic implicit I/O connection.
///
/// No explicit session is held while the connection is up. The cyclic
/// exchange runs on UDP and outlives any TCP session — see the
/// [module documentation](self#explicit-sessions-are-ephemeral) — so
/// opening and closing each register a session of their own for the one
/// Connection Manager request they need, or run over one the caller supplies.
/// To read or write the target's objects while cyclic data flows, open a
/// [`DirectSession`] to the same target; the connection is unaffected.
///
/// This type does not pace anything itself. A caller sends one output
/// datagram per cycle at [`Self::o2t_api_us`] and reads inputs as they
/// arrive; the target drops the connection if output stops for longer than
/// its watchdog allows.
#[derive(Debug)]
pub struct Class1Connection {
    socket: Class1SocketHandle,
    frames: Class1FrameReceiver,
    /// Set only when [`Class1Connection::open`] created a hub for this one
    /// connection; held so its receive task lives as long as the connection.
    owned_hub: Option<Class1SocketHub>,
    /// The target's explicit-messaging address, where [`Class1Connection::close`]
    /// registers the session that carries the ForwardClose.
    target_address: SocketAddr,
    peer: SocketAddr,
    connection_path: Vec<u8>,
    identity: ConnectionIdentity,
    o2t_connection_id: u32,
    t2o_connection_id: u32,
    connection_serial_number: u16,
    o2t_api_us: u32,
    t2o_api_us: u32,
    o2t_run_idle_header: bool,
    o2t_data_size: u16,
    sequence_number: u32,
    sequence_count: u16,
}

impl Drop for Class1Connection {
    fn drop(&mut self) {
        // A connection dropped without close() must still stop consuming a
        // routing slot on a shared hub.
        self.socket.unregister(self.t2o_connection_id);
    }
}

impl Class1Connection {
    /// Opens a connection that owns its own socket.
    ///
    /// Binds [`Class1Config::local_udp_port`] for this connection alone. Use
    /// [`Self::open_with_hub`] instead when a host talks to more than one
    /// target, because every target sends to the same well-known local port
    /// and only one socket can hold it.
    ///
    /// # Errors
    ///
    /// Returns an error when the local UDP port cannot be bound, the session
    /// cannot be registered, the target refuses the ForwardOpen, or the
    /// reply cannot be decoded.
    pub async fn open(config: Class1Config) -> Result<Self> {
        let hub = Class1SocketHub::bind(config.local_udp_port).await?;
        let mut connection = Self::open_with_hub(config, hub.handle()).await?;
        connection.owned_hub = Some(hub);
        Ok(connection)
    }

    /// Opens a connection that shares a hub's socket with other connections.
    ///
    /// The hub owns the socket, so [`Class1Config::local_udp_port`] is
    /// ignored. The hub must outlive the connection.
    ///
    /// A session is registered with the target for the ForwardOpen and
    /// unregistered once the connection is up; nothing about it is kept. Use
    /// [`Self::open_over`] to run the ForwardOpen over a session already open
    /// for other explicit work.
    ///
    /// # Errors
    ///
    /// Returns an error when the session cannot be registered, the target
    /// refuses the ForwardOpen, or the reply cannot be decoded.
    pub async fn open_with_hub(config: Class1Config, socket: Class1SocketHandle) -> Result<Self> {
        let mut session = DirectSession::connect(config.address).await?;
        let opened = Self::open_over(&mut session, config, socket).await;

        // The connection is up (or refused) either way; the session has done
        // its only job. Closing the TCP stream releases it on the target even
        // if the notification itself cannot be written, so that failure is
        // not worth failing an established connection over.
        if let Err(error) = session.close().await {
            tracing::debug!(%error, "UnRegisterSession after ForwardOpen failed");
        }

        opened
    }

    /// Opens a connection over a session the caller already holds, sharing a
    /// hub's socket with other connections.
    ///
    /// This is [`Self::open_with_hub`] without the session it registers: the
    /// ForwardOpen goes out on `session`, which the caller keeps and remains
    /// responsible for closing. [`Class1Config::address`] is still recorded —
    /// it names the UDP peer and is where [`Self::close`] connects — so it
    /// should be the target `session` is connected to.
    ///
    /// Routing starts once the target has granted a connection id, which is
    /// the earliest moment that id is known.
    ///
    /// # Errors
    ///
    /// Returns an error when the target refuses the ForwardOpen or the reply
    /// cannot be decoded.
    pub async fn open_over(
        session: &mut DirectSession,
        config: Class1Config,
        socket: Class1SocketHandle,
    ) -> Result<Self> {
        let mut parameters = ForwardOpenParameters::new(
            config.connection_path.clone(),
            config.identity,
            config.o2t.to_connection_direction(),
            config.t2o.to_connection_direction(),
        );
        parameters.connection_timeout_multiplier = config.connection_timeout_multiplier;

        let body = parameters.to_bytes()?;
        let path = connection_manager::connection_manager_path();
        let reply_bytes = session
            .send_checked_request(FORWARD_OPEN, &path, &body)
            .await?;

        let mut reply_slice = &reply_bytes[..];
        let reply = ForwardOpenReply::decode(&mut reply_slice)?;

        tracing::info!(
            o2t_connection_id = format_args!("0x{:08X}", reply.o2t_connection_id),
            t2o_connection_id = format_args!("0x{:08X}", reply.t2o_connection_id),
            o2t_api_us = reply.o2t_api_us,
            t2o_api_us = reply.t2o_api_us,
            "Class 1 connection open"
        );

        let frames = socket.register(reply.t2o_connection_id, config.t2o.run_idle_header);
        let peer = SocketAddr::new(config.address.ip(), config.peer_udp_port);

        Ok(Self {
            socket,
            frames,
            owned_hub: None,
            target_address: config.address,
            peer,
            connection_path: config.connection_path,
            identity: config.identity,
            o2t_connection_id: reply.o2t_connection_id,
            t2o_connection_id: reply.t2o_connection_id,
            connection_serial_number: reply.connection_serial_number,
            o2t_api_us: reply.o2t_api_us,
            t2o_api_us: reply.t2o_api_us,
            o2t_run_idle_header: config.o2t.run_idle_header,
            o2t_data_size: config.o2t.data_size,
            sequence_number: 0,
            sequence_count: 0,
        })
    }

    /// Sends one output datagram, advancing both sequence counters.
    ///
    /// The Run/Idle header, where this connection's originator-to-target
    /// direction carries one, is set to "run".
    ///
    /// # Errors
    ///
    /// Returns an error when `data` is not the size the connection was
    /// opened for, or when the datagram cannot be sent.
    pub async fn send_output(&mut self, data: &[u8]) -> Result<()> {
        if data.len() != usize::from(self.o2t_data_size) {
            return Err(EtherNetIpError::Protocol(format!(
                "Class 1 output is {} bytes but the connection was opened for {}",
                data.len(),
                self.o2t_data_size
            )));
        }

        self.sequence_number = self.sequence_number.wrapping_add(1);
        self.sequence_count = self.sequence_count.wrapping_add(1);

        let run_idle = if self.o2t_run_idle_header {
            Some(RUN_IDLE_RUN)
        } else {
            None
        };

        let datagram = class1::encode_output_datagram(
            SequencedAddress::new(self.o2t_connection_id, self.sequence_number),
            self.sequence_count,
            run_idle,
            data,
        );

        self.socket.send_to(self.peer, &datagram).await?;
        Ok(())
    }

    /// Waits up to `wait` for the next input frame on this connection.
    ///
    /// Returns `Ok(None)` when nothing new arrived in time. Frames for other
    /// connections sharing the socket never appear here: the hub routes by
    /// connection id before this is reached.
    ///
    /// Only the newest frame is held, so a caller reading more slowly than
    /// the target produces sees the freshest values rather than a backlog.
    /// Datagrams that cannot be decoded are logged and dropped by the hub,
    /// since a cyclic connection should ride out one bad frame.
    ///
    /// # Errors
    ///
    /// Returns `Ok(None)` rather than an error in every ordinary case. The
    /// `Result` is kept so a future transport failure can surface here
    /// without a breaking signature change.
    pub async fn receive_input(&mut self, wait: Duration) -> Result<Option<InputFrame>> {
        Ok(self.frames.receive(wait).await)
    }

    /// Returns the connection id the target assigned to outgoing data.
    #[must_use]
    pub fn o2t_connection_id(&self) -> u32 {
        self.o2t_connection_id
    }

    /// Returns the connection id incoming data carries.
    #[must_use]
    pub fn t2o_connection_id(&self) -> u32 {
        self.t2o_connection_id
    }

    /// Returns the granted outgoing packet interval in microseconds, which
    /// is the rate output should be sent at.
    #[must_use]
    pub fn o2t_api_us(&self) -> u32 {
        self.o2t_api_us
    }

    /// Returns the granted incoming packet interval in microseconds.
    #[must_use]
    pub fn t2o_api_us(&self) -> u32 {
        self.t2o_api_us
    }

    /// Returns the connection serial number the target echoed.
    #[must_use]
    pub fn connection_serial_number(&self) -> u16 {
        self.connection_serial_number
    }

    /// Returns the local address the implicit I/O socket is bound to.
    ///
    /// # Errors
    ///
    /// Returns an error when the socket's address cannot be read.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Closes the connection with a ForwardClose over a fresh session.
    ///
    /// A session is registered with the target for the one request and
    /// unregistered afterwards. Use [`Self::close_over`] to send the
    /// ForwardClose on a session already open for other explicit work, such
    /// as a readback confirming the outputs before they are released.
    ///
    /// A target that is simply abandoned holds its last commanded outputs
    /// until its watchdog expires, and what happens then depends on how it
    /// is configured. Command safe output values and confirm them before
    /// calling this.
    ///
    /// # Errors
    ///
    /// Returns an error when the target cannot be reached, or when the
    /// ForwardClose fails or is refused. The session, once registered, is
    /// unregistered either way; the connection stops receiving either way.
    pub async fn close(self) -> Result<()> {
        let mut session = DirectSession::connect(self.target_address).await?;
        let close_result = self.close_over(&mut session).await;

        // Unregister regardless, so a refused ForwardClose does not also
        // leak the TCP session.
        let unregister_result = session.close().await;

        close_result?;
        unregister_result
    }

    /// Closes the connection with a ForwardClose over a session the caller
    /// already holds.
    ///
    /// The caller keeps `session` and remains responsible for closing it.
    /// See [`Self::close`] for what to do before calling this.
    ///
    /// # Errors
    ///
    /// Returns an error when the ForwardClose fails or is refused. The
    /// connection stops receiving either way.
    pub async fn close_over(self, session: &mut DirectSession) -> Result<()> {
        // The target has the serial number it echoed at open time on
        // record, so close against that rather than what was proposed.
        let identity = ConnectionIdentity {
            connection_serial_number: self.connection_serial_number,
            ..self.identity
        };
        let parameters = ForwardCloseParameters::new(identity, self.connection_path.clone());
        let body = parameters.to_bytes()?;
        let path = connection_manager::connection_manager_path();

        let close_result = session
            .send_checked_request(FORWARD_CLOSE, &path, &body)
            .await;

        // Stop routing for this connection whatever the close returned, so a
        // target that keeps producing is counted as unmatched rather than
        // filling a channel nobody reads.
        self.socket.unregister(self.t2o_connection_id);

        close_result?;
        Ok(())
    }
}
