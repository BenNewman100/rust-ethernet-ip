//! Lifecycle tests for Class 1 implicit I/O and direct explicit messaging,
//! against a minimal scripted adapter on the loopback interface.
//!
//! The fake answers RegisterSession, ForwardOpen, ForwardClose, and one
//! generic CIP service, and echoes one Class 1 datagram back over UDP. It
//! deliberately does not model a real device: its job is to prove the
//! session, connection, and datagram plumbing hangs together, and — most
//! importantly — that explicit requests reach it *unwrapped*, with no
//! Unconnected Send around them.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;

use rust_ethernet_ip::EtherNetIpError;
use rust_ethernet_ip::class1::{
    Class1Config, Class1Connection, DirectSession, DirectionParameters, GET_ATTRIBUTE_SINGLE,
};
use rust_ethernet_ip_protocol::class1::{SequencedAddress, decode_input_datagram};
use rust_ethernet_ip_protocol::connection_manager::{ConnectionIdentity, assembly_connection_path};

const REGISTER_SESSION: u16 = 0x0065;
const UNREGISTER_SESSION: u16 = 0x0066;
const SEND_RR_DATA: u16 = 0x006F;

const FORWARD_OPEN: u8 = 0x54;
const FORWARD_CLOSE: u8 = 0x4E;

const SESSION_HANDLE: u32 = 0x0000_1234;
const GRANTED_O2T_ID: u32 = 0x8001_0001;
const GRANTED_T2O_ID: u32 = 0x387C_B65D;
const GRANTED_API_US: u32 = 50_000;

/// Every explicit request the fake received, in order, as raw Message
/// Router bytes.
type RequestLog = Arc<Mutex<Vec<Vec<u8>>>>;

/// A scripted adapter listening on loopback.
struct FakeAdapter {
    tcp_address: SocketAddr,
    udp_port: u16,
    requests: RequestLog,
}

impl FakeAdapter {
    /// Starts the fake and returns once both sockets are bound.
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback TCP port binds");
        let tcp_address = listener.local_addr().expect("TCP address is readable");

        let udp_socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("loopback UDP port binds");
        let udp_port = udp_socket
            .local_addr()
            .expect("UDP address is readable")
            .port();

        let requests: RequestLog = Arc::new(Mutex::new(Vec::new()));

        let tcp_requests = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let connection_requests = Arc::clone(&tcp_requests);
                tokio::spawn(async move {
                    serve_explicit_session(stream, connection_requests).await;
                });
            }
        });

        tokio::spawn(async move {
            echo_implicit_io(udp_socket).await;
        });

        Self {
            tcp_address,
            udp_port,
            requests,
        }
    }

    /// Returns the service code of each explicit request received so far.
    async fn received_services(&self) -> Vec<u8> {
        let requests = self.requests.lock().await;
        let mut services = Vec::with_capacity(requests.len());
        for request in requests.iter() {
            services.push(request[0]);
        }
        services
    }

    async fn last_request(&self) -> Vec<u8> {
        let requests = self.requests.lock().await;
        requests.last().cloned().expect("a request was received")
    }
}

/// Answers encapsulated explicit requests until the peer disconnects.
async fn serve_explicit_session(mut stream: TcpStream, requests: RequestLog) {
    loop {
        let mut header = [0u8; 24];
        if stream.read_exact(&mut header).await.is_err() {
            return;
        }

        let command = u16::from_le_bytes([header[0], header[1]]);
        let length = u16::from_le_bytes([header[2], header[3]]) as usize;
        let sender_context = &header[12..20];

        let mut body = vec![0u8; length];
        if length > 0 && stream.read_exact(&mut body).await.is_err() {
            return;
        }

        let reply_body = match command {
            REGISTER_SESSION => vec![0x01, 0x00, 0x00, 0x00],
            SEND_RR_DATA => {
                let request = unwrap_unconnected_data_item(&body);
                let reply = build_service_reply(&request);
                requests.lock().await.push(request);
                wrap_unconnected_data_item(&reply)
            }
            UNREGISTER_SESSION => return,
            _ => return,
        };

        let mut reply = Vec::with_capacity(24 + reply_body.len());
        reply.extend_from_slice(&command.to_le_bytes());
        reply.extend_from_slice(&(reply_body.len() as u16).to_le_bytes());
        reply.extend_from_slice(&SESSION_HANDLE.to_le_bytes());
        reply.extend_from_slice(&0u32.to_le_bytes()); // status
        reply.extend_from_slice(sender_context);
        reply.extend_from_slice(&0u32.to_le_bytes()); // options
        reply.extend_from_slice(&reply_body);

        if stream.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// Pulls the Message Router request out of a SendRRData payload.
fn unwrap_unconnected_data_item(body: &[u8]) -> Vec<u8> {
    // interface handle (4) + timeout (2) + item count (2), then items.
    let mut position = 8usize;
    while position + 4 <= body.len() {
        let type_id = u16::from_le_bytes([body[position], body[position + 1]]);
        let length = u16::from_le_bytes([body[position + 2], body[position + 3]]) as usize;
        position += 4;

        if type_id == 0x00B2 {
            return body[position..position + length].to_vec();
        }
        position += length;
    }

    Vec::new()
}

/// Wraps a Message Router reply in the SendRRData item list.
fn wrap_unconnected_data_item(reply: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(16 + reply.len());
    body.extend_from_slice(&0u32.to_le_bytes()); // interface handle
    body.extend_from_slice(&0u16.to_le_bytes()); // timeout
    body.extend_from_slice(&2u16.to_le_bytes()); // item count
    body.extend_from_slice(&0x0000u16.to_le_bytes()); // null address item
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0x00B2u16.to_le_bytes()); // unconnected data item
    body.extend_from_slice(&(reply.len() as u16).to_le_bytes());
    body.extend_from_slice(reply);
    body
}

/// Builds a Message Router reply for one request.
fn build_service_reply(request: &[u8]) -> Vec<u8> {
    let service = request[0];
    let mut reply = vec![service | 0x80, 0x00];

    match service {
        FORWARD_OPEN => {
            reply.extend_from_slice(&[0x00, 0x00]); // success, no extended status
            reply.extend_from_slice(&GRANTED_O2T_ID.to_le_bytes());
            reply.extend_from_slice(&GRANTED_T2O_ID.to_le_bytes());
            reply.extend_from_slice(&0x5678u16.to_le_bytes());
            reply.extend_from_slice(&0xC0DEu16.to_le_bytes());
            reply.extend_from_slice(&0x1234_5678u32.to_le_bytes());
            reply.extend_from_slice(&GRANTED_API_US.to_le_bytes());
            reply.extend_from_slice(&GRANTED_API_US.to_le_bytes());
            reply.push(0); // application reply size, in words
            reply.push(0); // reserved
        }
        FORWARD_CLOSE => {
            reply.extend_from_slice(&[0x00, 0x00]);
            reply.extend_from_slice(&0x5678u16.to_le_bytes());
            reply.extend_from_slice(&0xC0DEu16.to_le_bytes());
            reply.extend_from_slice(&0x1234_5678u32.to_le_bytes());
            reply.push(0);
            reply.push(0);
        }
        GET_ATTRIBUTE_SINGLE => {
            reply.extend_from_slice(&[0x00, 0x00]);
            reply.push(0x08); // the one attribute byte
        }
        _ => {
            // Anything else — an Unconnected Send wrapper included — is
            // refused the way a generic CIP device refuses it.
            reply.extend_from_slice(&[0x08, 0x00]); // service not supported
        }
    }

    reply
}

/// Echoes one Class 1 input frame back for every output datagram received.
async fn echo_implicit_io(socket: UdpSocket) {
    let mut buffer = vec![0u8; 1500];
    let mut sequence: u32 = 0;

    loop {
        let (length, source) = match socket.recv_from(&mut buffer).await {
            Ok(received) => received,
            Err(_) => return,
        };

        // Confirm the originator's datagram parses, then answer with a frame
        // shaped like a 750-363's assembly instance 104.
        if decode_input_datagram(&buffer[..length], true).is_err() {
            continue;
        }

        sequence = sequence.wrapping_add(1);
        let payload: Vec<u8> = vec![0x88, 0x2D, 0x03, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x08];

        let reply = rust_ethernet_ip_protocol::class1::encode_output_datagram(
            SequencedAddress::new(GRANTED_T2O_ID, sequence),
            sequence as u16,
            None,
            &payload,
        );

        if socket.send_to(&reply, source).await.is_err() {
            return;
        }
    }
}

fn bench_config(adapter: &FakeAdapter) -> Class1Config {
    let mut config = Class1Config::new(
        adapter.tcp_address,
        assembly_connection_path(102, 104),
        DirectionParameters::new(50_000, 1, true),
        DirectionParameters::new(50_000, 10, false),
        ConnectionIdentity::from_seed(0xC0DE, 0x1234_5678),
    );

    // Ephemeral local port so concurrent tests never contend for 2222.
    config.local_udp_port = 0;
    config.peer_udp_port = adapter.udp_port;
    config
}

#[tokio::test]
async fn direct_session_sends_requests_without_an_unconnected_send_wrapper() {
    let adapter = FakeAdapter::start().await;

    let mut session = DirectSession::connect(adapter.tcp_address)
        .await
        .expect("the session registers");
    assert_eq!(session.session_handle(), SESSION_HANDLE);

    let value = session
        .get_attribute_single(0x64, 0x01, 0x0B)
        .await
        .expect("the attribute reads");
    assert_eq!(value, vec![0x08]);

    // The request must arrive as a bare Get_Attribute_Single, not wrapped
    // in an Unconnected Send (0x52). This is the whole reason the module
    // exists, so assert the exact bytes.
    let request = adapter.last_request().await;
    assert_eq!(
        request,
        vec![0x0E, 0x03, 0x20, 0x64, 0x24, 0x01, 0x30, 0x0B],
        "explicit requests must reach the target unwrapped"
    );

    session.close().await.expect("the session unregisters");
}

#[tokio::test]
async fn direct_session_maps_a_refused_service_to_a_typed_status_error() {
    let adapter = FakeAdapter::start().await;

    let mut session = DirectSession::connect(adapter.tcp_address)
        .await
        .expect("the session registers");

    // The fake refuses anything it does not script, the way a coupler
    // refuses an Unconnected Send.
    let error = session
        .send_checked_request(0x52, &[0x20, 0x06, 0x24, 0x01], &[])
        .await
        .expect_err("an unsupported service is an error");

    match error {
        EtherNetIpError::CipStatus {
            service,
            general_status,
            additional_status,
        } => {
            assert_eq!(service, 0x52);
            assert_eq!(general_status, 0x08);
            assert!(additional_status.is_empty());
        }
        other => panic!("expected a CipStatus error, got {other:?}"),
    }
}

#[tokio::test]
async fn class1_connection_opens_exchanges_and_closes() {
    let adapter = FakeAdapter::start().await;

    let mut connection = Class1Connection::open(bench_config(&adapter))
        .await
        .expect("the connection opens");

    assert_eq!(connection.o2t_connection_id(), GRANTED_O2T_ID);
    assert_eq!(connection.t2o_connection_id(), GRANTED_T2O_ID);
    assert_eq!(connection.o2t_api_us(), GRANTED_API_US);
    assert_eq!(connection.t2o_api_us(), GRANTED_API_US);

    connection
        .send_output(&[0x00])
        .await
        .expect("the output datagram sends");

    let frame = connection
        .receive_input(Duration::from_secs(5))
        .await
        .expect("the receive succeeds")
        .expect("a frame arrives within the timeout");

    assert_eq!(frame.connection_id, GRANTED_T2O_ID);
    assert_eq!(frame.data.len(), 10);
    assert_eq!(frame.data[9], 0x08);

    connection.close().await.expect("the connection closes");

    assert_eq!(
        adapter.received_services().await,
        vec![FORWARD_OPEN, FORWARD_CLOSE],
        "opening and closing should send exactly one Connection Manager request each"
    );
}

#[tokio::test]
async fn class1_connection_rejects_an_output_of_the_wrong_size() {
    let adapter = FakeAdapter::start().await;

    let mut connection = Class1Connection::open(bench_config(&adapter))
        .await
        .expect("the connection opens");

    let error = connection
        .send_output(&[0x00, 0x01])
        .await
        .expect_err("a two-byte output is rejected on a one-byte connection");
    assert!(error.to_string().contains("opened for 1"));
}

#[tokio::test]
async fn class1_connection_reports_no_frame_when_none_arrives() {
    let adapter = FakeAdapter::start().await;

    let mut connection = Class1Connection::open(bench_config(&adapter))
        .await
        .expect("the connection opens");

    // Nothing was sent, so the fake produces nothing to receive.
    let frame = connection
        .receive_input(Duration::from_millis(50))
        .await
        .expect("the receive succeeds");
    assert!(frame.is_none());
}

#[tokio::test]
async fn class1_connection_reads_objects_while_cyclic_data_flows() {
    let adapter = FakeAdapter::start().await;

    let mut connection = Class1Connection::open(bench_config(&adapter))
        .await
        .expect("the connection opens");

    // The explicit session stays usable for the connection's lifetime —
    // this is how a driver checks a coupler's settings without dropping
    // its I/O connection.
    let value = connection
        .session_mut()
        .get_attribute_single(0x64, 0x01, 0x0B)
        .await
        .expect("the attribute reads");
    assert_eq!(value, vec![0x08]);

    assert_eq!(
        adapter.received_services().await,
        vec![FORWARD_OPEN, GET_ATTRIBUTE_SINGLE]
    );
}
