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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use rust_ethernet_ip::EtherNetIpError;
use rust_ethernet_ip::class1::{
    Class1Config, Class1Connection, Class1SocketHub, DirectSession, DirectionParameters,
    GET_ATTRIBUTE_SINGLE,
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

/// The connection ids one fake adapter grants, so several adapters in one
/// test are told apart the way real couplers are.
#[derive(Debug, Clone, Copy)]
struct GrantedIds {
    o2t: u32,
    t2o: u32,
    /// Byte the adapter stamps into the last position of every frame it
    /// produces, so a test can prove which adapter a frame came from.
    marker: u8,
}

/// Session bookkeeping the fake keeps, so a test can tell how many explicit
/// sessions a lifecycle step opened and whether each was released.
#[derive(Debug, Default)]
struct SessionCounters {
    /// TCP connections accepted on the explicit-messaging port.
    accepted: AtomicUsize,
    /// UnRegisterSession notifications received.
    unregistered: AtomicUsize,
}

/// A scripted adapter listening on loopback.
struct FakeAdapter {
    tcp_address: SocketAddr,
    udp_port: u16,
    requests: RequestLog,
    sessions: Arc<SessionCounters>,
    /// The accept loop, kept so a test can take the explicit port away.
    accept_task: Option<JoinHandle<()>>,
}

impl FakeAdapter {
    /// Starts the fake with the default granted ids.
    async fn start() -> Self {
        Self::start_with_ids(GrantedIds {
            o2t: GRANTED_O2T_ID,
            t2o: GRANTED_T2O_ID,
            marker: 0x08,
        })
        .await
    }

    /// Starts the fake and returns once both sockets are bound.
    async fn start_with_ids(granted: GrantedIds) -> Self {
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
        let sessions = Arc::new(SessionCounters::default());

        let tcp_requests = Arc::clone(&requests);
        let tcp_sessions = Arc::clone(&sessions);
        let accept_task = tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                tcp_sessions.accepted.fetch_add(1, Ordering::SeqCst);
                let connection_requests = Arc::clone(&tcp_requests);
                let connection_sessions = Arc::clone(&tcp_sessions);
                tokio::spawn(async move {
                    serve_explicit_session(
                        stream,
                        connection_requests,
                        connection_sessions,
                        granted,
                    )
                    .await;
                });
            }
        });

        tokio::spawn(async move {
            echo_implicit_io(udp_socket, granted).await;
        });

        Self {
            tcp_address,
            udp_port,
            requests,
            sessions,
            accept_task: Some(accept_task),
        }
    }

    /// Returns how many explicit sessions have been accepted so far.
    fn accepted_session_count(&self) -> usize {
        self.sessions.accepted.load(Ordering::SeqCst)
    }

    /// Returns how many UnRegisterSession notifications have arrived so far.
    fn unregistered_session_count(&self) -> usize {
        self.sessions.unregistered.load(Ordering::SeqCst)
    }

    /// Stops listening for explicit sessions, so further TCP connects to
    /// `tcp_address` are refused. Sessions already accepted keep running,
    /// and the UDP echo is untouched.
    async fn stop_accepting_sessions(&mut self) {
        let Some(accept_task) = self.accept_task.take() else {
            return;
        };

        // Awaiting the aborted task guarantees the listener has been
        // dropped, and with it the port, before the test goes on.
        accept_task.abort();
        let _ = accept_task.await;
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
async fn serve_explicit_session(
    mut stream: TcpStream,
    requests: RequestLog,
    sessions: Arc<SessionCounters>,
    granted: GrantedIds,
) {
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
                let reply = build_service_reply(&request, granted);
                requests.lock().await.push(request);
                wrap_unconnected_data_item(&reply)
            }
            UNREGISTER_SESSION => {
                sessions.unregistered.fetch_add(1, Ordering::SeqCst);
                return;
            }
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
fn build_service_reply(request: &[u8], granted: GrantedIds) -> Vec<u8> {
    let service = request[0];
    let mut reply = vec![service | 0x80, 0x00];

    match service {
        FORWARD_OPEN => {
            reply.extend_from_slice(&[0x00, 0x00]); // success, no extended status
            reply.extend_from_slice(&granted.o2t.to_le_bytes());
            reply.extend_from_slice(&granted.t2o.to_le_bytes());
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
async fn echo_implicit_io(socket: UdpSocket, granted: GrantedIds) {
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
        let payload: Vec<u8> = vec![
            0x88,
            0x2D,
            0x03,
            0x00,
            0x03,
            0x00,
            0x03,
            0x00,
            0x00,
            granted.marker,
        ];

        let reply = rust_ethernet_ip_protocol::class1::encode_output_datagram(
            SequencedAddress::new(granted.t2o, sequence),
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
async fn direct_session_registers_over_a_stream_the_caller_connected() {
    // A caller that bounds or times the TCP connect on its own connects the
    // stream itself, then hands it over for the RegisterSession exchange.
    let adapter = FakeAdapter::start().await;
    let stream = TcpStream::connect(adapter.tcp_address)
        .await
        .expect("the TCP connect succeeds");

    let mut session = DirectSession::from_stream(stream)
        .await
        .expect("the session registers over the caller's stream");
    assert_eq!(session.session_handle(), SESSION_HANDLE);

    let value = session
        .get_attribute_single(0x64, 0x01, 0x0B)
        .await
        .expect("the attribute reads");
    assert_eq!(value, vec![0x08]);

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
async fn class1_connection_releases_its_session_once_open() {
    let adapter = FakeAdapter::start().await;

    let mut connection = Class1Connection::open(bench_config(&adapter))
        .await
        .expect("the connection opens");

    // The session that carried the ForwardOpen is unregistered as soon as
    // the connection is up: a target closes an idle session after its
    // inactivity timeout, so there is nothing to gain by holding it.
    assert_eq!(adapter.accepted_session_count(), 1);
    assert!(
        wait_until(|| adapter.unregistered_session_count() == 1).await,
        "the opening session should be unregistered once the connection is up"
    );

    // The cyclic exchange does not depend on that session in any way.
    connection
        .send_output(&[0x00])
        .await
        .expect("the output datagram sends");
    let frame = connection
        .receive_input(Duration::from_secs(5))
        .await
        .expect("the receive succeeds")
        .expect("a frame arrives with no explicit session open");
    assert_eq!(frame.connection_id, GRANTED_T2O_ID);
}

#[tokio::test]
async fn class1_connection_closes_over_a_fresh_session() {
    let adapter = FakeAdapter::start().await;

    let connection = Class1Connection::open(bench_config(&adapter))
        .await
        .expect("the connection opens");
    assert!(
        wait_until(|| adapter.unregistered_session_count() == 1).await,
        "the opening session should be gone before the close"
    );

    // With the opening session long gone — as it would be after a run
    // longer than the target's inactivity timeout — the close still lands,
    // on a session registered for the purpose.
    connection.close().await.expect("the connection closes");

    assert_eq!(
        adapter.accepted_session_count(),
        2,
        "the ForwardClose should travel on a second, fresh session"
    );
    assert!(
        wait_until(|| adapter.unregistered_session_count() == 2).await,
        "the closing session should be unregistered too"
    );
    assert_eq!(
        adapter.received_services().await,
        vec![FORWARD_OPEN, FORWARD_CLOSE]
    );
}

#[tokio::test]
async fn class1_connection_close_reports_a_refused_session_without_panicking() {
    let mut adapter = FakeAdapter::start().await;
    let hub = Class1SocketHub::bind(0).await.expect("the hub binds");

    let connection = Class1Connection::open_with_hub(config_for(&adapter, 0x5555), hub.handle())
        .await
        .expect("the connection opens");
    assert_eq!(hub.registered_connection_count(), 1);

    // The target has gone away on TCP — powered down, or unreachable —
    // so the close cannot register the session it needs.
    adapter.stop_accepting_sessions().await;

    let error = connection
        .close()
        .await
        .expect_err("a close that cannot reach the target is an error");
    assert!(
        matches!(error, EtherNetIpError::Io(_)),
        "a refused connect should surface as an I/O error, got {error:?}"
    );

    // No ForwardClose was ever sent, and the connection still let go of its
    // routing slot, so the caller can fall back on the target's watchdog.
    assert_eq!(adapter.received_services().await, vec![FORWARD_OPEN]);
    assert_eq!(hub.registered_connection_count(), 0);
}

#[tokio::test]
async fn class1_connection_reads_objects_while_cyclic_data_flows() {
    let adapter = FakeAdapter::start().await;

    let mut connection = Class1Connection::open(bench_config(&adapter))
        .await
        .expect("the connection opens");

    // Explicit work mid-run gets a session of its own — this is how a
    // driver checks a target's settings without touching its I/O
    // connection, which is UDP and knows nothing about the TCP side.
    let mut session = DirectSession::connect(adapter.tcp_address)
        .await
        .expect("a session registers beside the connection");
    let value = session
        .get_attribute_single(0x64, 0x01, 0x0B)
        .await
        .expect("the attribute reads");
    assert_eq!(value, vec![0x08]);
    session.close().await.expect("the session unregisters");

    connection
        .send_output(&[0x00])
        .await
        .expect("the output datagram sends");
    let frame = connection
        .receive_input(Duration::from_secs(5))
        .await
        .expect("the receive succeeds")
        .expect("cyclic data still flows");
    assert_eq!(frame.connection_id, GRANTED_T2O_ID);

    assert_eq!(
        adapter.received_services().await,
        vec![FORWARD_OPEN, GET_ATTRIBUTE_SINGLE]
    );
}

#[tokio::test]
async fn class1_connection_opens_and_closes_over_a_caller_supplied_session() {
    let adapter = FakeAdapter::start().await;
    let hub = Class1SocketHub::bind(0).await.expect("the hub binds");

    // One session carries a settings check, the ForwardOpen, a readback,
    // and the ForwardClose — the shape a driver's connect and shutdown
    // steps take when they have explicit work of their own to do.
    let mut session = DirectSession::connect(adapter.tcp_address)
        .await
        .expect("the session registers");
    session
        .get_attribute_single(0x64, 0x01, 0x0B)
        .await
        .expect("the settings check reads");

    let mut connection =
        Class1Connection::open_over(&mut session, config_for(&adapter, 0x6666), hub.handle())
            .await
            .expect("the connection opens over the caller's session");
    assert_eq!(connection.o2t_connection_id(), GRANTED_O2T_ID);
    assert_eq!(hub.registered_connection_count(), 1);

    connection
        .send_output(&[0x00])
        .await
        .expect("the output datagram sends");
    connection
        .receive_input(Duration::from_secs(5))
        .await
        .expect("the receive succeeds")
        .expect("a frame arrives");

    session
        .get_attribute_single(0x64, 0x01, 0x0B)
        .await
        .expect("the readback reads");
    connection
        .close_over(&mut session)
        .await
        .expect("the connection closes over the caller's session");
    assert_eq!(hub.registered_connection_count(), 0);

    // The caller still owns the session and closes it when it is done.
    assert_eq!(adapter.unregistered_session_count(), 0);
    session.close().await.expect("the session unregisters");
    assert!(wait_until(|| adapter.unregistered_session_count() == 1).await);

    assert_eq!(
        adapter.accepted_session_count(),
        1,
        "everything rode one session"
    );
    assert_eq!(
        adapter.received_services().await,
        vec![
            GET_ATTRIBUTE_SINGLE,
            FORWARD_OPEN,
            GET_ATTRIBUTE_SINGLE,
            FORWARD_CLOSE
        ]
    );
}

/// Builds a config pointing at one adapter, routed through a shared hub.
/// The hub owns the socket, so the local port in the config is unused.
fn config_for(adapter: &FakeAdapter, seed: u32) -> Class1Config {
    let mut config = Class1Config::new(
        adapter.tcp_address,
        assembly_connection_path(102, 104),
        DirectionParameters::new(50_000, 1, true),
        DirectionParameters::new(50_000, 10, false),
        ConnectionIdentity::from_seed(0xC0DE, seed),
    );
    config.peer_udp_port = adapter.udp_port;
    config
}

/// Polls until `condition` holds, so a test never depends on how quickly the
/// hub's receive task is scheduled.
async fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    for _ in 0..200 {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    condition()
}

#[tokio::test]
async fn two_connections_share_one_hub_and_see_only_their_own_frames() {
    // Two couplers, each granting its own connection ids and stamping its
    // own marker byte — the situation a single socket per connection cannot
    // serve, because both would want the same local port.
    let first_adapter = FakeAdapter::start_with_ids(GrantedIds {
        o2t: 0x8001_0001,
        t2o: 0x1111_1111,
        marker: 0xA1,
    })
    .await;
    let second_adapter = FakeAdapter::start_with_ids(GrantedIds {
        o2t: 0x8001_0002,
        t2o: 0x2222_2222,
        marker: 0xB2,
    })
    .await;

    let hub = Class1SocketHub::bind(0).await.expect("the hub binds");

    let mut first =
        Class1Connection::open_with_hub(config_for(&first_adapter, 0x1111), hub.handle())
            .await
            .expect("the first connection opens");
    let mut second =
        Class1Connection::open_with_hub(config_for(&second_adapter, 0x2222), hub.handle())
            .await
            .expect("the second connection opens");

    assert_eq!(first.t2o_connection_id(), 0x1111_1111);
    assert_eq!(second.t2o_connection_id(), 0x2222_2222);
    assert_eq!(hub.registered_connection_count(), 2);

    // Both connections send on the one shared socket, so both adapters
    // answer to the same local port — interleaved on the wire.
    for _ in 0..3 {
        first.send_output(&[0x01]).await.expect("first sends");
        second.send_output(&[0x02]).await.expect("second sends");
    }

    let first_frame = first
        .receive_input(Duration::from_secs(5))
        .await
        .expect("the first receive succeeds")
        .expect("the first connection gets a frame");
    let second_frame = second
        .receive_input(Duration::from_secs(5))
        .await
        .expect("the second receive succeeds")
        .expect("the second connection gets a frame");

    assert_eq!(first_frame.connection_id, 0x1111_1111);
    assert_eq!(
        first_frame.data[9], 0xA1,
        "the first connection must only see the first adapter's frames"
    );

    assert_eq!(second_frame.connection_id, 0x2222_2222);
    assert_eq!(
        second_frame.data[9], 0xB2,
        "the second connection must only see the second adapter's frames"
    );

    assert_eq!(
        hub.unmatched_datagram_count(),
        0,
        "every datagram belonged to a registered connection"
    );

    first.close().await.expect("the first closes");
    second.close().await.expect("the second closes");
    assert_eq!(hub.registered_connection_count(), 0);
}

#[tokio::test]
async fn a_datagram_for_an_unregistered_connection_is_dropped_and_counted() {
    let adapter = FakeAdapter::start_with_ids(GrantedIds {
        o2t: 0x8001_0003,
        t2o: 0x3333_3333,
        marker: 0xC3,
    })
    .await;

    let hub = Class1SocketHub::bind(0).await.expect("the hub binds");
    let hub_port = hub
        .local_addr()
        .expect("the hub address is readable")
        .port();

    let mut connection =
        Class1Connection::open_with_hub(config_for(&adapter, 0x3333), hub.handle())
            .await
            .expect("the connection opens");

    // A stray producer — a coupler still sending on a connection this host
    // has closed, say — aimed at the shared port with an id nobody claims.
    let stray = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("the stray socket binds");
    let stray_datagram = rust_ethernet_ip_protocol::class1::encode_output_datagram(
        SequencedAddress::new(0xDEAD_BEEF, 1),
        1,
        None,
        &[0xFF; 10],
    );
    stray
        .send_to(&stray_datagram, format!("127.0.0.1:{hub_port}"))
        .await
        .expect("the stray datagram sends");

    assert!(
        wait_until(|| hub.unmatched_datagram_count() >= 1).await,
        "the stray datagram should have been counted as unmatched"
    );

    // The registered connection is undisturbed by the stray traffic.
    connection
        .send_output(&[0x00])
        .await
        .expect("the output sends");
    let frame = connection
        .receive_input(Duration::from_secs(5))
        .await
        .expect("the receive succeeds")
        .expect("a frame arrives");

    assert_eq!(frame.connection_id, 0x3333_3333);
    assert_eq!(frame.data[9], 0xC3);
    assert_eq!(hub.unmatched_datagram_count(), 1);
    assert_eq!(hub.registered_connection_count(), 1);

    connection.close().await.expect("the connection closes");
}

#[tokio::test]
async fn dropping_a_connection_releases_its_hub_registration() {
    let adapter = FakeAdapter::start().await;
    let hub = Class1SocketHub::bind(0).await.expect("the hub binds");

    {
        let _connection =
            Class1Connection::open_with_hub(config_for(&adapter, 0x4444), hub.handle())
                .await
                .expect("the connection opens");
        assert_eq!(hub.registered_connection_count(), 1);
    }

    assert_eq!(
        hub.registered_connection_count(),
        0,
        "a connection dropped without close() must not hold a routing slot"
    );
}
