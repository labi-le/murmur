use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use quinn::{ConnectionError, Endpoint, SendStream, VarInt};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::qpack;
use super::*;
use crate::masque::{EcdsaPrivateKey, EcdsaPublicKey, NEXT_PROTO_H3, generate_cert, prepare_tls_config};

/// A loopback round trip takes milliseconds; this only has to be short enough that a missing
/// frame bound fails the test instead of hanging the suite.
const FRAME_TIMEOUT: Duration = Duration::from_secs(10);

/// Pushing the whole preamble budget through the client reads an order of magnitude more
/// frames than the other loop-bound tests, so it gets a bound of its own.
const PREAMBLE_BUDGET_TIMEOUT: Duration = Duration::from_secs(60);

struct TestPair {
    client: Arc<ClientConn>,
    server: quinn::Connection,
    _client_endpoint: Endpoint,
    _server_endpoint: Endpoint,
}

/// A P-256 key in the SEC1 DER the crate's certificate helpers take.
fn private_key() -> EcdsaPrivateKey {
    loop {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
        if let Ok(secret) = p256::SecretKey::from_bytes(&seed.into()) {
            let der = secret.to_sec1_der().expect("encode sec1 der");
            return EcdsaPrivateKey::parse_ec_private_key(&der).expect("parse the key just generated");
        }
    }
}

fn public_key(private: &EcdsaPrivateKey) -> EcdsaPublicKey {
    use murmur_component_ca::keypair::OID_PRIME256V1;
    let secret = p256::SecretKey::from_sec1_der(private.der()).expect("sec1 private key");
    let signing = p256::ecdsa::SigningKey::from(&secret);
    EcdsaPublicKey {
        curve: OID_PRIME256V1.to_vec(),
        point: signing.verifying_key().to_sec1_point(false).as_ref().to_vec(),
    }
}

/// The client under test over a real QUIC connection, with the server side held by the test
/// so it can write what a masque server would.
async fn connect_pair() -> TestPair {
    murmur_testsupport_probe::ensure_test_crypto_provider();

    let server_key = private_key();
    let server_certs: Vec<rustls::pki_types::CertificateDer<'static>> = generate_cert(&server_key)
        .expect("server cert")
        .into_iter()
        .map(rustls::pki_types::CertificateDer::from)
        .collect();
    let server_private =
        rustls::pki_types::PrivateKeyDer::Sec1(rustls::pki_types::PrivateSec1KeyDer::from(server_key.der().to_vec()));
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(server_certs, server_private)
        .expect("build the test server config");
    server_tls.alpn_protocols = vec![NEXT_PROTO_H3.to_vec()];
    let server_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).expect("quinn accepts the server config");
    let server_endpoint = Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(server_crypto)),
        "127.0.0.1:0".parse().expect("loopback address"),
    )
    .expect("bind the server endpoint");
    let addr = server_endpoint.local_addr().expect("the server endpoint has an address");

    let client_key = private_key();
    let tls = prepare_tls_config(&client_key, &public_key(&server_key), "example.com", false)
        .expect("prepare the client tls config");
    let client_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls.config).expect("quinn accepts the client config");
    let client_endpoint =
        Endpoint::client("127.0.0.1:0".parse().expect("loopback address")).expect("bind the client endpoint");
    let server_name = tls.server_name.to_str().into_owned();
    let connecting = client_endpoint
        .connect_with(quinn::ClientConfig::new(Arc::new(client_crypto)), addr, &server_name)
        .expect("dial the server");
    let accepting = async {
        server_endpoint
            .accept()
            .await
            .expect("the server endpoint is still accepting")
            .await
            .expect("the server handshake completes")
    };
    let (client_conn, server_conn) = futures::join!(connecting, accepting);
    let client_conn = client_conn.expect("the client handshake completes");

    let client =
        Transport::new(true, Vec::new()).new_client_conn(client_conn).await.expect("the client connection is created");
    TestPair { client, server: server_conn, _client_endpoint: client_endpoint, _server_endpoint: server_endpoint }
}

#[tokio::test]
async fn unknown_peer_unidirectional_stream_is_stopped_without_closing_the_connection() {
    let pair = connect_pair().await;
    let mut probe = pair.server.open_uni().await.expect("open a GREASE unidirectional stream");
    probe.write_all(&[0x21, 0x00]).await.expect("write the unknown stream type and payload");
    let _ = probe.finish();

    let deadline = tokio::time::Instant::now() + FRAME_TIMEOUT;
    loop {
        assert!(
            pair.client.quic_conn().close_reason().is_none(),
            "the client closed the connection for an unknown peer stream type"
        );
        if pair.server.stats().frame_rx.stop_sending > 0 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "the client did not stop the unknown stream");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(pair.client.quic_conn().close_reason().is_none());
}

/// Starts a server control stream and writes its stream type.
async fn open_control_stream(pair: &TestPair) -> SendStream {
    let mut control = pair.server.open_uni().await.expect("open the server control stream");
    let mut stream_type: Vec<u8> = Vec::new();
    quicvarint::append(&mut stream_type, STREAM_TYPE_CONTROL);
    control.write_all(&stream_type).await.expect("write the control stream type");
    control
}

/// Writes one HTTP/3 frame header declaring `length`, with no payload.
async fn write_frame_header(send: &mut SendStream, frame_type: u64, length: u64) {
    let mut header: Vec<u8> = Vec::new();
    quicvarint::append(&mut header, frame_type);
    quicvarint::append(&mut header, length);
    send.write_all(&header).await.expect("write the frame header");
}

async fn write_headers(send: &mut SendStream, status: &str) {
    let block = qpack::encode_fields(&[(":status".to_owned(), status.to_owned())]);
    let mut frame: Vec<u8> = Vec::new();
    quicvarint::append(&mut frame, FRAME_HEADERS);
    quicvarint::append(&mut frame, block.len() as u64);
    frame.extend_from_slice(&block);
    send.write_all(&frame).await.expect("write the HEADERS frame");
}

/// Opens a request stream and takes the server-side half a masque server would answer on.
/// The request head has to be written first: a QUIC stream only exists for the peer once
/// bytes arrive on it.
async fn open_response_stream(pair: &TestPair) -> (RequestStream, SendStream) {
    let mut stream = pair.client.open_request_stream(None).await.expect("open a request stream");
    let head = RequestHead {
        method: http::Method::CONNECT,
        proto: String::new(),
        host: "example.com".to_owned(),
        header: http::HeaderMap::new(),
        url: http::Uri::from_static("https://example.com"),
    };
    stream.send_request_header(&head).await.expect("write the request head");
    let (send, _recv) = pair.server.accept_bi().await.expect("the server accepts the request stream");
    (stream, send)
}

fn datagram_stream_count(conn: &ClientConn) -> usize {
    conn.datagram_streams.lock().len()
}

#[tokio::test]
async fn a_settings_frame_longer_than_the_cap_closes_the_connection_instead_of_allocating() {
    let pair = connect_pair().await;
    let mut control = open_control_stream(&pair).await;
    write_frame_header(&mut control, FRAME_SETTINGS, 1 << 30).await;

    let closed = timeout(FRAME_TIMEOUT, pair.server.closed())
        .await
        .expect("the client fails closed on a SETTINGS frame past the cap");
    let ConnectionError::ApplicationClosed(app) = closed else {
        panic!("expected an application close, got {closed}");
    };
    assert_eq!(app.error_code, VarInt::from_u32(H3_EXCESSIVE_LOAD));
    assert_eq!(String::from_utf8_lossy(&app.reason), "SETTINGS frame too large");
}

#[tokio::test]
async fn a_settings_frame_within_the_cap_is_parsed() {
    let pair = connect_pair().await;
    let mut control = open_control_stream(&pair).await;
    let mut payload: Vec<u8> = Vec::new();
    quicvarint::append(&mut payload, SETTING_MAX_FIELD_SECTION_SIZE);
    quicvarint::append(&mut payload, 4096);
    write_frame_header(&mut control, FRAME_SETTINGS, payload.len() as u64).await;
    control.write_all(&payload).await.expect("write the SETTINGS payload");

    let settings = timeout(FRAME_TIMEOUT, pair.client.received_settings())
        .await
        .expect("a SETTINGS frame within the cap is accepted");
    assert_eq!(settings.max_field_section_size, 4096);
}

#[tokio::test]
async fn more_informational_responses_than_the_cap_fail_closed() {
    let pair = connect_pair().await;
    let (mut stream, mut server_send) = open_response_stream(&pair).await;
    for _ in 0..=MAX_INTERIM_RESPONSES {
        write_headers(&mut server_send, "103").await;
    }

    let result = timeout(FRAME_TIMEOUT, stream.read_response()).await.expect("the response loop is bounded");
    let err = result.expect_err("an unlimited run of informational responses is rejected");
    assert!(err.to_string().contains("informational responses"), "unexpected error: {err}");
}

#[tokio::test]
async fn a_response_preamble_past_the_cap_fails_closed_without_reading_the_frames() {
    let pair = connect_pair().await;
    let (mut stream, mut server_send) = open_response_stream(&pair).await;
    write_headers(&mut server_send, "103").await;
    write_frame_header(&mut server_send, 0x21, MAX_RESPONSE_PREAMBLE_BYTES).await;

    let result = timeout(FRAME_TIMEOUT, stream.read_response()).await.expect("the response loop is bounded");
    let err = result.expect_err("a preamble past the byte cap is rejected");
    assert!(err.to_string().contains("exceed"), "unexpected error: {err}");
}

/// The largest header a peer can encode for a frame that carries no payload: an 8-byte
/// unknown frame type and a non-minimal 8-byte length of zero.
fn zero_length_unknown_frame() -> Vec<u8> {
    let mut header: Vec<u8> = Vec::new();
    quicvarint::append(&mut header, 1 << 56);
    header.extend_from_slice(&[0xc0, 0, 0, 0, 0, 0, 0, 0]);
    header
}

/// Writes `count` copies of `frame` in chunks, tolerating a peer that has already failed
/// closed.
async fn write_frames(send: &mut SendStream, frame: &[u8], count: u64) {
    let chunk: Vec<u8> = frame.repeat(4096);
    let total = count * frame.len() as u64;
    let mut written = 0u64;
    while written < total {
        let remaining = usize::try_from(total - written).unwrap_or(usize::MAX);
        let part = &chunk[..remaining.min(chunk.len())];
        if send.write_all(part).await.is_err() {
            return;
        }
        written += part.len() as u64;
    }
}

/// A run of zero-length unknown frames costs the peer at least their encoded headers, so a
/// preamble made of nothing but those headers must still trip the byte cap.
#[tokio::test]
async fn a_preamble_of_zero_length_unknown_frames_past_the_cap_fails_closed() {
    let frame = zero_length_unknown_frame();
    assert_eq!(frame.len(), 16, "the widest header a zero-length frame can carry");
    let frames = MAX_RESPONSE_PREAMBLE_BYTES / frame.len() as u64 + 1;

    let pair = connect_pair().await;
    let (mut stream, mut server_send) = open_response_stream(&pair).await;
    let writer = tokio::spawn(async move {
        write_frames(&mut server_send, &frame, frames).await;
        let block = qpack::encode_fields(&[(":status".to_owned(), "200".to_owned())]);
        let mut response: Vec<u8> = Vec::new();
        quicvarint::append(&mut response, FRAME_HEADERS);
        quicvarint::append(&mut response, block.len() as u64);
        response.extend_from_slice(&block);
        let _ = server_send.write_all(&response).await;
    });

    let result = timeout(PREAMBLE_BUDGET_TIMEOUT, stream.read_response()).await.expect("the response loop is bounded");
    let err = result.expect_err("a preamble past the byte cap is rejected");
    assert!(err.to_string().contains("exceed"), "unexpected error: {err}");
    writer.abort();
}

/// The cap on a preamble the client ignores must not reject one that stays under it.
#[tokio::test]
async fn unknown_frames_within_the_cap_precede_the_final_response() {
    let frame = zero_length_unknown_frame();
    let pair = connect_pair().await;
    let (mut stream, mut server_send) = open_response_stream(&pair).await;
    write_frames(&mut server_send, &frame, 8).await;
    write_headers(&mut server_send, "200").await;

    let response = timeout(FRAME_TIMEOUT, stream.read_response()).await.expect("the response arrives");
    assert_eq!(response.expect("a response within the caps").status_code, 200);
}

#[tokio::test]
async fn informational_responses_up_to_the_cap_precede_the_final_response() {
    let pair = connect_pair().await;
    let (mut stream, mut server_send) = open_response_stream(&pair).await;
    for _ in 0..MAX_INTERIM_RESPONSES {
        write_headers(&mut server_send, "103").await;
    }
    write_headers(&mut server_send, "200").await;

    let response = timeout(FRAME_TIMEOUT, stream.read_response()).await.expect("the response arrives");
    assert_eq!(response.expect("a response within the caps").status_code, 200);
}

#[tokio::test]
async fn a_closed_request_stream_releases_its_datagram_routing_entry() {
    let pair = connect_pair().await;
    for _ in 0..8 {
        let stream = pair.client.open_request_stream(None).await.expect("open a request stream");
        assert_eq!(datagram_stream_count(&pair.client), 1, "a live stream owns one routing entry");
        let (_send, _recv, datagrams) = stream.split();
        drop(datagrams);
    }

    assert_eq!(datagram_stream_count(&pair.client), 0, "every closed stream releases its routing entry");
}

#[tokio::test]
async fn dropping_a_request_stream_releases_its_datagram_routing_entry() {
    let pair = connect_pair().await;
    let stream = pair.client.open_request_stream(None).await.expect("open a request stream");
    assert_eq!(datagram_stream_count(&pair.client), 1);

    drop(stream);
    assert_eq!(datagram_stream_count(&pair.client), 0);
}

#[test]
fn pruning_drops_only_the_routing_entries_whose_receiver_is_gone() {
    let mut streams: HashMap<u64, mpsc::Sender<Bytes>> = HashMap::new();
    let (live, _live_receiver) = mpsc::channel::<Bytes>(1);
    let (dead, dead_receiver) = mpsc::channel::<Bytes>(1);
    drop(dead_receiver);
    streams.insert(4, live);
    streams.insert(8, dead);

    assert_eq!(prune_closed_datagram_streams(&mut streams), 1);
    assert_eq!(streams.len(), 1);
    assert!(streams.contains_key(&4));
}
