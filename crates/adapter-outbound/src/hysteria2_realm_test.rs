use async_trait::async_trait;
use murmur_common_net::io::{Datagram, Stream};
use murmur_component::dialer::dialer as component_dialer;

use super::*;

fn punch_metadata(nonce: u8, key: u8) -> PunchMetadata {
    PunchMetadata { nonce: [nonce; PUNCH_NONCE_LENGTH], obfuscation_key: [key; PUNCH_KEY_LENGTH] }
}

#[test]
fn punch_packets_carry_the_type_and_nonce_under_the_key() {
    let metadata = punch_metadata(7, 3);
    let hello = encode_punch_packet(PUNCH_HELLO, &metadata);
    assert!(hello.len() >= PUNCH_SALT_LENGTH + PUNCH_MIN_BODY_SIZE);
    assert!(hello.len() <= PUNCH_SALT_LENGTH + PUNCH_MIN_BODY_SIZE + PUNCH_MAX_PADDING);
    assert_eq!(decode_punch_packet(&hello, &metadata).expect("our own hello decodes"), PUNCH_HELLO);
    let ack = encode_punch_packet(PUNCH_ACK, &metadata);
    assert_eq!(decode_punch_packet(&ack, &metadata).expect("our own ack decodes"), PUNCH_ACK);

    assert_eq!(
        decode_punch_packet(&hello, &punch_metadata(7, 4)).expect_err("a foreign key").to_string(),
        "magic mismatch"
    );
    assert_eq!(
        decode_punch_packet(&hello, &punch_metadata(8, 3)).expect_err("a foreign nonce").to_string(),
        "nonce mismatch"
    );
}

#[test]
fn punch_packets_reject_lengths_outside_the_encoding() {
    let metadata = punch_metadata(1, 2);
    let short = vec![0u8; PUNCH_SALT_LENGTH + PUNCH_MIN_BODY_SIZE - 1];
    assert_eq!(decode_punch_packet(&short, &metadata).expect_err("too short").to_string(), "packet too short");
    let long = vec![0u8; PUNCH_SALT_LENGTH + PUNCH_MIN_BODY_SIZE + PUNCH_MAX_PADDING + 1];
    assert_eq!(decode_punch_packet(&long, &metadata).expect_err("too long").to_string(), "packet too long");
}

/// The request is 20 bytes with the RFC 5389 header, and the response's XOR-MAPPED-ADDRESS is
/// returned with the port and address un-XORed.
#[test]
fn stun_binding_requests_and_xor_mapped_addresses_round_trip() {
    let (raw, transaction_id) = StunMessage::new_binding_request();
    assert_eq!(raw.len(), STUN_HEADER_SIZE);
    assert_eq!(u16::from_be_bytes([raw[0], raw[1]]), STUN_BINDING_REQUEST);
    assert_eq!(u16::from_be_bytes([raw[2], raw[3]]), 0);
    assert_eq!(u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]), STUN_MAGIC_COOKIE);
    assert_eq!(raw[8..], transaction_id);

    let mapped: SocketAddr = "192.0.2.7:41234".parse().expect("a mapped address");
    let message = StunMessage::decode(&stun_response(&transaction_id, mapped)).expect("decode the response");
    assert_eq!(message.transaction_id, transaction_id);
    assert_eq!(message.xor_mapped_address().expect("the mapped address"), mapped);

    let mapped_v6: SocketAddr = "[2001:db8::1]:9".parse().expect("a mapped v6 address");
    let message = StunMessage::decode(&stun_response(&transaction_id, mapped_v6)).expect("decode the v6 response");
    assert_eq!(message.xor_mapped_address().expect("the mapped v6 address"), mapped_v6);
}

#[test]
fn stun_messages_reject_foreign_and_truncated_wire_data() {
    let (_, transaction_id) = StunMessage::new_binding_request();
    assert!(StunMessage::decode(&[0u8; STUN_HEADER_SIZE - 1]).is_err());
    let mut bad_cookie = stun_response(&transaction_id, "192.0.2.7:1".parse().expect("address"));
    bad_cookie[6] ^= 0xff;
    assert_eq!(StunMessage::decode(&bad_cookie).expect_err("a broken cookie").to_string(), "invalid STUN magic cookie");
    let truncated = &stun_response(&transaction_id, "192.0.2.7:1".parse().expect("address"))[..STUN_HEADER_SIZE];
    assert_eq!(StunMessage::decode(truncated).expect_err("a truncated message").to_string(), "truncated STUN message");

    let mut no_attribute = vec![0u8; STUN_HEADER_SIZE];
    no_attribute[..2].copy_from_slice(&0x0101u16.to_be_bytes());
    no_attribute[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    no_attribute[8..].copy_from_slice(&transaction_id);
    let message = StunMessage::decode(&no_attribute).expect("an attribute-less response decodes");
    assert_eq!(message.xor_mapped_address().expect_err("nothing to map").to_string(), "XOR-MAPPED-ADDRESS not found");
}

#[test]
fn symmetric_nat_expansion_adds_the_predictable_port_window() {
    let peer: SocketAddr = "192.0.2.7:1000".parse().expect("address");
    let second: SocketAddr = "192.0.2.7:1002".parse().expect("address");
    let port = |port: u16| SocketAddr::new(peer.ip(), port);
    let candidates = candidate_punch_addrs(&[peer, second]);
    assert_eq!(
        candidates,
        vec![peer, second, port(1001), port(1003), port(1004), port(1005), port(1006)],
        "the window reaches SYMMETRIC_NAT_EXTRA_PORTS past the range end and is appended in port order"
    );

    let sparse: SocketAddr = "192.0.2.7:1200".parse().expect("address");
    assert_eq!(
        candidate_punch_addrs(&[peer, sparse]),
        vec![peer, sparse],
        "a gap wider than the window is not a predictable group"
    );

    assert_eq!(candidate_punch_addrs(&[peer]), vec![peer], "one port is not enough to predict the next");
    assert!(candidate_punch_addrs(&[]).is_empty());
    assert_eq!(candidate_punch_addrs(&[peer, peer, port(0)]), vec![peer], "duplicates and a zero port drop out");

    let v6: SocketAddr = "[2001:db8::1]:1000".parse().expect("address");
    assert_eq!(candidate_punch_addrs(&[v6, v6]), vec![v6], "v6 candidates are not port-expanded");
}

#[test]
fn the_predictable_port_window_is_capped() {
    let ip: IpAddr = "192.0.2.7".parse().expect("address");
    let peers = (0..11).map(|step| SocketAddr::new(ip, 1000 + step * 4)).collect::<Vec<_>>();
    let candidates = candidate_punch_addrs(&peers);
    assert_eq!(
        candidates.len(),
        peers.len() + SYMMETRIC_NAT_MAX_PORTS_PER_HOST,
        "the window stops at SYMMETRIC_NAT_MAX_PORTS_PER_HOST added ports"
    );
    assert_eq!(candidates[..peers.len()], peers[..]);
    let expanded = &candidates[peers.len()..];
    assert_eq!(expanded.len(), SYMMETRIC_NAT_MAX_PORTS_PER_HOST);
    assert!(expanded.iter().all(|address| !peers.contains(address) && address.port() <= 1044));
}

#[tokio::test]
async fn stun_servers_default_the_port_and_skip_the_other_family() {
    let ctx = CancellationToken::new();
    let resolved = resolve_stun_servers(&ctx, &["192.0.2.9".to_owned(), "192.0.2.9:9999".to_owned()], true, false)
        .await
        .expect("literals resolve without a resolver");
    assert_eq!(resolved, vec!["192.0.2.9:3478".parse().expect("address"), "192.0.2.9:9999".parse().expect("address")]);

    let resolved = resolve_stun_servers(&ctx, &["192.0.2.9".to_owned(), "2001:db8::1".to_owned()], false, true)
        .await
        .expect("a v4 literal is skipped for a v6-only family, not fatal");
    assert_eq!(resolved, vec!["[2001:db8::1]:3478".parse().expect("address")]);
    let err = resolve_stun_servers(&ctx, &["192.0.2.9".to_owned()], false, true)
        .await
        .expect_err("a v4-only list resolves to nothing for a v6-only family");
    assert_eq!(err.to_string(), "no STUN servers resolved");

    let err = resolve_stun_servers(&ctx, &[], true, true).await.expect_err("no servers at all");
    assert_eq!(err.to_string(), "no STUN servers resolved");
    let err =
        resolve_stun_servers(&ctx, &["192.0.2.9:not-a-port".to_owned()], true, true).await.expect_err("a bad port");
    assert_eq!(err.to_string(), "resolve STUN port: not-a-port");
}

#[tokio::test]
async fn discovery_needs_a_server_and_ignores_undecodable_datagrams() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let conn: Arc<dyn NetPacketConn> = Arc::new(socket);
    let ctx = CancellationToken::new();
    assert_eq!(discover(&ctx, &conn, &[]).await.expect_err("no servers").to_string(), "no STUN servers");

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind the STUN peer");
    let server_addr = server.local_addr().expect("peer address");
    tokio::spawn(async move {
        let mut buf = vec![0u8; 1500];
        let (n, from) = server.recv_from(&mut buf).await.expect("receive the request");
        let request = StunMessage::decode(&buf[..n]).expect("decode the request");
        server.send_to(&[0xff; 64], from).await.expect("send noise first");
        server.send_to(&stun_response(&request.transaction_id, from), from).await.expect("answer the request");
        let _ = tx.send(());
    });
    let discovered = discover(&ctx, &conn, &[server_addr]).await.expect("the fake peer answers");
    assert_eq!(discovered.len(), 1, "the noise is ignored");
    assert!(rx.recv().await.is_some());
}

/// A family socket must be bound to its own domain. Without the `udp4`/`udp6` suffix
/// `listen_family` falls back to a dual-stack `AF_INET6` socket even for the v4 family, and
/// macOS and Windows reject an IPv4 `sendto` from one, so the STUN request never left.
#[tokio::test]
async fn each_family_socket_is_bound_to_its_own_domain() {
    struct ComponentDialer(component_dialer::Dialer);

    #[async_trait]
    impl CDialer for ComponentDialer {
        async fn dial_context(&self, ctx: &CancellationToken, network: &str, address: &str) -> Result<Box<dyn Stream>> {
            self.0.dial_context(ctx, network, address).await
        }

        async fn listen_packet(
            &self,
            ctx: &CancellationToken,
            network: &str,
            address: &str,
            r_addr_port: Option<SocketAddr>,
        ) -> Result<Box<dyn Datagram>> {
            self.0.listen_packet(ctx, network, address, r_addr_port).await
        }
    }

    let option = Hysteria2RealmOption {
        enable: true,
        server_url: "http://127.0.0.1:1".to_owned(),
        ..Hysteria2RealmOption::default()
    };
    let client = RealmClient::new(&option, Arc::new(ComponentDialer(component_dialer::new_dialer(Vec::new()))))
        .expect("the realm client builds");
    let families = client.open_families(&CancellationToken::new()).await.expect("the family sockets bind");
    assert!(!families.is_empty(), "at least one family socket must bind");
    for family in families {
        let local = family.conn.local_addr().expect("a bound family socket has an address");
        let local = old_addr_to_socket_addr(local.as_ref()).expect("the address is a socket address");
        match family.family {
            IpFamily::V4 => assert!(local.is_ipv4(), "the v4 family must bind AF_INET, got {local}"),
            IpFamily::V6 => assert!(local.is_ipv6(), "the v6 family must bind AF_INET6, got {local}"),
        }
    }
}

fn stun_response(transaction_id: &[u8; STUN_TRANSACTION_ID_SIZE], mapped: SocketAddr) -> Vec<u8> {
    let (family, ip) = match mapped.ip() {
        IpAddr::V4(v4) => (STUN_FAMILY_IPV4, v4.octets().to_vec()),
        IpAddr::V6(v6) => (STUN_FAMILY_IPV6, v6.octets().to_vec()),
    };
    let mut value = vec![0u8, family];
    value.extend_from_slice(&(mapped.port() ^ (STUN_MAGIC_COOKIE >> 16) as u16).to_be_bytes());
    let mut key = [0u8; 4 + STUN_TRANSACTION_ID_SIZE];
    key[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    key[4..].copy_from_slice(transaction_id);
    value.extend(ip.iter().enumerate().map(|(i, byte)| byte ^ key[i]));

    let mut response = vec![0u8; STUN_HEADER_SIZE];
    response[..2].copy_from_slice(&0x0101u16.to_be_bytes());
    response[2..4].copy_from_slice(&u16::try_from(value.len() + 4).expect("attribute length").to_be_bytes());
    response[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    response[8..].copy_from_slice(transaction_id);
    response.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    response.extend_from_slice(&u16::try_from(value.len()).expect("value length").to_be_bytes());
    response.extend_from_slice(&value);
    response
}

#[test]
fn the_realm_id_is_path_escaped() {
    assert_eq!(path_escape("realm-1_test"), "realm-1_test");
    assert_eq!(path_escape("a/b c"), "a%2Fb%20c");
}

#[test]
fn realm_options_map_onto_the_http_tls_config() {
    let realm = Hysteria2RealmOption {
        enable: true,
        server_url: "https://realm.example.com".to_owned(),
        sni: "realm.example.com".to_owned(),
        skip_cert_verify: true,
        name_cert_verify: "verify.example.com".to_owned(),
        fingerprint: "chrome".to_owned(),
        certificate: String::new(),
        private_key: String::new(),
        alpn: Some(vec!["h3".to_owned()]),
        ..Default::default()
    };
    let option = realm_ca_option(&realm);
    let tls = option.tls_config.expect("the realm TLS config");
    assert_eq!(tls.server_name, "realm.example.com");
    assert!(tls.insecure_skip_verify);
    assert_eq!(tls.next_protos, vec!["h3".to_owned()]);
    assert_eq!(option.name_cert_verify, "verify.example.com");
    assert_eq!(option.fingerprint, "chrome");

    let unset = realm_ca_option(&Hysteria2RealmOption::default());
    let tls = unset.tls_config.expect("the realm TLS config");
    assert!(tls.server_name.is_empty(), "an unset realm SNI leaves the URL host as the name");
    assert!(tls.next_protos.is_empty());
    assert!(!tls.insecure_skip_verify);
}
