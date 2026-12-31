use p256::ecdsa::signature::Verifier as _;

use super::*;

/// DER for `SEQUENCE { SEQUENCE { OID id-ecPublicKey, OID prime256v1 } }` plus the leading
/// `BIT STRING` tag/length/unused-bits octet, i.e. every P-256 SubjectPublicKeyInfo's fixed
/// prefix before its 65-byte uncompressed point: `3059301306072a8648ce3d020106082a8648ce3d
/// 030107034200` with the outer `30 59` stripped (the caller compares against `der_tlv`'s
/// extracted content, which excludes it).
const P256_SPKI_PREFIX: &[u8] = &[
    0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x03, 0x42, 0x00,
];

struct TestKeyPair {
    secret_key: p256::SecretKey,
    private_key_der: Vec<u8>,
    public_key_point: Vec<u8>,
}

fn random_secret_key() -> p256::SecretKey {
    let mut seed = [0u8; 32];
    loop {
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
        if let Ok(secret_key) = p256::SecretKey::from_bytes(&seed.into()) {
            return secret_key;
        }
    }
}

fn generate_test_key_pair() -> TestKeyPair {
    let secret_key = random_secret_key();
    let private_key_der = secret_key.to_sec1_der().expect("encode sec1 der").to_vec();
    let signing_key = p256::ecdsa::SigningKey::from(&secret_key);
    let public_key_point = signing_key.verifying_key().to_sec1_point(false).as_ref().to_vec();
    TestKeyPair { secret_key, private_key_der, public_key_point }
}

/// Builds the `EcdsaPublicKey` a peer would present for `key_pair`, the same shape
/// `EcdsaPublicKey::parse_pkix_public_key` produces: the raw (tag/length-stripped) named-curve
/// OID plus the uncompressed SEC1 point.
fn ecdsa_public_key(key_pair: &TestKeyPair) -> EcdsaPublicKey {
    use murmur_component_ca::keypair::OID_PRIME256V1;
    EcdsaPublicKey { curve: OID_PRIME256V1.to_vec(), point: key_pair.public_key_point.clone() }
}

/// A DER UTCTime, e.g. `240101000000Z`, as the instant it names.
fn parse_utc_time(bytes: &[u8]) -> chrono::DateTime<chrono::Utc> {
    chrono::NaiveDateTime::parse_from_str(std::str::from_utf8(bytes).expect("ascii"), "%y%m%d%H%M%SZ")
        .expect("parseable UTCTime")
        .and_utc()
}

/// Checks a TBS `validity`: two UTCTimes spanning exactly 24 hours and starting now.
fn assert_validity_window(validity_body: &[u8]) {
    let mut cursor = 0;
    let (not_before_tag, not_before) = der_tlv(validity_body, &mut cursor).expect("notBefore");
    assert_eq!(not_before_tag, 0x17, "dates before 2050 encode as UTCTime");
    let (not_after_tag, not_after) = der_tlv(validity_body, &mut cursor).expect("notAfter");
    assert_eq!(not_after_tag, 0x17);
    assert_eq!(cursor, validity_body.len());

    let not_before_time = parse_utc_time(not_before);
    let not_after_time = parse_utc_time(not_after);
    assert_eq!(not_after_time - not_before_time, chrono::Duration::days(1), "NotAfter is NotBefore + 24h");
    let now = chrono::Utc::now();
    assert!(
        not_before_time <= now + chrono::Duration::seconds(1) && not_before_time >= now - chrono::Duration::minutes(1)
    );
}

/// Checks a `Name` the template leaves zero, which marshals to an empty `RDNSequence`.
fn assert_empty_rdn_sequence(tag: u8, name: &[u8]) {
    assert_eq!(tag, DER_SEQUENCE);
    assert!(name.is_empty(), "the zero name marshals to an empty RDNSequence");
}

/// Checks a `subjectPublicKeyInfo` against the uncompressed SEC1 point it must carry.
fn assert_spki_encodes_point(tag: u8, content: &[u8], point: &[u8]) {
    assert_eq!(tag, DER_SEQUENCE);
    let expected = [P256_SPKI_PREFIX, point].concat();
    assert_eq!(
        content,
        expected.as_slice(),
        "SPKI must encode the caller's public key as a standard P-256 SubjectPublicKeyInfo"
    );
}

/// The certificate written from an all-zero template (serial 0, empty subject/issuer, no
/// extensions) and an empty parent: version 3 (encoded `2`), serial `0`, ECDSA-with-SHA256
/// twice (TBS and outer), an empty issuer and subject, a validity of `NotBefore` to
/// `NotBefore + 24h`, the caller's SubjectPublicKeyInfo, and no extensions field at all (a
/// zero-length slice is dropped).
#[test]
fn generate_cert_writes_the_expected_certificate_fields() {
    let key_pair = generate_test_key_pair();
    let priv_key = EcdsaPrivateKey::parse_ec_private_key(&key_pair.private_key_der).expect("parse sec1 der");

    let cert = generate_cert(&priv_key).expect("generate cert");
    assert_eq!(cert.len(), 1, "the chain holds exactly one certificate");
    let cert_der = &cert[0];

    let mut offset = 0;
    let (tag, body) = der_tlv(cert_der, &mut offset).expect("certificate sequence");
    assert_eq!(tag, DER_SEQUENCE);
    assert_eq!(offset, cert_der.len(), "trailing bytes after certificate");

    let mut cursor = 0;
    let tbs_start = cursor;
    let (tbs_tag, tbs_body) = der_tlv(body, &mut cursor).expect("tbsCertificate sequence");
    assert_eq!(tbs_tag, DER_SEQUENCE);
    let tbs_der = &body[tbs_start..cursor];

    let (outer_sig_alg_tag, outer_signature_algorithm) = der_tlv(body, &mut cursor).expect("signatureAlgorithm");
    assert_eq!(outer_sig_alg_tag, DER_SEQUENCE);

    let (sig_tag, signature_bits) = der_tlv(body, &mut cursor).expect("signatureValue");
    assert_eq!(sig_tag, DER_BIT_STRING);
    assert_eq!(signature_bits[0], 0, "signature bit string has no unused bits");
    assert_eq!(cursor, body.len(), "trailing bytes after signatureValue");

    let mut tbs_cursor = 0;
    let (version_wrapper_tag, version_wrapper) = der_tlv(tbs_body, &mut tbs_cursor).expect("version");
    assert_eq!(version_wrapper_tag, 0xa0, "explicit [0] version");
    let mut version_cursor = 0;
    let (version_int_tag, version_int) = der_tlv(version_wrapper, &mut version_cursor).expect("version integer");
    assert_eq!(version_int_tag, DER_INTEGER);
    assert_eq!(version_int, [2], "the version is always v3, encoded as 2");

    let (serial_tag, serial) = der_tlv(tbs_body, &mut tbs_cursor).expect("serialNumber");
    assert_eq!(serial_tag, DER_INTEGER);
    assert_eq!(serial, [0], "the template's serial number is zero");

    let (tbs_sig_alg_tag, tbs_signature_algorithm) =
        der_tlv(tbs_body, &mut tbs_cursor).expect("tbs signature algorithm");
    assert_eq!(tbs_sig_alg_tag, DER_SEQUENCE);
    assert_eq!(
        tbs_signature_algorithm, outer_signature_algorithm,
        "the TBS and outer AlgorithmIdentifier are identical"
    );
    assert_eq!(tbs_signature_algorithm, OID_ECDSA_WITH_SHA256_CONTENT);

    let (issuer_tag, issuer) = der_tlv(tbs_body, &mut tbs_cursor).expect("issuer");
    assert_empty_rdn_sequence(issuer_tag, issuer);

    let (validity_tag, validity_body) = der_tlv(tbs_body, &mut tbs_cursor).expect("validity");
    assert_eq!(validity_tag, DER_SEQUENCE);
    assert_validity_window(validity_body);

    let (subject_tag, subject) = der_tlv(tbs_body, &mut tbs_cursor).expect("subject");
    assert_empty_rdn_sequence(subject_tag, subject);

    let (spki_tag, spki_content) = der_tlv(tbs_body, &mut tbs_cursor).expect("subjectPublicKeyInfo");
    assert_spki_encodes_point(spki_tag, spki_content, &key_pair.public_key_point);

    assert_eq!(tbs_cursor, tbs_body.len(), "no Extensions field is written for an all-zero template");

    let verifying_key = p256::ecdsa::SigningKey::from(&key_pair.secret_key).verifying_key().to_owned();
    let signature = p256::ecdsa::Signature::from_der(&signature_bits[1..]).expect("parseable ECDSA signature");
    verifying_key.verify(tbs_der, &signature).expect("certificate must verify against the supplied private key");
}

/// Content of `SEQUENCE { OBJECT IDENTIFIER ecdsa-with-SHA256 }` as `der_tlv` extracts it,
/// without the outer tag/length: P-256 signing parameters carry no parameters field.
const OID_ECDSA_WITH_SHA256_CONTENT: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

#[test]
fn generate_cert_rejects_a_malformed_private_key_instead_of_reporting_a_missing_crate() {
    let priv_key = EcdsaPrivateKey { der: vec![0x30, 0x03, 0x02, 0x01, 0x00] };
    let err = generate_cert(&priv_key).expect_err("malformed key cannot be turned into a p256 secret key");
    assert!(!err.to_string().contains("NEEDED CRATE"), "the p256 dependency is present: {err}");
}

/// Regression test for `certificate_spki` reusing the outer `offset` (already at
/// `cert.len()` after the top-level `der_tlv` call) to index `body`: every `der_tlv(body,
/// &mut offset)` call started out of bounds and failed, so `verify_cert` rejected every
/// certificate with `ERR_UNSUPPORTED_ALGORITHM`, even one signed by the caller's own trusted
/// key. Fails on the pre-fix code.
#[test]
fn verify_cert_accepts_a_generated_certificate_against_its_own_key() {
    let key_pair = generate_test_key_pair();
    let priv_key = EcdsaPrivateKey::parse_ec_private_key(&key_pair.private_key_der).expect("parse sec1 der");
    let cert = generate_cert(&priv_key).expect("generate cert");
    let pub_key = ecdsa_public_key(&key_pair);

    verify_cert(&cert[0], &pub_key).expect("verify_cert must accept the certificate's own public key");
}

/// End-to-end proof that `prepare_tls_config(insecure=false)` produces a client config that
/// actually completes a handshake and pins the server's key, not just one that builds
/// without error. Fails on the pre-fix code because the server's certificate can never pass
/// `verify_cert` on the client side.
#[tokio::test]
async fn prepare_tls_config_completes_a_pinned_handshake_against_the_trusted_key() {
    use tokio::net::{TcpListener, TcpStream};

    murmur_testsupport_probe::ensure_test_crypto_provider();

    let server_key_pair = generate_test_key_pair();
    let server_priv_key =
        EcdsaPrivateKey::parse_ec_private_key(&server_key_pair.private_key_der).expect("parse sec1 der");
    let server_cert = generate_cert(&server_priv_key).expect("generate server cert");
    let server_cert_der: Vec<rustls::pki_types::CertificateDer<'static>> =
        server_cert.into_iter().map(rustls::pki_types::CertificateDer::from).collect();
    let server_key_der = rustls::pki_types::PrivateKeyDer::Sec1(rustls::pki_types::PrivateSec1KeyDer::from(
        server_priv_key.der().to_vec(),
    ));
    let server_config = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(server_cert_der, server_key_der)
            .expect("build test tls server config"),
    );

    let client_key_pair = generate_test_key_pair();
    let client_priv_key =
        EcdsaPrivateKey::parse_ec_private_key(&client_key_pair.private_key_der).expect("parse sec1 der");
    let server_pub_key = ecdsa_public_key(&server_key_pair);
    let tls_config =
        prepare_tls_config(&client_priv_key, &server_pub_key, "example.com", false).expect("prepare tls config");
    let server_name = tls_config.server_name.clone();
    let client_config = Arc::new(tls_config.config);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local addr");

    let client_task = tokio::spawn(async move {
        let client_raw = TcpStream::connect(addr).await.expect("client connect");
        tokio_rustls::TlsConnector::from(client_config).connect(server_name, client_raw).await
    });

    let (server_raw, _) = listener.accept().await.expect("accept");
    let server_result = tokio_rustls::TlsAcceptor::from(server_config).accept(server_raw).await;
    let client_result = client_task.await.expect("client task panicked");

    server_result.expect("server handshake must complete against the pinned client");
    client_result.expect("client handshake must complete: prepare_tls_config's certificate must verify");
}

#[test]
fn prepare_quic_tls_config_offers_only_the_mandatory_aes_128_gcm_suite() {
    murmur_testsupport_probe::ensure_test_crypto_provider();

    let key_pair = generate_test_key_pair();
    let priv_key = EcdsaPrivateKey::parse_ec_private_key(&key_pair.private_key_der).expect("parse sec1 der");
    let pub_key = ecdsa_public_key(&key_pair);
    let tls = prepare_quic_tls_config(&priv_key, &pub_key, "example.com", false).expect("prepare quic tls config");
    let suites: Vec<rustls::CipherSuite> =
        tls.config.crypto_provider().cipher_suites.iter().map(|suite| suite.suite()).collect();
    assert_eq!(suites, vec![rustls::CipherSuite::TLS13_AES_128_GCM_SHA256]);
}

/// The pinning closure reports a mismatched pin as detail "remote endpoint has a different
/// public key than what we trust", rendered as `"x509: no valid chains built: <detail>"`.
/// Proves the negative path, not just that pinning accepts the right key: a certificate signed
/// by key A must be rejected, with that exact text, when the caller pins key B.
#[test]
fn verify_cert_rejects_a_different_key_with_the_pin_mismatch_text() {
    let key_a = generate_test_key_pair();
    let key_b = generate_test_key_pair();
    let priv_key_a = EcdsaPrivateKey::parse_ec_private_key(&key_a.private_key_der).expect("parse sec1 der");
    let cert_a = generate_cert(&priv_key_a).expect("generate cert");
    let pub_key_b = ecdsa_public_key(&key_b);

    let err = verify_cert(&cert_a[0], &pub_key_b).expect_err("a different pinned key must be rejected");
    assert_eq!(
        err.to_string(),
        "x509: no valid chains built: remote endpoint has a different public key than what we trust",
        "verify_cert's pin-mismatch error must carry that text"
    );
}

/// Every strict prefix of a valid certificate is a different (truncated) byte string that
/// must not verify. Guards against `certificate_spki`/`der_tlv` silently accepting a
/// truncated `subjectPublicKeyInfo` that happens to still parse.
#[test]
fn verify_cert_rejects_every_truncation_of_a_valid_certificate() {
    let key_pair = generate_test_key_pair();
    let priv_key = EcdsaPrivateKey::parse_ec_private_key(&key_pair.private_key_der).expect("parse sec1 der");
    let cert = generate_cert(&priv_key).expect("generate cert");
    let cert_der = &cert[0];
    let pub_key = ecdsa_public_key(&key_pair);

    for n in 0..cert_der.len() {
        assert!(
            verify_cert(&cert_der[..n], &pub_key).is_err(),
            "a certificate truncated to {n} of {} bytes must not verify",
            cert_der.len()
        );
    }
}

/// The handshake counterpart of `verify_cert_rejects_a_different_key_with_the_pin_mismatch_text`:
/// a server holding key A's certificate, dialed by a client that pinned key B through
/// `prepare_tls_config`, must fail the handshake with the pin-mismatch text rather than
/// complete or hang. Both sides are wrapped in a timeout so a regression that blocks instead
/// of failing closed shows up as a test failure, not a hang.
#[tokio::test]
async fn prepare_tls_config_fails_closed_when_the_pinned_key_does_not_match_the_server() {
    use tokio::net::{TcpListener, TcpStream};

    murmur_testsupport_probe::ensure_test_crypto_provider();

    let server_key_pair = generate_test_key_pair();
    let server_priv_key =
        EcdsaPrivateKey::parse_ec_private_key(&server_key_pair.private_key_der).expect("parse sec1 der");
    let server_cert = generate_cert(&server_priv_key).expect("generate server cert");
    let server_cert_der: Vec<rustls::pki_types::CertificateDer<'static>> =
        server_cert.into_iter().map(rustls::pki_types::CertificateDer::from).collect();
    let server_key_der = rustls::pki_types::PrivateKeyDer::Sec1(rustls::pki_types::PrivateSec1KeyDer::from(
        server_priv_key.der().to_vec(),
    ));
    let server_config = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(server_cert_der, server_key_der)
            .expect("build test tls server config"),
    );

    let client_key_pair = generate_test_key_pair();
    let client_priv_key =
        EcdsaPrivateKey::parse_ec_private_key(&client_key_pair.private_key_der).expect("parse sec1 der");
    let wrong_key_pair = generate_test_key_pair();
    let wrong_pub_key = ecdsa_public_key(&wrong_key_pair);
    let tls_config =
        prepare_tls_config(&client_priv_key, &wrong_pub_key, "example.com", false).expect("prepare tls config");
    let server_name = tls_config.server_name.clone();
    let client_config = Arc::new(tls_config.config);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local addr");

    let client_task = tokio::spawn(async move {
        let client_raw = TcpStream::connect(addr).await.expect("client connect");
        tokio_rustls::TlsConnector::from(client_config).connect(server_name, client_raw).await
    });

    let (server_raw, _) = listener.accept().await.expect("accept");
    let bound = std::time::Duration::from_secs(10);
    let server_result = tokio::time::timeout(bound, tokio_rustls::TlsAcceptor::from(server_config).accept(server_raw))
        .await
        .expect("server handshake must not hang");
    let client_result = tokio::time::timeout(bound, client_task)
        .await
        .expect("client handshake must not hang")
        .expect("client task panicked");

    assert!(server_result.is_err(), "server handshake must fail when the client rejects its certificate");
    let client_err = client_result.expect_err("client must reject the server's certificate: pinned key mismatch");
    assert!(
        client_err.to_string().contains("remote endpoint has a different public key than what we trust"),
        "client error must surface the pin-mismatch text: {client_err}"
    );
}

/// `certificate_spki` parses attacker-controlled bytes before `verify_cert` ever compares a
/// public key; it must fail gracefully, never panic. Seeded so a CI panic reproduces locally;
/// the certificate and its `notBefore` timestamp come from the same seeded, fixed inputs for
/// the same reason (a wall-clock `notBefore` would change the certificate bytes, and so the
/// whole mutation stream, every second).
#[test]
fn certificate_spki_never_panics_on_corrupted_or_truncated_certificates() {
    use rand::rngs::StdRng;
    use rand::{Rng, RngCore, SeedableRng};

    const SEED: u64 = 0x5eed_ba5e_c3a7_1234;
    let mut rng = StdRng::seed_from_u64(SEED);
    let secret_key = loop {
        let mut seed_bytes = [0u8; 32];
        rng.fill_bytes(&mut seed_bytes);
        if let Ok(secret_key) = p256::SecretKey::from_bytes(&seed_bytes.into()) {
            break secret_key;
        }
    };
    let private_key_der = secret_key.to_sec1_der().expect("encode sec1 der").to_vec();
    let priv_key = EcdsaPrivateKey::parse_ec_private_key(&private_key_der).expect("parse sec1 der");
    let not_before = "2024-01-01T00:00:00Z".parse::<chrono::DateTime<chrono::Utc>>().expect("parse fixed instant");
    let cert = generate_cert_at(&priv_key, not_before).expect("generate cert");
    let cert_der = cert[0].clone();

    for _ in 0..5000 {
        let mut mutated = cert_der.clone();
        let flips = rng.random_range(0..=8);
        for _ in 0..flips {
            if mutated.is_empty() {
                break;
            }
            let idx = rng.random_range(0..mutated.len());
            mutated[idx] = rng.random();
        }
        let len = rng.random_range(0..=mutated.len());
        mutated.truncate(len);

        let _ = certificate_spki(&mutated);
    }
}

/// A `SubjectPublicKeyInfo` whose `BIT STRING` has zero length has no unused-bits octet, so
/// `parse_spki_body`'s `key.split_first()?` must return `None` instead of indexing an empty
/// slice. Random byte replacement reaches this shape too rarely (one specific byte at one
/// specific offset) for the fuzz loop to cover it.
#[test]
fn certificate_spki_returns_none_for_a_zero_length_public_key_bit_string() {
    use murmur_component_ca::keypair::{OID_EC_PUBLIC_KEY, OID_PRIME256V1, concat, der_integer, der_oid, der_sequence};

    let algorithm = der_sequence(&concat(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]));
    let spki = der_sequence(&concat(&[algorithm, vec![0x03, 0x00]]));
    let filler = der_integer(0);
    let tbs = der_sequence(&concat(&[filler.clone(), filler.clone(), filler.clone(), filler.clone(), filler, spki]));
    let cert_der = der_sequence(&tbs);

    assert!(certificate_spki(&cert_der).is_none(), "a zero-length SPKI BIT STRING must not parse as a public key");
}

fn random_p384_secret_key() -> p384::SecretKey {
    let mut seed = [0u8; 48];
    loop {
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
        if let Ok(secret_key) = p384::SecretKey::from_bytes(&seed.into()) {
            return secret_key;
        }
    }
}

fn random_p521_secret_key() -> p521::SecretKey {
    let mut seed = [0u8; 66];
    loop {
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
        if let Ok(secret_key) = p521::SecretKey::from_bytes(&seed.into()) {
            return secret_key;
        }
    }
}

/// Round 2 review (agent://ReviewP3MuxMasque finding 1 on 2452f9b7): the on-curve check
/// only ever covered P-256. Corpus cases for the other curves `ec_point_len_for_curve`
/// admits: a genuine on-curve point is still accepted, and the same point with its last byte
/// flipped (off the curve with overwhelming probability) is rejected, for both P-384 and
/// P-521.
#[test]
fn parse_spki_rejects_off_curve_points_for_every_supported_curve() {
    use murmur_component_ca::keypair::{OID_EC_PUBLIC_KEY, concat, der_bit_string, der_oid, der_sequence};

    let p384_secret = random_p384_secret_key();
    let p384_point = p384::ecdsa::SigningKey::from(&p384_secret).verifying_key().to_sec1_point(false).as_ref().to_vec();
    let p521_secret = random_p521_secret_key();
    let p521_point = p521::ecdsa::SigningKey::from(&p521_secret).verifying_key().to_sec1_point(false).as_ref().to_vec();

    for (curve, point) in [(&OID_NAMED_CURVE_P384[..], p384_point), (&OID_NAMED_CURVE_P521[..], p521_point)] {
        let algorithm = der_sequence(&concat(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(curve)]));
        let valid = der_sequence(&concat(&[algorithm.clone(), der_bit_string(&point)]));
        assert!(parse_spki(&valid).is_some(), "a genuine on-curve point for curve {curve:?} must still parse");

        let mut off_curve = point.clone();
        *off_curve.last_mut().expect("point is non-empty") ^= 0x01;
        let invalid = der_sequence(&concat(&[algorithm, der_bit_string(&off_curve)]));
        assert!(parse_spki(&invalid).is_none(), "an off-curve point for curve {curve:?} must be rejected");
    }
}

/// P-224 has no on-curve crate available (see the DEVIATION note on `OID_NAMED_CURVE_P256`'s
/// neighbourhood), so it must be rejected outright rather than admitted unvalidated.
#[test]
fn parse_spki_rejects_p224_outright() {
    use murmur_component_ca::keypair::{OID_EC_PUBLIC_KEY, concat, der_bit_string, der_oid, der_sequence};

    let oid_named_curve_p224 = [0x2b, 0x81, 0x04, 0x00, 0x21];
    let algorithm = der_sequence(&concat(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(&oid_named_curve_p224)]));
    let mut point = vec![0u8; 1 + 2 * 28];
    point[0] = 0x04;
    let spki = der_sequence(&concat(&[algorithm, der_bit_string(&point)]));
    assert!(parse_spki(&spki).is_none(), "P-224 must be rejected outright, not admitted with an unvalidated point");
}

/// Round 2 review finding 2 on 2452f9b7: trailing elements are accepted inside a `SEQUENCE`
/// (an `AlgorithmIdentifier`, and the outer SPKI `SEQUENCE` after the `BIT STRING`); only the
/// outermost DER (checked by `parse_spki` and `certificate_spki`) may not have trailing bytes.
#[test]
fn parse_spki_accepts_trailing_elements() {
    use murmur_component_ca::keypair::{
        OID_EC_PUBLIC_KEY, OID_PRIME256V1, concat, der_bit_string, der_oid, der_sequence,
    };

    let key_pair = generate_test_key_pair();
    let der_null = vec![0x05, 0x00];

    let algorithm_with_trailing =
        der_sequence(&concat(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1), der_null.clone()]));
    let spki_algorithm_trailing =
        der_sequence(&concat(&[algorithm_with_trailing, der_bit_string(&key_pair.public_key_point)]));
    let parsed =
        parse_spki(&spki_algorithm_trailing).expect("a trailing element inside AlgorithmIdentifier is accepted");
    assert_eq!(parsed.point, key_pair.public_key_point);

    let algorithm = der_sequence(&concat(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]));
    let spki_outer_trailing = der_sequence(&concat(&[algorithm, der_bit_string(&key_pair.public_key_point), der_null]));
    let parsed = parse_spki(&spki_outer_trailing).expect("a trailing element after the BIT STRING is accepted");
    assert_eq!(parsed.point, key_pair.public_key_point);
}

/// Round 2 review finding 0 on 488c68c8: hand-computed for the right-align definition
/// (the shift is eight minus the bit length modulo eight, the bit length being the byte length
/// times eight minus the unused bits, which reduces here to `unused_bits`, not `8 - unused_bits`).
/// `unused_bits = 5`, raw content `0xD6 0xA0`
/// (`0b1101_0110 0b1010_0000`, whose low 5 bits are already zero) right-aligns to `0x06 0xB5`.
#[test]
fn der_bit_string_right_align_shifts_by_the_unused_bits_count() {
    assert_eq!(der_bit_string_right_align(5, &[0xD6, 0xA0]), vec![0x06, 0xB5]);
    assert_eq!(der_bit_string_right_align(0, &[0xAB, 0xCD]), vec![0xAB, 0xCD]);
    assert_eq!(der_bit_string_right_align(3, &[]), Vec::<u8>::new());
}

/// Shifts `point` left by `unused_bits` bits within the same byte width — the inverse of
/// `der_bit_string_right_align` — so a test can build a `BIT STRING` with a non-zero
/// unused-bits count that legitimately right-aligns to a real EC point. Only exact for a
/// `point` whose leading `unused_bits` bits are already zero, which holds for every
/// uncompressed SEC1 point here (`0x04` leaves the top 5 bits zero).
fn shift_left_for_bit_string(unused_bits: u8, point: &[u8]) -> Vec<u8> {
    let shift = u32::from(unused_bits);
    if shift == 0 {
        return point.to_vec();
    }
    let mut raw = vec![0u8; point.len()];
    for i in 0..point.len() {
        let hi = point[i] << shift;
        let lo = if i + 1 < point.len() { point[i + 1] >> (8 - shift) } else { 0 };
        raw[i] = hi | lo;
    }
    raw
}

/// Round 2 review finding 2 on 2452f9b7: a `BIT STRING` with a non-zero, but correctly
/// zero-padded, unused-bits count is legal DER and right-aligns to a real point; this builds
/// one that right-aligns to a genuine on-curve P-256 point and checks it still parses to that
/// point.
#[test]
fn parse_spki_accepts_a_non_zero_unused_bits_count() {
    use murmur_component_ca::keypair::{OID_EC_PUBLIC_KEY, OID_PRIME256V1, concat, der_oid, der_sequence};

    let key_pair = generate_test_key_pair();
    let point = &key_pair.public_key_point;
    let unused_bits = 4u8;
    let raw = shift_left_for_bit_string(unused_bits, point);
    assert_eq!(
        der_bit_string_right_align(unused_bits, &raw),
        point.as_slice(),
        "test setup must round-trip through der_bit_string_right_align"
    );
    let bit_string_content: Vec<u8> = std::iter::once(unused_bits).chain(raw.iter().copied()).collect();
    let algorithm = der_sequence(&concat(&[der_oid(OID_EC_PUBLIC_KEY), der_oid(OID_PRIME256V1)]));
    let spki = der_sequence(&concat(&[algorithm, murmur_component_ca::keypair::der_tlv(0x03, &bit_string_content)]));

    let parsed = parse_spki(&spki).expect("a non-zero unused-bits count with zero padding bits must still parse");
    assert_eq!(parsed.point, point.as_slice());
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// P-256 `SubjectPublicKeyInfo`s taken from an external generator for unused-bits counts 1,
/// 2, 3 and 5 (all legally zero-padded, all right-aligning to the same point below) plus 7
/// (zero-padded but the resulting content is one byte short of a real point, so the on-curve
/// check rejects it too). Covers the counts
/// `parse_spki_accepts_a_non_zero_unused_bits_count`'s self-built vector (4) does not.
#[test]
fn parse_spki_accepts_unused_bits_spkis_from_external_generators() {
    let expected_point = hex_decode(
        "049eda859639d864d158792656a86db2d69f95a29d9941f2adb2747d7c975160a5201622b4eb5c850f234cc537b3aed3feaec2db95f75bf51da206ce526d48f29e",
    );
    let accepted = [
        (
            1u8,
            "3059301306072a8648ce3d020106082a8648ce3d030107034201093db50b2c73b0c9a2b0f24cad50db65ad3f2b453b3283e55b64e8faf92ea2c14a402c4569d6b90a1e46998a6f675da7fd5d85b72beeb7ea3b440d9ca4da91e53c",
        ),
        (
            2u8,
            "3059301306072a8648ce3d020106082a8648ce3d030107034202127b6a1658e761934561e4995aa1b6cb5a7e568a766507cab6c9d1f5f25d45829480588ad3ad72143c8d3314decebb4ffabb0b6e57dd6fd476881b3949b523ca78",
        ),
        (
            3u8,
            "3059301306072a8648ce3d020106082a8648ce3d03010703420324f6d42cb1cec3268ac3c932b5436d96b4fcad14ecca0f956d93a3ebe4ba8b052900b115a75ae428791a6629bd9d769ff57616dcafbadfa8ed103672936a4794f0",
        ),
        (
            5u8,
            "3059301306072a8648ce3d020106082a8648ce3d03010703420593db50b2c73b0c9a2b0f24cad50db65ad3f2b453b3283e55b64e8faf92ea2c14a402c4569d6b90a1e46998a6f675da7fd5d85b72beeb7ea3b440d9ca4da91e53c0",
        ),
    ];
    for (unused_bits, spki_hex) in accepted {
        let spki = hex_decode(spki_hex);
        let parsed = parse_spki(&spki).unwrap_or_else(|| panic!("unused_bits={unused_bits} must be accepted"));
        assert_eq!(parsed.point, expected_point, "unused_bits={unused_bits}");
    }

    let rejected_unused_bits_7 = hex_decode(
        "3059301306072a8648ce3d020106082a8648ce3d0301070342074f6d42cb1cec3268ac3c932b5436d96b4fcad14ecca0f956d93a3ebe4ba8b052900b115a75ae428791a6629bd9d769ff57616dcafbadfa8ed103672936a4794f00",
    );
    assert!(
        parse_spki(&rejected_unused_bits_7).is_none(),
        "unused_bits=7 is rejected here: the right-align shifts the 0x04 prefix out"
    );
}

#[test]
fn connect_ip_datagram_overhead_tracks_quarter_stream_id_varint() {
    assert_eq!(connect_ip_datagram_overhead(0), 2);
    assert_eq!(connect_ip_datagram_overhead(4 * 63), 2);
    assert_eq!(connect_ip_datagram_overhead(4 * 64), 3);
    assert_eq!(connect_ip_datagram_overhead(4 * 16_384), 5);
}
