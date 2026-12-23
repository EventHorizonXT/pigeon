// 协议级集成测试：覆盖真实 Verifier::Pgp（v4 Curve25519/P-256、RFC 9580 v6、吊销/过期/畸形拒绝与 BundleV2 校验）及 testing 模式全流程
use futures_util::{SinkExt, StreamExt};
use pigeon_relay::{handle_frame, serve, AppState, Config, ConnCtx, FrameOutcome, ServerFrame, Verifier};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

struct TestClient {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    nonce: String,
}

impl TestClient {
    async fn connect(port: u16) -> Self {
        let (ws, _) = connect_async(format!("ws://127.0.0.1:{port}/ws"))
            .await
            .expect("connect");
        let mut c = TestClient {
            ws,
            nonce: String::new(),
        };
        let hello = c.expect_type("hello").await;
        c.nonce = hello["nonce"].as_str().expect("hello nonce").to_string();
        c
    }

    async fn send_json(&mut self, v: Value) {
        self.ws.send(Message::Text(v.to_string().into())).await.unwrap();
    }

    async fn next_frame(&mut self) -> Value {
        loop {
            let msg = tokio::time::timeout(Duration::from_secs(5), self.ws.next())
                .await
                .expect("timeout waiting frame")
                .expect("stream ended")
                .expect("ws error");
            match msg {
                Message::Text(t) => return serde_json::from_str(&t).unwrap(),
                Message::Ping(p) => {
                    self.ws.send(Message::Pong(p)).await.unwrap();
                }
                _ => continue,
            }
        }
    }

    async fn expect_type(&mut self, ty: &str) -> Value {
        let f = self.next_frame().await;
        assert_eq!(f["type"].as_str(), Some(ty), "期望 {ty}，实际: {f}");
        f
    }

    #[cfg(feature = "testing")]
    async fn register(&mut self, fpr: &str) -> String {
        self.send_json(json!({
            "type": "register", "fingerprint": fpr,
            "public_key": format!("TESTKEY-{fpr}"), "sig_b64": "dGVzdA==",
        }))
        .await;
        let f = self.expect_type("register_ok").await;
        f["token"].as_str().unwrap().to_string()
    }

    /// AcceptAll 模式下的登录（无真实签名）
    #[cfg(feature = "testing")]
    async fn auth(&mut self, fpr: &str) -> usize {
        self.send_json(json!({ "type": "auth", "fingerprint": fpr, "sig_b64": "dGVzdA==" }))
            .await;
        let f = self.expect_type("auth_ok").await;
        f["queued"].as_u64().unwrap() as usize
    }

    async fn register_pgp(
        &mut self,
        fpr: &str,
        public_key: &str,
        private_key: &str,
        bundle: Option<&str>,
    ) -> String {
        let payload = format!("pigeon-register:{fpr}:{}", self.nonce);
        let sig_b64 =
            pigeon_core::pgp::sign_detached_with_private_key_b64(payload.as_bytes(), private_key, "")
                .unwrap();
        let mut msg = json!({
            "type": "register",
            "fingerprint": fpr,
            "public_key": public_key,
            "sig_b64": sig_b64,
        });
        if let Some(b) = bundle {
            msg["bundle"] = json!(b);
        }
        self.send_json(msg).await;
        let f = self.expect_type("register_ok").await;
        f["token"].as_str().unwrap().to_string()
    }

    async fn auth_pgp(&mut self, fpr: &str, private_key: &str) -> (String, usize) {
        let payload = format!("pigeon-auth:{fpr}:{}", self.nonce);
        let sig_b64 =
            pigeon_core::pgp::sign_detached_with_private_key_b64(payload.as_bytes(), private_key, "")
                .unwrap();
        self.send_json(json!({
            "type": "auth",
            "fingerprint": fpr,
            "sig_b64": sig_b64,
        }))
        .await;
        let f = self.expect_type("auth_ok").await;
        (
            f["token"].as_str().unwrap().to_string(),
            f["queued"].as_u64().unwrap() as usize,
        )
    }

    async fn close(mut self) {
        let _ = self.ws.send(Message::Close(None)).await;
        let _ = self.ws.close(None).await;
    }
}

#[cfg(feature = "testing")]
fn fpr(tag: &str) -> String {
    // 64 位十六进制指纹，不同 tag 不同
    let mut s = String::new();
    for c in tag.bytes() {
        s.push_str(&format!("{c:02x}"));
    }
    let pad = "ab".repeat((64 - s.len()) / 2);
    (s + &pad)[..64].to_string()
}

#[cfg(feature = "testing")]
async fn spawn_server() -> (u16, tempfile::TempDir, pigeon_relay::ServerHandle) {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        data_dir: dir.path().to_path_buf(),
        server_name: "测试中继".into(),
        ..Config::default()
    };
    let state = AppState::new(config, Verifier::AcceptAll).unwrap();
    let handle = serve(state, 0).await.unwrap();
    (handle.port, dir, handle)
}

async fn spawn_pgp_server() -> (u16, tempfile::TempDir, pigeon_relay::ServerHandle, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        data_dir: dir.path().to_path_buf(),
        server_name: "PGP 真实认证中继".into(),
        ..Config::default()
    };
    let state = AppState::new(config, Verifier::Pgp).unwrap();
    let handle = serve(state.clone(), 0).await.unwrap();
    (handle.port, dir, handle, state)
}

async fn http_get_json(port: u16, path: &str) -> Value {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("{}");
    serde_json::from_str(body).unwrap()
}

#[derive(Deserialize)]
struct LifecycleFixtures {
    nonce: String,
    v6: V6Fix,
    revoked_primary: RevokedPrimaryFix,
    expired_primary: ExpiredPrimaryFix,
    revoked_signing_subkey: SubkeyFix,
    non_signing_subkey: NonSignSubkeyFix,
}

#[derive(Deserialize)]
struct V6Fix {
    fingerprint: String,
    public_key: String,
    private_key: String,
}

#[derive(Deserialize)]
struct RevokedPrimaryFix {
    fingerprint: String,
    public_key: String,
    unrevoked_public_key: String,
    private_key: String,
}

#[derive(Deserialize)]
struct ExpiredPrimaryFix {
    fingerprint: String,
    public_key: String,
    private_key: String,
    backdated_auth_sig_b64: String,
}

#[derive(Deserialize)]
struct SubkeyFix {
    fingerprint: String,
    unrevoked_public_key: String,
    public_key: String,
    auth_sig_b64: String,
}

#[derive(Deserialize)]
struct NonSignSubkeyFix {
    fingerprint: String,
    valid_signing_public_key: String,
    public_key: String,
    auth_sig_b64: String,
}

fn lifecycle_fixtures() -> LifecycleFixtures {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    let raw = std::fs::read_to_string(format!("{dir}/pgp_lifecycle_vectors.json"))
        .expect("pgp_lifecycle_vectors.json missing");
    serde_json::from_str(&raw).expect("bad pgp_lifecycle_vectors.json")
}

fn dearmor_raw(armored: &str) -> Vec<u8> {
    let mut in_body = false;
    let mut b64 = String::new();
    for raw_line in armored.lines() {
        let line = raw_line.trim();
        if line.starts_with("-----BEGIN ") {
            continue;
        }
        if line.starts_with("-----END ") {
            break;
        }
        if !in_body {
            if line.is_empty() {
                in_body = true;
            }
            continue;
        }
        if line.starts_with('=') {
            break;
        }
        b64.push_str(line);
    }
    pigeon_core::pgp::decode_strict_b64(&b64, "test armor").unwrap()
}

fn armor_public_with_crc(bytes: &[u8], corrupt_crc: bool) -> String {
    let mut crc: u32 = 0x00b7_04ce;
    for &b in bytes {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= 0x0186_4cfb;
            }
        }
    }
    crc &= 0x00ff_ffff;
    let mut crc_b64 = pigeon_core::pgp::encode_b64(&[
        ((crc >> 16) & 0xff) as u8,
        ((crc >> 8) & 0xff) as u8,
        (crc & 0xff) as u8,
    ]);
    if corrupt_crc {
        let first = if crc_b64.starts_with('A') { 'B' } else { 'A' };
        crc_b64.replace_range(0..1, &first.to_string());
    }
    let body = pigeon_core::pgp::encode_b64(bytes);
    format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{body}\n={crc_b64}\n-----END PGP PUBLIC KEY BLOCK-----\n"
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn pgp_real_v4_curve25519_p256_and_v6_register_auth_resume_and_route() {
    let (port, _dir, _handle, _state) = spawn_pgp_server().await;
    let lf = lifecycle_fixtures();

    let alice = pigeon_core::pgp::generate_identity(
        "AliceC25519",
        "alice@relay.test",
        None,
        pigeon_core::pgp::CurveId::Curve25519,
    )
    .unwrap();
    let bob = pigeon_core::pgp::generate_identity(
        "BobP256",
        "bob@relay.test",
        None,
        pigeon_core::pgp::CurveId::P256,
    )
    .unwrap();

    // Build a valid self-signed + PGP-cross-signed BundleV2 for Bob
    let bob_kr = pigeon_core::bundle::create_keyring(1_700_000_000_000).unwrap();
    let bind_payload = pigeon_core::bundle::bundle_pgp_binding_payload(
        pigeon_core::bundle::BUNDLE_VERSION,
        &bob.fingerprint,
        &bob_kr.ed_pk,
        &bob_kr.mldsa_pk,
        &bob_kr.kem.pk,
        &bob_kr.kem.x_pk,
        1,
    )
    .unwrap();
    let bob_bind_sig = pigeon_core::pgp::sign_detached_with_private_key_b64(
        &bind_payload,
        &bob.private_key,
        "",
    )
    .unwrap();
    let bob_bundle = pigeon_core::bundle::build_bundle(&pigeon_core::bundle::BundleSource {
        pgp_public: &bob.public_key,
        pgp_fpr: Some(&bob.fingerprint),
        pgp_sig: Some(&bob_bind_sig),
        gen: Some(1),
        keyring: &bob_kr,
        certs: vec![],
        revocations: vec![],
    })
    .unwrap();
    let bob_bundle_json = serde_json::to_string(&bob_bundle).unwrap();

    // 1) Register Alice (v4 Curve25519), Bob (v4 P-256 + BundleV2), and Carol (RFC 9580 v6 64-hex)
    let mut c_alice = TestClient::connect(port).await;
    let alice_tok = c_alice
        .register_pgp(&alice.fingerprint, &alice.public_key, &alice.private_key, None)
        .await;
    assert!(!alice_tok.is_empty());

    let mut c_bob = TestClient::connect(port).await;
    let bob_tok = c_bob
        .register_pgp(
            &bob.fingerprint,
            &bob.public_key,
            &bob.private_key,
            Some(&bob_bundle_json),
        )
        .await;
    assert!(!bob_tok.is_empty());

    let mut c_v6 = TestClient::connect(port).await;
    let v6_tok = c_v6
        .register_pgp(
            &lf.v6.fingerprint,
            &lf.v6.public_key,
            &lf.v6.private_key,
            None,
        )
        .await;
    assert!(!v6_tok.is_empty());

    // KeyLookup returns Bob's validated BundleV2
    let lookup_http = http_get_json(port, &format!("/keys/{}", bob.fingerprint)).await;
    assert_eq!(lookup_http["bundle"].as_str(), Some(bob_bundle_json.as_str()));

    // 2) Disconnect Alice, send message from v6 Carol -> Alice, then Alice reconnects via Auth & Resume
    c_alice.close().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    c_v6.send_json(json!({
        "type": "send",
        "to": alice.fingerprint,
        "msg_id": "V6MSG1",
        "blocks": ["v6-encrypted-block"],
    }))
    .await;
    assert_eq!(c_v6.expect_type("sent_ack").await["queued"], json!(true));

    let mut c_alice_auth = TestClient::connect(port).await;
    let (auth_tok, queued) = c_alice_auth.auth_pgp(&alice.fingerprint, &alice.private_key).await;
    assert_eq!(queued, 1);
    let m = c_alice_auth.expect_type("message").await;
    assert_eq!(m["from"], json!(lf.v6.fingerprint));
    assert_eq!(m["msg_id"], json!("V6MSG1"));
    let qid = m["queue_id"].as_i64().unwrap();
    c_alice_auth.send_json(json!({ "type": "ack", "ids": [qid] })).await;
    assert_eq!(c_alice_auth.expect_type("ack_ok").await["deleted"], json!(1));
    c_alice_auth.close().await;

    // 3) Resume with issued token works cleanly and routes live message Bob -> Alice
    let mut c_alice_resume = TestClient::connect(port).await;
    c_alice_resume.send_json(json!({ "type": "resume", "token": auth_tok })).await;
    assert_eq!(c_alice_resume.expect_type("auth_ok").await["queued"], json!(0));

    c_bob.send_json(json!({
        "type": "send",
        "to": alice.fingerprint,
        "msg_id": "LIVEP256",
        "blocks": ["live-block"],
    }))
    .await;
    assert_eq!(c_bob.expect_type("sent_ack").await["queued"], json!(false));
    let live = c_alice_resume.expect_type("message").await;
    assert_eq!(live["from"], json!(bob.fingerprint));
    assert_eq!(live["msg_id"], json!("LIVEP256"));
}

#[tokio::test(flavor = "multi_thread")]
async fn pgp_lifecycle_revoked_expired_and_malformed_rejections() {
    let (port, dir, _handle, state) = spawn_pgp_server().await;
    let lf = lifecycle_fixtures();
    let good = pigeon_core::pgp::generate_identity(
        "GoodPeer",
        "good@relay.test",
        None,
        pigeon_core::pgp::CurveId::Curve25519,
    )
    .unwrap();
    let other = pigeon_core::pgp::generate_identity(
        "OtherPeer",
        "other@relay.test",
        None,
        pigeon_core::pgp::CurveId::P256,
    )
    .unwrap();

    // 1) Revoked primary key MUST be rejected on Register
    {
        let mut c = TestClient::connect(port).await;
        let payload = format!("pigeon-register:{}:{}", lf.revoked_primary.fingerprint, c.nonce);
        let sig_b64 = pigeon_core::pgp::sign_detached_with_private_key_b64(
            payload.as_bytes(),
            &lf.revoked_primary.private_key,
            "",
        )
        .unwrap();
        c.send_json(json!({
            "type": "register",
            "fingerprint": lf.revoked_primary.fingerprint,
            "public_key": lf.revoked_primary.public_key,
            "sig_b64": sig_b64,
        }))
        .await;
        assert_eq!(c.expect_type("error").await["code"], json!("bad_sig"));
    }

    // 2) Pre-registered account whose stored public_key in SQLite is revoked MUST be rejected on Auth!
    {
        let mut c = TestClient::connect(port).await;
        // First register unrevoked version validly
        c.register_pgp(
            &lf.revoked_primary.fingerprint,
            &lf.revoked_primary.unrevoked_public_key,
            &lf.revoked_primary.private_key,
            None,
        )
        .await;
        c.close().await;

        // Replace stored key in relay SQLite with the revoked certificate
        let db = pigeon_relay::store::open(&dir.path().join("relay.db")).unwrap();
        db.account_upsert(
            &lf.revoked_primary.fingerprint,
            &lf.revoked_primary.public_key,
            None,
            None,
        )
        .unwrap();

        let mut c2 = TestClient::connect(port).await;
        let payload = format!("pigeon-auth:{}:{}", lf.revoked_primary.fingerprint, c2.nonce);
        let sig_b64 = pigeon_core::pgp::sign_detached_with_private_key_b64(
            payload.as_bytes(),
            &lf.revoked_primary.private_key,
            "",
        )
        .unwrap();
        c2.send_json(json!({
            "type": "auth",
            "fingerprint": lf.revoked_primary.fingerprint,
            "sig_b64": sig_b64,
        }))
        .await;
        assert_eq!(c2.expect_type("error").await["code"], json!("bad_sig"));
    }

    // 3) Expired primary key rejected on Register AND on pre-registered SQLite Auth (live + backdated)
    {
        let mut c = TestClient::connect(port).await;
        let payload = format!("pigeon-register:{}:{}", lf.expired_primary.fingerprint, c.nonce);
        let sig_b64 = pigeon_core::pgp::sign_detached_with_private_key_b64(
            payload.as_bytes(),
            &lf.expired_primary.private_key,
            "",
        )
        .unwrap();
        c.send_json(json!({
            "type": "register",
            "fingerprint": lf.expired_primary.fingerprint,
            "public_key": lf.expired_primary.public_key,
            "sig_b64": sig_b64,
        }))
        .await;
        assert_eq!(c.expect_type("error").await["code"], json!("bad_sig"));

        let db = pigeon_relay::store::open(&dir.path().join("relay.db")).unwrap();
        db.account_upsert(
            &lf.expired_primary.fingerprint,
            &lf.expired_primary.public_key,
            None,
            None,
        )
        .unwrap();
        // Direct handle_frame with fixed fixture nonce testing backdated signature
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let mut ctx = ConnCtx {
            nonce: lf.nonce.clone(),
            authed_fpr: None,
            device_id: String::new(),
            frames_this_sec: 0,
            acks_this_sec: 0,
            frames_window_started: Instant::now(),
            in_flight: HashSet::new(),
            last_flushed_id: 0,
        };
        let raw = json!({
            "type": "auth",
            "fingerprint": lf.expired_primary.fingerprint,
            "sig_b64": lf.expired_primary.backdated_auth_sig_b64,
        })
        .to_string();
        assert!(matches!(
            handle_frame(&state, &mut ctx, &raw, &tx),
            FrameOutcome::Reply(ServerFrame::Error { ref code, .. }) if code == "bad_sig"
        ));
    }

    // 4) Revoked signing subkey & non-signing subkey rejected on Auth (with positive unrevoked/valid controls!)
    {
        let db = pigeon_relay::store::open(&dir.path().join("relay.db")).unwrap();
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        for (fpr, good_pub, bad_pub, sig_b64) in [
            (
                &lf.revoked_signing_subkey.fingerprint,
                &lf.revoked_signing_subkey.unrevoked_public_key,
                &lf.revoked_signing_subkey.public_key,
                &lf.revoked_signing_subkey.auth_sig_b64,
            ),
            (
                &lf.non_signing_subkey.fingerprint,
                &lf.non_signing_subkey.valid_signing_public_key,
                &lf.non_signing_subkey.public_key,
                &lf.non_signing_subkey.auth_sig_b64,
            ),
        ] {
            let auth_frame = json!({
                "type": "auth",
                "fingerprint": fpr,
                "sig_b64": sig_b64,
            })
            .to_string();
            db.account_upsert(fpr, good_pub, None, None).unwrap();
            let mut ctx_ok = ConnCtx {
                nonce: lf.nonce.clone(),
                authed_fpr: None,
                device_id: String::new(),
                frames_this_sec: 0,
                acks_this_sec: 0,
                frames_window_started: Instant::now(),
                in_flight: HashSet::new(),
                last_flushed_id: 0,
            };
            assert!(matches!(
                handle_frame(&state, &mut ctx_ok, &auth_frame, &tx),
                FrameOutcome::ReplyWithFlush(ServerFrame::AuthOk { .. })
            ));

            db.account_upsert(fpr, bad_pub, None, None).unwrap();
            let mut ctx_bad = ConnCtx {
                nonce: lf.nonce.clone(),
                authed_fpr: None,
                device_id: String::new(),
                frames_this_sec: 0,
                acks_this_sec: 0,
                frames_window_started: Instant::now(),
                in_flight: HashSet::new(),
                last_flushed_id: 0,
            };
            assert!(matches!(
                handle_frame(&state, &mut ctx_bad, &auth_frame, &tx),
                FrameOutcome::Reply(ServerFrame::Error { ref code, .. }) if code == "bad_sig"
            ));
        }
    }

    // 5) Private key, mixed public||private, doubled public||public, bad CRC-24, reserved Tag-0, tampered nonce,
    //    oversized sig_b64/public_key/bundle, private key inside bundle, and mismatched bundle fingerprint ALL rejected!
    let pub_raw = dearmor_raw(&good.public_key);
    let priv_raw = dearmor_raw(&good.private_key);
    let mixed_pub_priv = armor_public_with_crc(&[pub_raw.as_slice(), priv_raw.as_slice()].concat(), false);
    let doubled_pub = armor_public_with_crc(&[pub_raw.as_slice(), pub_raw.as_slice()].concat(), false);
    let bad_crc = armor_public_with_crc(&pub_raw, true);
    let with_tag0 = armor_public_with_crc(&[pub_raw.as_slice(), &[0xC0u8, 0x00][..]].concat(), false);

    let mut c = TestClient::connect(port).await;
    let valid_payload = format!("pigeon-register:{}:{}", good.fingerprint, c.nonce);
    let valid_sig = pigeon_core::pgp::sign_detached_with_private_key_b64(
        valid_payload.as_bytes(),
        &good.private_key,
        "",
    )
    .unwrap();

    for bad_key in [
        good.private_key.as_str(),
        mixed_pub_priv.as_str(),
        doubled_pub.as_str(),
        bad_crc.as_str(),
        with_tag0.as_str(),
    ] {
        c.send_json(json!({
            "type": "register",
            "fingerprint": good.fingerprint,
            "public_key": bad_key,
            "sig_b64": valid_sig,
        }))
        .await;
        assert_eq!(c.expect_type("error").await["code"], json!("bad_key"));
    }

    // Tampered nonce signature -> bad_sig
    let wrong_nonce_sig = pigeon_core::pgp::sign_detached_with_private_key_b64(
        format!("pigeon-register:{}:wrong-nonce", good.fingerprint).as_bytes(),
        &good.private_key,
        "",
    )
    .unwrap();
    c.send_json(json!({
        "type": "register",
        "fingerprint": good.fingerprint,
        "public_key": good.public_key,
        "sig_b64": wrong_nonce_sig,
    }))
    .await;
    assert_eq!(c.expect_type("error").await["code"], json!("bad_sig"));

    // Oversized sig_b64 (> 256 KiB decoded), oversized public_key (> 2 MiB), oversized bundle (> 2 MiB)
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let mut big_ctx = ConnCtx {
        nonce: "n1".into(),
        authed_fpr: None,
        device_id: String::new(),
        frames_this_sec: 0,
        acks_this_sec: 0,
        frames_window_started: Instant::now(),
        in_flight: HashSet::new(),
        last_flushed_id: 0,
    };
    let big_sig_raw = json!({
        "type": "register",
        "fingerprint": good.fingerprint,
        "public_key": good.public_key,
        "sig_b64": "A".repeat(400_000),
    })
    .to_string();
    assert!(matches!(
        handle_frame(&state, &mut big_ctx, &big_sig_raw, &tx),
        FrameOutcome::Reply(ServerFrame::Error { ref code, .. }) if code == "bad_sig"
    ));
    let big_pub_raw = json!({
        "type": "register",
        "fingerprint": good.fingerprint,
        "public_key": "A".repeat(2 * 1024 * 1024 + 16),
        "sig_b64": valid_sig,
    })
    .to_string();
    assert!(matches!(
        handle_frame(&state, &mut big_ctx, &big_pub_raw, &tx),
        FrameOutcome::Reply(ServerFrame::Error { ref code, .. }) if code == "bad_key"
    ));
    let big_bundle_raw = json!({
        "type": "register",
        "fingerprint": good.fingerprint,
        "public_key": good.public_key,
        "bundle": "A".repeat(2 * 1024 * 1024 + 16),
        "sig_b64": valid_sig,
    })
    .to_string();
    assert!(matches!(
        handle_frame(&state, &mut big_ctx, &big_bundle_raw, &tx),
        FrameOutcome::Reply(ServerFrame::Error { ref code, .. }) if code == "bad_bundle"
    ));

    // Bundle containing private key block -> bad_bundle
    c.send_json(json!({
        "type": "register",
        "fingerprint": good.fingerprint,
        "public_key": good.public_key,
        "bundle": good.private_key,
        "sig_b64": valid_sig,
    }))
    .await;
    assert_eq!(c.expect_type("error").await["code"], json!("bad_bundle"));

    // Valid self-signed BundleV2 belonging to OTHER fingerprint -> bad_bundle
    let other_kr = pigeon_core::bundle::create_keyring(1_700_000_000_000).unwrap();
    let other_bundle = pigeon_core::bundle::build_bundle(&pigeon_core::bundle::BundleSource {
        pgp_public: &other.public_key,
        pgp_fpr: Some(&other.fingerprint),
        pgp_sig: None,
        gen: Some(1),
        keyring: &other_kr,
        certs: vec![],
        revocations: vec![],
    })
    .unwrap();
    c.send_json(json!({
        "type": "register",
        "fingerprint": good.fingerprint,
        "public_key": good.public_key,
        "bundle": serde_json::to_string(&other_bundle).unwrap(),
        "sig_b64": valid_sig,
    }))
    .await;
    assert_eq!(c.expect_type("error").await["code"], json!("bad_bundle"));

    // Verify `good` was never registered after all rejected attempts
    let lookup = http_get_json(port, &format!("/keys/{}", good.fingerprint)).await;
    assert!(lookup["publicKey"].is_null());
}

#[tokio::test(flavor = "multi_thread")]
async fn f02_resume_revalidates_key_lifecycle_and_f03_strict_canonical_b64() {
    let lf = lifecycle_fixtures();
    let (port, dir, _handle, _state) = spawn_pgp_server().await;
    let db_path = dir.path().join("relay.db");

    // F-03: Register & Auth MUST reject whitespace-corrupted and non-canonical Base64 sig_b64
    let good = pigeon_core::pgp::generate_identity(
        "StrictB64User",
        "b64@relay.test",
        None,
        pigeon_core::pgp::CurveId::Curve25519,
    )
    .unwrap();
    let mut c = TestClient::connect(port).await;
    let reg_payload = format!("pigeon-register:{}:{}", good.fingerprint, c.nonce);
    let valid_reg_sig = pigeon_core::pgp::sign_detached_with_private_key_b64(
        reg_payload.as_bytes(),
        &good.private_key,
        "",
    )
    .unwrap();
    let mut non_canonical_variants = vec![
        format!(" {valid_reg_sig} "),
        format!(" {valid_reg_sig}"),
        format!("{valid_reg_sig}\n"),
        format!("{}\n{}", &valid_reg_sig[..8], &valid_reg_sig[8..]),
        format!("{}\t{}", &valid_reg_sig[..8], &valid_reg_sig[8..]),
    ];
    if valid_reg_sig.ends_with('=') {
        non_canonical_variants.push(valid_reg_sig.trim_end_matches('=').to_string());
    } else {
        non_canonical_variants.push(format!("{valid_reg_sig}=="));
    }
    for bad_sig in &non_canonical_variants {
        c.send_json(json!({
            "type": "register",
            "fingerprint": good.fingerprint,
            "public_key": good.public_key,
            "sig_b64": bad_sig,
        }))
        .await;
        assert_eq!(
            c.expect_type("error").await["code"],
            json!("bad_sig"),
            "register must reject non-canonical sig_b64"
        );
    }

    // Valid canonical sig_b64 registers cleanly
    c.send_json(json!({
        "type": "register",
        "fingerprint": good.fingerprint,
        "public_key": good.public_key,
        "sig_b64": valid_reg_sig,
    }))
    .await;
    let good_token = c.expect_type("register_ok").await["token"]
        .as_str()
        .unwrap()
        .to_string();
    c.close().await;

    // F-03 on Auth: leading/trailing spaces, embedded newline, stripped padding MUST be rejected
    let mut c_auth = TestClient::connect(port).await;
    let auth_payload = format!("pigeon-auth:{}:{}", good.fingerprint, c_auth.nonce);
    let valid_auth_sig = pigeon_core::pgp::sign_detached_with_private_key_b64(
        auth_payload.as_bytes(),
        &good.private_key,
        "",
    )
    .unwrap();
    let bad_auth_pad = if valid_auth_sig.ends_with('=') {
        valid_auth_sig.trim_end_matches('=').to_string()
    } else {
        format!("{valid_auth_sig}==")
    };
    for bad_sig in [
        format!(" {valid_auth_sig} "),
        format!("{valid_auth_sig}\r\n"),
        format!("{}\n{}", &valid_auth_sig[..4], &valid_auth_sig[4..]),
        bad_auth_pad,
    ] {
        c_auth
            .send_json(json!({
                "type": "auth",
                "fingerprint": good.fingerprint,
                "sig_b64": bad_sig,
            }))
            .await;
        assert_eq!(
            c_auth.expect_type("error").await["code"],
            json!("bad_sig"),
            "auth must reject non-canonical sig_b64"
        );
    }
    // Control: valid Resume with active stored key still succeeds
    c_auth
        .send_json(json!({ "type": "resume", "token": good_token }))
        .await;
    let resumed_ok = c_auth.expect_type("auth_ok").await;
    assert_eq!(resumed_ok["token"], json!(good_token));
    c_auth.close().await;

    // F-02 (22-resume): Register unrevoked primary key -> get token -> overwrite stored SQLite row directly
    // (simulating out-of-band key revocation/expiration update) -> Resume MUST fail with bad_token & invalidate session!
    let mut c_rev = TestClient::connect(port).await;
    let rev_reg_payload = format!(
        "pigeon-register:{}:{}",
        lf.revoked_primary.fingerprint, c_rev.nonce
    );
    let rev_reg_sig = pigeon_core::pgp::sign_detached_with_private_key_b64(
        rev_reg_payload.as_bytes(),
        &lf.revoked_primary.private_key,
        "",
    )
    .unwrap();
    c_rev
        .send_json(json!({
            "type": "register",
            "fingerprint": lf.revoked_primary.fingerprint,
            "public_key": lf.revoked_primary.unrevoked_public_key,
            "sig_b64": rev_reg_sig,
        }))
        .await;
    let rev_token = c_rev.expect_type("register_ok").await["token"]
        .as_str()
        .unwrap()
        .to_string();
    c_rev.close().await;

    // Directly mutate SQLite row to revoked certificate (bypassing account_upsert)
    {
        let raw_conn = pigeon_relay::store::open(&db_path).unwrap();
        raw_conn
            .0
            .execute(
                "UPDATE accounts SET public_key = ?1 WHERE fingerprint = ?2",
                (&lf.revoked_primary.public_key, &lf.revoked_primary.fingerprint),
            )
            .unwrap();
    }
    let mut c_rev_resume = TestClient::connect(port).await;
    c_rev_resume
        .send_json(json!({ "type": "resume", "token": rev_token }))
        .await;
    assert_eq!(c_rev_resume.expect_type("error").await["code"], json!("bad_token"));
    c_rev_resume.close().await;

    // Restore unrevoked key -> the previously invalidated token MUST STILL fail!
    {
        let raw_conn = pigeon_relay::store::open(&db_path).unwrap();
        raw_conn
            .0
            .execute(
                "UPDATE accounts SET public_key = ?1 WHERE fingerprint = ?2",
                (
                    &lf.revoked_primary.unrevoked_public_key,
                    &lf.revoked_primary.fingerprint,
                ),
            )
            .unwrap();
    }
    let mut c_rev_after = TestClient::connect(port).await;
    c_rev_after
        .send_json(json!({ "type": "resume", "token": rev_token }))
        .await;
    assert_eq!(c_rev_after.expect_type("error").await["code"], json!("bad_token"));
    c_rev_after.close().await;

    // F-02 (expired cert on Resume with matching fingerprint!): seed expired account + valid token hash -> Resume rejected!
    let exp_token = "expired-session-token-f02";
    {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(exp_token.as_bytes());
        let exp_token_hash = hex::encode(h.finalize());
        let raw_conn = pigeon_relay::store::open(&db_path).unwrap();
        raw_conn
            .account_upsert(
                &lf.expired_primary.fingerprint,
                &lf.expired_primary.public_key,
                None,
                None,
            )
            .unwrap();
        raw_conn
            .session_put(&exp_token_hash, &lf.expired_primary.fingerprint)
            .unwrap();
    }
    let mut c_exp_resume = TestClient::connect(port).await;
    c_exp_resume
        .send_json(json!({ "type": "resume", "token": exp_token }))
        .await;
    assert_eq!(c_exp_resume.expect_type("error").await["code"], json!("bad_token"));
    c_exp_resume.close().await;

    // F-02 (mismatched active key stored under good's fingerprint): Resume rejected!
    {
        let raw_conn = pigeon_relay::store::open(&db_path).unwrap();
        raw_conn
            .0
            .execute(
                "UPDATE accounts SET public_key = ?1 WHERE fingerprint = ?2",
                (&lf.v6.public_key, &good.fingerprint),
            )
            .unwrap();
    }
    let mut c_mismatch_resume = TestClient::connect(port).await;
    c_mismatch_resume
        .send_json(json!({ "type": "resume", "token": good_token }))
        .await;
    assert_eq!(
        c_mismatch_resume.expect_type("error").await["code"],
        json!("bad_token")
    );
    c_mismatch_resume.close().await;

    // F-02 (deleted account on Resume): register fresh key, delete account row, Resume MUST fail!
    let mut c_del = TestClient::connect(port).await;
    let del_id = pigeon_core::pgp::generate_identity(
        "DelUser",
        "del@relay.test",
        None,
        pigeon_core::pgp::CurveId::P256,
    )
    .unwrap();
    let del_sig = pigeon_core::pgp::sign_detached_with_private_key_b64(
        format!("pigeon-register:{}:{}", del_id.fingerprint, c_del.nonce).as_bytes(),
        &del_id.private_key,
        "",
    )
    .unwrap();
    c_del
        .send_json(json!({
            "type": "register",
            "fingerprint": del_id.fingerprint,
            "public_key": del_id.public_key,
            "sig_b64": del_sig,
        }))
        .await;
    let del_token = c_del.expect_type("register_ok").await["token"]
        .as_str()
        .unwrap()
        .to_string();
    c_del.close().await;
    {
        let raw_conn = pigeon_relay::store::open(&db_path).unwrap();
        raw_conn
            .0
            .execute("DELETE FROM accounts WHERE fingerprint = ?1", [&del_id.fingerprint])
            .unwrap();
    }
    let mut c_del_resume = TestClient::connect(port).await;
    c_del_resume
        .send_json(json!({ "type": "resume", "token": del_token }))
        .await;
    assert_eq!(c_del_resume.expect_type("error").await["code"], json!("bad_token"));
    c_del_resume.close().await;
}

#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread")]
async fn full_protocol_flow() {
    let (port, _dir, _handle) = spawn_server().await;
    let a_fpr = fpr("aaaa");
    let b_fpr = fpr("bbbb");
    let c_fpr = fpr("cccc");
    let d_fpr = fpr("dddd");

    // HTTP 健康检查
    let health = http_get_json(port, "/health").await;
    assert_eq!(health["ok"], json!(true));
    assert_eq!(health["server"], json!("测试中继"));

    // 1. A、B 注册上线
    let mut a = TestClient::connect(port).await;
    a.register(&a_fpr).await;
    let mut b = TestClient::connect(port).await;
    b.register(&b_fpr).await;

    // 2. C 注册后离线
    {
        let mut c = TestClient::connect(port).await;
        c.register(&c_fpr).await;
        c.close().await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    // 3. 在线查询
    a.send_json(json!({ "type": "presence", "fprs": [a_fpr, b_fpr, c_fpr] })).await;
    let presence = a.expect_type("presence").await;
    let online = presence["online"].as_array().unwrap();
    assert!(online.contains(&json!(a_fpr)) && online.contains(&json!(b_fpr)));
    assert!(!online.contains(&json!(c_fpr)));

    // 4. A → B 在线直投（同样分配持久 queue_id，客户端落库后显式 ACK；若未 ACK 断连则重连可恢复，P0-11）
    a.send_json(json!({ "type": "send", "to": b_fpr, "msg_id": "M1", "blocks": ["block-one"] })).await;
    let ack = a.expect_type("sent_ack").await;
    assert_eq!(ack["queued"], json!(false));
    let msg = b.expect_type("message").await;
    assert_eq!(msg["from"], json!(a_fpr));
    assert_eq!(msg["msg_id"], json!("M1"));
    assert!(msg["group_id"].is_null());
    let m1_qid = msg["queue_id"].as_i64().expect("在线消息必须带持久 queue_id");
    b.send_json(json!({ "type": "ack", "ids": [m1_qid] })).await;
    assert_eq!(b.expect_type("ack_ok").await["deleted"], json!(1));

    // 5. 公钥查询 HTTP
    let key = http_get_json(port, &format!("/keys/{a_fpr}")).await;
    assert_eq!(key["publicKey"], json!(format!("TESTKEY-{a_fpr}")));

    // 6. 群组：A 建群拉 B（双方都收到群状态）
    a.send_json(json!({ "type": "group_create", "name": "项目群", "members": [b_fpr] })).await;
    let ga = a.expect_type("group_state").await;
    let gb = b.expect_type("group_state").await;
    let group_id = ga["group_id"].as_str().unwrap().to_string();
    assert_eq!(gb["group_id"], json!(group_id));
    assert_eq!(ga["name"], json!("项目群"));
    assert_eq!(ga["creator"], json!(a_fpr));
    assert_eq!(ga["members"], json!([a_fpr, b_fpr]));

    // 7. 群消息扇出（A 自己不重复收到，B 收到带 group_id 与 queue_id 并 ACK）
    a.send_json(json!({ "type": "send", "to": group_id, "msg_id": "G1", "blocks": ["gb1", "gb2"] })).await;
    let ack = a.expect_type("sent_ack").await;
    assert_eq!(ack["queued"], json!(false));
    let gm = b.expect_type("message").await;
    assert_eq!(gm["group_id"], json!(group_id));
    assert_eq!(gm["blocks"], json!(["gb1", "gb2"]));
    let g1_qid = gm["queue_id"].as_i64().unwrap();
    b.send_json(json!({ "type": "ack", "ids": [g1_qid] })).await;
    assert_eq!(b.expect_type("ack_ok").await["deleted"], json!(1));

    // 8. B 拉 C 进群 → 群成员都收到新状态
    b.send_json(json!({ "type": "group_add", "group_id": group_id, "fpr": c_fpr })).await;
    let ga2 = a.expect_type("group_state").await;
    assert_eq!(ga2["members"], json!([a_fpr, b_fpr, c_fpr]));
    let _gb2 = b.expect_type("group_state").await;

    // 9. 发给未注册账号 → 报错（target_unknown_account，附带操作上下文，不断开调用方）
    b.send_json(json!({ "type": "send", "to": d_fpr, "msg_id": "M2", "blocks": ["x"] })).await;
    let err = b.expect_type("error").await;
    assert_eq!(err["code"], json!("target_unknown_account"));
    assert_eq!(err["op"], json!("send"));
    assert_eq!(err["msg_id"], json!("M2"));
    assert_eq!(err["target"], json!(d_fpr));

    // 9b. update_bundle 刷新密钥束并返回 bundle_ok（P1-04）
    b.send_json(json!({ "type": "update_bundle", "bundle": "{\"v\":2,\"gen\":2}" })).await;
    let bok = b.expect_type("bundle_ok").await;
    assert_eq!(bok["generation"], json!(2));
    assert!(bok["hash"].as_str().unwrap().len() == 64);

    // 10. B 离线后 A 发消息 → 入队；B 重连 auth 收到后未 ACK 即断连 → 再次重连仍可收到（P0-11）；显式 ACK 后队列清空
    b.close().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    a.send_json(json!({ "type": "send", "to": b_fpr, "msg_id": "M3", "blocks": ["queued-block"] })).await;
    let ack = a.expect_type("sent_ack").await;
    assert_eq!(ack["queued"], json!(true));

    {
        let mut b_drop = TestClient::connect(port).await;
        let queued_count = b_drop.auth(&b_fpr).await;
        assert_eq!(queued_count, 1);
        let queued_msg = b_drop.expect_type("message").await;
        assert_eq!(queued_msg["msg_id"], json!("M3"));
        assert!(queued_msg["queue_id"].as_i64().is_some());
        // 未发送 ack 直接断连
        b_drop.close().await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut b2 = TestClient::connect(port).await;
    let queued_count = b2.auth(&b_fpr).await;
    assert_eq!(queued_count, 1, "未 ACK 断连后离线消息必须保留");
    let queued_msg = b2.expect_type("message").await;
    assert_eq!(queued_msg["msg_id"], json!("M3"));
    assert_eq!(queued_msg["blocks"], json!(["queued-block"]));
    let qid = queued_msg["queue_id"].as_i64().unwrap();
    b2.send_json(json!({ "type": "ack", "ids": [qid] })).await;
    let ack_ok = b2.expect_type("ack_ok").await;
    assert_eq!(ack_ok["deleted"], json!(1));
    let dlv = a.expect_type("delivered").await;
    assert_eq!(dlv["msg_id"], json!("M3"));
    assert_eq!(dlv["to"], json!(b_fpr));

    // ACK 后再重连应为空队列
    b2.close().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut b2 = TestClient::connect(port).await;
    assert_eq!(b2.auth(&b_fpr).await, 0);

    // 11. B 退群 → 剩余成员收到新状态（离开者自己也收到最终状态确认）
    b2.send_json(json!({ "type": "group_leave", "group_id": group_id })).await;
    let ga3 = a.expect_type("group_state").await;
    assert_eq!(ga3["members"], json!([a_fpr, c_fpr]));
    let _leave_confirm = b2.expect_type("group_state").await;

    // 12. 已退群的 B 再发群消息 → 拒绝（C 仍是成员，可以正常发）
    b2.send_json(json!({ "type": "send", "to": group_id, "msg_id": "G2", "blocks": ["x"] })).await;
    let err = b2.expect_type("error").await;
    assert_eq!(err["code"], json!("not_member"));
}

#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread")]
async fn auth_guards_and_bad_frames() {
    let (port, _dir, _handle) = spawn_server().await;
    let a_fpr = fpr("1111");

    let mut a = TestClient::connect(port).await;
    // 未认证 send → 报错
    a.send_json(json!({ "type": "send", "to": a_fpr, "msg_id": "X", "blocks": ["x"] })).await;
    let err = a.expect_type("error").await;
    assert_eq!(err["code"], json!("not_authed"));

    // 坏帧
    a.ws.send(Message::Text("not-json".into())).await.unwrap();
    let err = a.expect_type("error").await;
    assert_eq!(err["code"], json!("bad_frame"));

    // 注册后正常
    a.register(&a_fpr).await;
    // 空块消息 → 拒绝
    a.send_json(json!({ "type": "send", "to": a_fpr, "msg_id": "E", "blocks": [] })).await;
    let err = a.expect_type("error").await;
    assert_eq!(err["code"], json!("bad_blocks"));

    // 给自己发消息（在线）→ 直投回自己（路由帧先于回执帧到达同一连接）
    a.send_json(json!({ "type": "send", "to": a_fpr, "msg_id": "SELF", "blocks": ["hello-me"] })).await;
    let msg = a.expect_type("message").await;
    assert_eq!(msg["msg_id"], json!("SELF"));
    assert!(msg["queue_id"].as_i64().is_some());
    a.expect_type("sent_ack").await;
}

#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread")]
async fn online_disconnect_redelivery_and_in_flight_window_no_storm() {
    let (port, _dir, _handle) = spawn_server().await;
    let a_fpr = fpr("5555");
    let b_fpr = fpr("6666");

    let mut a = TestClient::connect(port).await;
    a.register(&a_fpr).await;
    let mut b = TestClient::connect(port).await;
    b.register(&b_fpr).await;

    // P0-11: 在线发送但 B 未 ACK 就断连 -> B 重连必须收到该消息不丢包
    a.send_json(json!({ "type": "send", "to": b_fpr, "msg_id": "ONLINE_UNACK", "blocks": ["p011"] })).await;
    assert_eq!(a.expect_type("sent_ack").await["queued"], json!(false));
    let live_msg = b.expect_type("message").await;
    assert_eq!(live_msg["msg_id"], json!("ONLINE_UNACK"));
    b.close().await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut b_re = TestClient::connect(port).await;
    assert_eq!(b_re.auth(&b_fpr).await, 1);
    let redelivered = b_re.expect_type("message").await;
    assert_eq!(redelivered["msg_id"], json!("ONLINE_UNACK"));
    let qid = redelivered["queue_id"].as_i64().unwrap();
    b_re.send_json(json!({ "type": "ack", "ids": [qid] })).await;
    assert_eq!(b_re.expect_type("ack_ok").await["deleted"], json!(1));
    b_re.close().await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // NEW-P1-01: 离线积压 65 条消息，逐条 ACK 仅补发第 65 条，总计严格 65 帧消息（杜绝 O(N^2) 重发与限速）
    for i in 0..65usize {
        if i > 0 && i % 25 == 0 {
            tokio::time::sleep(Duration::from_millis(1050)).await;
        }
        a.send_json(json!({ "type": "send", "to": b_fpr, "msg_id": format!("Q{i}"), "blocks": ["blk"] })).await;
        assert_eq!(a.expect_type("sent_ack").await["queued"], json!(true));
    }

    let mut b_drain = TestClient::connect(port).await;
    assert_eq!(b_drain.auth(&b_fpr).await, 65);
    let mut first_page_qids = Vec::with_capacity(64);
    for i in 0..64usize {
        let m = b_drain.expect_type("message").await;
        assert_eq!(m["msg_id"], json!(format!("Q{i}")));
        first_page_qids.push(m["queue_id"].as_i64().unwrap());
    }
    // 逐条确认前 64 条：第 1 次 ACK 释放 1 个空位，仅推 1 条 Q64，其余 63 次 ACK 零重发且不触发限速！
    let mut extra_messages = 0usize;
    let mut q64_qid = None;
    for qid in first_page_qids {
        b_drain.send_json(json!({ "type": "ack", "ids": [qid] })).await;
        let f1 = b_drain.expect_type("ack_ok").await;
        assert_eq!(f1["deleted"], json!(1));
        if q64_qid.is_none() {
            let m64 = b_drain.expect_type("message").await;
            assert_eq!(m64["msg_id"], json!("Q64"));
            q64_qid = Some(m64["queue_id"].as_i64().unwrap());
            extra_messages += 1;
        }
    }
    assert_eq!(extra_messages, 1, "65 条消息在途窗口只应额外补发第 65 条");
    b_drain.send_json(json!({ "type": "ack", "ids": [q64_qid.unwrap()] })).await;
    assert_eq!(b_drain.expect_type("ack_ok").await["deleted"], json!(1));
}

#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread")]
async fn directory_visibility_and_key_lookup_while_hidden() {
    let (port, _dir, _handle) = spawn_server().await;
    let health = http_get_json(port, "/health").await;
    assert_eq!(health["directory_enabled"], json!(true));

    let a_fpr = fpr("aaaa");
    let b_fpr = fpr("bbbb");
    let c_fpr = fpr("cccc");

    let mut a = TestClient::connect(port).await;
    a.register(&a_fpr).await;

    // B 零窗口隐藏注册
    let mut b = TestClient::connect(port).await;
    b.send_json(json!({
        "type": "register",
        "fingerprint": b_fpr,
        "public_key": format!("TESTKEY-{b_fpr}"),
        "sig_b64": "dGVzdA==",
        "discoverable": false,
    }))
    .await;
    let b_reg = b.expect_type("register_ok").await;
    assert_eq!(b_reg["discoverable"], json!(false));
    assert_eq!(b_reg["directory_enabled"], json!(true));
    let b_tok = b_reg["token"].as_str().unwrap().to_string();

    // C 可见注册后下线
    let mut c = TestClient::connect(port).await;
    c.send_json(json!({
        "type": "register",
        "fingerprint": c_fpr,
        "public_key": format!("TESTKEY-{c_fpr}"),
        "bundle": "{\"v\":2}",
        "sig_b64": "dGVzdA==",
    }))
    .await;
    let c_reg = c.expect_type("register_ok").await;
    assert_eq!(c_reg["discoverable"], json!(true));
    c.close().await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    // A 查询目录：仅见 C（不含自己 A，不含隐藏 B）
    a.send_json(json!({ "type": "directory_list", "req_id": "d1" })).await;
    let d1 = a.expect_type("directory").await;
    assert_eq!(d1["req_id"], json!("d1"));
    assert_eq!(d1["enabled"], json!(true));
    assert_eq!(d1["total"], json!(1));
    assert_eq!(d1["has_more"], json!(false));
    assert_eq!(d1["members"][0]["fingerprint"], json!(c_fpr));
    assert_eq!(d1["members"][0]["has_bundle"], json!(true));
    assert_eq!(d1["members"][0]["online"], json!(false));

    // key_lookup 对隐藏用户依然有效
    a.send_json(json!({ "type": "key_lookup", "fingerprint": b_fpr })).await;
    let k = a.expect_type("key").await;
    assert_eq!(k["public_key"], json!(format!("TESTKEY-{b_fpr}")));

    // resume 省略 discoverable 时保留隐藏态
    b.close().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut b2 = TestClient::connect(port).await;
    b2.send_json(json!({ "type": "resume", "token": b_tok })).await;
    let b_res = b2.expect_type("auth_ok").await;
    assert_eq!(b_res["discoverable"], json!(false));

    // 动态切为可见 -> 在线排在离线 C 之前
    b2.send_json(json!({ "type": "set_discoverable", "discoverable": true })).await;
    let vis = b2.expect_type("visibility_ok").await;
    assert_eq!(vis["discoverable"], json!(true));

    a.send_json(json!({ "type": "directory_list", "req_id": "d2", "limit": 1, "offset": 0 })).await;
    let d2 = a.expect_type("directory").await;
    assert_eq!(d2["total"], json!(2));
    assert_eq!(d2["has_more"], json!(true));
    assert_eq!(d2["members"][0]["fingerprint"], json!(b_fpr));
    assert_eq!(d2["members"][0]["online"], json!(true));

    // 测试关闭目录的中继
    let dir2 = tempfile::tempdir().unwrap();
    let cfg2 = Config {
        data_dir: dir2.path().to_path_buf(),
        server_name: "禁用目录中继".into(),
        allow_directory: false,
        ..Config::default()
    };
    let state2 = AppState::new(cfg2, Verifier::AcceptAll).unwrap();
    let handle2 = serve(state2, 0).await.unwrap();
    assert_eq!(http_get_json(handle2.port, "/health").await["directory_enabled"], json!(false));
    let mut x = TestClient::connect(handle2.port).await;
    x.register(&a_fpr).await;
    x.send_json(json!({ "type": "directory_list", "req_id": "off1" })).await;
    let off = x.expect_type("directory").await;
    assert_eq!(off["enabled"], json!(false));
    assert_eq!(off["members"], json!([]));
    assert_eq!(off["total"], json!(0));
}

#[tokio::test(flavor = "multi_thread")]
async fn pgp_directory_derives_name_and_supports_hidden_register() {
    let (port, _dir, _handle, _state) = spawn_pgp_server().await;
    let health = http_get_json(port, "/health").await;
    assert_eq!(health["directory_enabled"], json!(true));

    let alice = pigeon_core::pgp::generate_identity(
        "Alice",
        "alice@example.com",
        None,
        pigeon_core::pgp::CurveId::Curve25519,
    )
    .unwrap();
    let bob = pigeon_core::pgp::generate_identity(
        "Bob 无邮箱",
        "",
        None,
        pigeon_core::pgp::CurveId::Curve25519,
    )
    .unwrap();
    let carol = pigeon_core::pgp::generate_identity(
        "Carol",
        "carol@example.com",
        None,
        pigeon_core::pgp::CurveId::Curve25519,
    )
    .unwrap();

    let mut a = TestClient::connect(port).await;
    a.register_pgp(&alice.fingerprint, &alice.public_key, &alice.private_key, None).await;

    let mut b = TestClient::connect(port).await;
    b.register_pgp(&bob.fingerprint, &bob.public_key, &bob.private_key, None).await;

    // Carol 隐藏注册
    let mut c = TestClient::connect(port).await;
    let payload = format!("pigeon-register:{}:{}", carol.fingerprint, c.nonce);
    let sig_b64 = pigeon_core::pgp::sign_detached_with_private_key_b64(payload.as_bytes(), &carol.private_key, "").unwrap();
    c.send_json(json!({
        "type": "register",
        "fingerprint": carol.fingerprint,
        "public_key": carol.public_key,
        "sig_b64": sig_b64,
        "discoverable": false,
    }))
    .await;
    assert_eq!(c.expect_type("register_ok").await["discoverable"], json!(false));

    a.send_json(json!({ "type": "directory_list", "req_id": "pgp1" })).await;
    let d = a.expect_type("directory").await;
    assert_eq!(d["enabled"], json!(true));
    assert_eq!(d["total"], json!(1));
    assert_eq!(d["members"][0]["fingerprint"], json!(bob.fingerprint));
    assert_eq!(d["members"][0]["display_name"], json!("Bob 无邮箱"));
    assert_eq!(d["members"][0]["online"], json!(true));

    // key_lookup 仍能拉取隐藏的 Carol 公钥
    a.send_json(json!({ "type": "key_lookup", "fingerprint": carol.fingerprint })).await;
    let k = a.expect_type("key").await;
    assert_eq!(k["public_key"], json!(carol.public_key.trim()));

    // DIR-P2-01: directory_list 参数错误必须回显 req_id
    a.send_json(json!({
        "type": "directory_list",
        "req_id": "req-err-1",
        "query": "x".repeat(129),
    }))
    .await;
    let dir_err = a.expect_type("error").await;
    assert_eq!(dir_err["code"], json!("bad_frame"));
    assert_eq!(dir_err["op"], json!("directory_list"));
    assert_eq!(dir_err["req_id"], json!("req-err-1"));

    // DIR-P1-03: 已吊销与已过期账号必须被 directory_list 过滤，仅保留有效账号 Bob
    let lf = lifecycle_fixtures();
    let db = pigeon_relay::store::open(&_dir.path().join("relay.db")).unwrap();
    db.account_upsert(&lf.revoked_primary.fingerprint, &lf.revoked_primary.public_key, None, Some(true)).unwrap();
    db.account_upsert(&lf.expired_primary.fingerprint, &lf.expired_primary.public_key, None, Some(true)).unwrap();
    // P2-4: 指纹与公钥派生指纹不匹配的异常存量行必须被排除
    let wrong_fpr = "0".repeat(40);
    db.account_upsert(&wrong_fpr, &lf.v6.public_key, None, Some(true)).unwrap();
    a.send_json(json!({ "type": "directory_list", "req_id": "pgp-life" })).await;
    let d_life = a.expect_type("directory").await;
    assert_eq!(d_life["total"], json!(1));
    assert_eq!(d_life["members"][0]["fingerprint"], json!(bob.fingerprint));

    // P2-2: 字符串 limit 与显式 null query 必须返回 bad_frame 且保留 op + req_id
    a.send_json(json!({ "type": "directory_list", "req_id": "bad-lim", "limit": "50" })).await;
    let err_lim = a.expect_type("error").await;
    assert_eq!(err_lim["code"], json!("bad_frame"));
    assert_eq!(err_lim["op"], json!("directory_list"));
    assert_eq!(err_lim["req_id"], json!("bad-lim"));

    a.send_json(json!({ "type": "directory_list", "req_id": "null-q", "query": null })).await;
    let err_null = a.expect_type("error").await;
    assert_eq!(err_null["code"], json!("bad_frame"));
    assert_eq!(err_null["op"], json!("directory_list"));
    assert_eq!(err_null["req_id"], json!("null-q"));

    // P2-2: 限速错误同样保留 op + req_id
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let mut rctx = ConnCtx {
        nonce: "n".into(),
        authed_fpr: Some(alice.fingerprint.clone()),
        device_id: String::new(),
        frames_this_sec: 30,
        acks_this_sec: 0,
        frames_window_started: Instant::now(),
        in_flight: HashSet::new(),
        last_flushed_id: 0,
    };
    let rl_raw = json!({ "type": "directory_list", "req_id": "rl-rust" }).to_string();
    assert!(matches!(
        handle_frame(&_state, &mut rctx, &rl_raw, &tx),
        FrameOutcome::Reply(ServerFrame::Error { ref code, ref op, ref req_id, .. })
            if code == "rate_limited" && op.as_deref() == Some("directory_list") && req_id.as_deref() == Some("rl-rust")
    ));
}

#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread")]
async fn group_add_enforces_max_group_members_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        data_dir: dir.path().to_path_buf(),
        server_name: "人数上限测试".into(),
        max_group_members: 2,
        ..Config::default()
    };
    let state = AppState::new(cfg, Verifier::AcceptAll).unwrap();
    let handle = serve(state, 0).await.unwrap();

    let a_fpr = fpr("11");
    let b_fpr = fpr("22");
    let c_fpr = fpr("33");

    let mut a = TestClient::connect(handle.port).await;
    a.register(&a_fpr).await;
    let mut b = TestClient::connect(handle.port).await;
    b.register(&b_fpr).await;
    let mut c = TestClient::connect(handle.port).await;
    c.register(&c_fpr).await;

    a.send_json(json!({ "type": "group_create", "name": "二人群", "members": [b_fpr] })).await;
    let g = a.expect_type("group_state").await;
    let gid = g["group_id"].as_str().unwrap().to_string();
    assert_eq!(g["members"].as_array().unwrap().len(), 2);

    // 幂等重加已有成员不应触发 too_many_members
    a.send_json(json!({ "type": "group_add", "group_id": gid, "fpr": b_fpr })).await;
    let dup = a.expect_type("group_state").await;
    assert_eq!(dup["members"].as_array().unwrap().len(), 2);

    // 尝试添加第 3 人必须返回 too_many_members 且群成员保持 2 人
    a.send_json(json!({ "type": "group_add", "group_id": gid, "fpr": c_fpr })).await;
    let err = a.expect_type("error").await;
    assert_eq!(err["code"], json!("too_many_members"));
    assert_eq!(err["op"], json!("group_add"));
}

#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread")]
async fn offline_queue_ack_emits_delivered_receipts_and_send_errors_include_context() {
    let (port, _dir, _handle) = spawn_server().await;
    let a_fpr = fpr("aa");
    let b_fpr = fpr("bb");
    let c_fpr = fpr("cc");

    let mut a = TestClient::connect(port).await;
    a.register(&a_fpr).await;
    let mut b = TestClient::connect(port).await;
    let b_token = b.register(&b_fpr).await;
    let mut c = TestClient::connect(port).await;
    let c_token = c.register(&c_fpr).await;

    a.send_json(json!({ "type": "group_create", "name": "交付群", "members": [b_fpr, c_fpr] }))
        .await;
    let g = a.expect_type("group_state").await;
    let gid = g["group_id"].as_str().unwrap().to_string();
    let _ = b.expect_type("group_state").await;
    let _ = c.expect_type("group_state").await;

    // 断开 b 和 c，让二者离线
    drop(b);
    drop(c);
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 私聊与群聊离线入队
    a.send_json(json!({ "type": "send", "to": b_fpr, "msg_id": "DM-DLV-1", "blocks": ["b1"] }))
        .await;
    let dm_ack = a.expect_type("sent_ack").await;
    assert_eq!(dm_ack["queued"], json!(true));

    a.send_json(json!({ "type": "send", "to": gid, "msg_id": "GRP-DLV-1", "blocks": ["g1"] }))
        .await;
    let grp_ack = a.expect_type("sent_ack").await;
    assert_eq!(grp_ack["queued"], json!(true));

    // 发送到不存在群组时，错误帧包含 op="send" 和 msg_id
    a.send_json(json!({ "type": "send", "to": "g_deadbeef1234", "msg_id": "BAD-GRP-1", "blocks": ["x"] }))
        .await;
    let bad_err = a.expect_type("error").await;
    assert_eq!(bad_err["code"], json!("unknown_group"));
    assert_eq!(bad_err["op"], json!("send"));
    assert_eq!(bad_err["msg_id"], json!("BAD-GRP-1"));

    // Bob 上线冲刷并 ACK 两条消息：Alice 收到私聊 delivered，但不提前收到群聊 delivered
    let mut b2 = TestClient::connect(port).await;
    b2.send_json(json!({ "type": "resume", "token": b_token })).await;
    let _ = b2.expect_type("auth_ok").await;
    let m1 = b2.expect_type("message").await;
    let m2 = b2.expect_type("message").await;
    let dm_qid = if m1["msg_id"] == "DM-DLV-1" { m1["queue_id"].as_i64().unwrap() } else { m2["queue_id"].as_i64().unwrap() };
    let grp_qid = if m1["msg_id"] == "GRP-DLV-1" { m1["queue_id"].as_i64().unwrap() } else { m2["queue_id"].as_i64().unwrap() };
    b2.send_json(json!({ "type": "ack", "ids": [dm_qid, grp_qid] })).await;
    assert_eq!(b2.expect_type("ack_ok").await["deleted"], json!(2));

    let dlv_dm = a.expect_type("delivered").await;
    assert_eq!(dlv_dm["msg_id"], json!("DM-DLV-1"));
    assert_eq!(dlv_dm["to"], json!(b_fpr));

    // Carol 上线并 ACK 群消息 -> Alice 收到群聊 delivered
    let mut c2 = TestClient::connect(port).await;
    c2.send_json(json!({ "type": "resume", "token": c_token })).await;
    let _ = c2.expect_type("auth_ok").await;
    let cm = c2.expect_type("message").await;
    assert_eq!(cm["msg_id"], json!("GRP-DLV-1"));
    c2.send_json(json!({ "type": "ack", "ids": [cm["queue_id"].as_i64().unwrap()] }))
        .await;
    assert_eq!(c2.expect_type("ack_ok").await["deleted"], json!(1));

    let dlv_grp = a.expect_type("delivered").await;
    assert_eq!(dlv_grp["msg_id"], json!("GRP-DLV-1"));
    assert_eq!(dlv_grp["to"], json!(gid));
}

#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread")]
async fn multi_device_sync_fanout_scoped_ack_and_revoke_parity() {
    let (port, _dir, _handle) = spawn_server().await;
    let a_fpr = fpr("aa");
    let b_fpr = fpr("bb");

    // 1. /health reports device_sync_enabled: true
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut health = String::new();
    stream.read_to_string(&mut health).await.unwrap();
    assert!(health.contains("\"device_sync_enabled\":true"), "health={health}");

    // 2. Register Alice A1 & A2
    let mut a1 = TestClient::connect(port).await;
    a1.send_json(json!({
        "type": "register",
        "fingerprint": a_fpr,
        "public_key": format!("TESTKEY-{a_fpr}"),
        "sig_b64": "dGVzdA==",
        "device_id": "alice_dev_001",
        "device_name": "Mac\u{0007} Pro",
    }))
    .await;
    let a1_ok = a1.expect_type("register_ok").await;
    assert_eq!(a1_ok["device_sync_enabled"], json!(true));
    assert_eq!(a1_ok["device_id"], json!("alice_dev_001"));
    assert_eq!(a1_ok["device_count"], json!(1));
    let a1_token = a1_ok["token"].as_str().unwrap().to_string();

    let mut a2 = TestClient::connect(port).await;
    a2.send_json(json!({
        "type": "auth",
        "fingerprint": a_fpr,
        "sig_b64": "dGVzdA==",
        "device_id": "alice_dev_002",
        "device_name": "Phone",
    }))
    .await;
    let a2_ok = a2.expect_type("auth_ok").await;
    assert_eq!(a2_ok["device_count"], json!(2));
    let a2_token = a2_ok["token"].as_str().unwrap().to_string();
    let changed = a1.expect_type("devices_changed").await;
    assert_eq!(changed["device_count"], json!(2));

    // 3. Resume token device binding check
    let mut bad_res = TestClient::connect(port).await;
    bad_res
        .send_json(json!({ "type": "resume", "token": a1_token, "device_id": "alice_dev_002" }))
        .await;
    assert_eq!(bad_res.expect_type("error").await["code"], json!("bad_token"));

    // 4. Register Bob B1 & B2, disconnect both -> offline fan-out + scoped ACK + single delivered receipt
    let mut b1 = TestClient::connect(port).await;
    b1.send_json(json!({
        "type": "register",
        "fingerprint": b_fpr,
        "public_key": format!("TESTKEY-{b_fpr}"),
        "sig_b64": "dGVzdA==",
        "device_id": "bob_dev_001",
        "device_name": "B1",
    }))
    .await;
    let b1_tok = b1.expect_type("register_ok").await["token"].as_str().unwrap().to_string();

    let mut b2 = TestClient::connect(port).await;
    b2.send_json(json!({
        "type": "auth",
        "fingerprint": b_fpr,
        "sig_b64": "dGVzdA==",
        "device_id": "bob_dev_002",
        "device_name": "B2",
    }))
    .await;
    let b2_tok = b2.expect_type("auth_ok").await["token"].as_str().unwrap().to_string();
    drop(b1);
    drop(b2);
    tokio::time::sleep(Duration::from_millis(80)).await;

    a1.send_json(json!({ "type": "send", "to": b_fpr, "msg_id": "MD-1", "blocks": ["blk"] }))
        .await;
    assert_eq!(a1.expect_type("sent_ack").await["queued"], json!(true));

    let mut b1_on = TestClient::connect(port).await;
    b1_on.send_json(json!({ "type": "resume", "token": b1_tok, "device_id": "bob_dev_001" })).await;
    let _ = b1_on.expect_type("auth_ok").await;
    let b1_m = b1_on.expect_type("message").await;
    let b1_qid = b1_m["queue_id"].as_i64().unwrap();

    let mut b2_on = TestClient::connect(port).await;
    b2_on.send_json(json!({ "type": "resume", "token": b2_tok, "device_id": "bob_dev_002" })).await;
    let _ = b2_on.expect_type("auth_ok").await;
    let b2_m = b2_on.expect_type("message").await;
    let b2_qid = b2_m["queue_id"].as_i64().unwrap();
    assert_ne!(b1_qid, b2_qid);

    // B1 cannot ACK B2's row
    b1_on.send_json(json!({ "type": "ack", "ids": [b2_qid] })).await;
    assert_eq!(b1_on.expect_type("ack_ok").await["deleted"], json!(0));

    // B1 ACKs own row -> Alice receives delivered once (broadcast to both A1 and A2)
    b1_on.send_json(json!({ "type": "ack", "ids": [b1_qid] })).await;
    assert_eq!(b1_on.expect_type("ack_ok").await["deleted"], json!(1));
    let dlv = a1.expect_type("delivered").await;
    assert_eq!(dlv["msg_id"], json!("MD-1"));
    assert_eq!(dlv["to"], json!(b_fpr));
    let dlv_a2 = a2.expect_type("delivered").await;
    assert_eq!(dlv_a2["msg_id"], json!("MD-1"));
    assert_eq!(dlv_a2["to"], json!(b_fpr));

    // B2 ACKs own row -> no duplicate delivered
    b2_on.send_json(json!({ "type": "ack", "ids": [b2_qid] })).await;
    assert_eq!(b2_on.expect_type("ack_ok").await["deleted"], json!(1));

    // 5. sync_send / sync_message
    a1.send_json(json!({ "type": "sync_send", "msg_id": "SYNC-1", "blocks": ["s1"] })).await;
    assert_eq!(a1.expect_type("sync_ack").await, json!({ "type": "sync_ack", "msg_id": "SYNC-1", "delivered": 1, "queued": 0 }));
    let sm = a2.expect_type("sync_message").await;
    assert_eq!(sm["from_device_id"], json!("alice_dev_001"));
    assert_eq!(sm["msg_id"], json!("SYNC-1"));
    a2.send_json(json!({ "type": "ack", "ids": [sm["queue_id"].as_i64().unwrap()] })).await;
    assert_eq!(a2.expect_type("ack_ok").await["deleted"], json!(1));

    // 6. device_list / device_rename / device_revoke (kicks live socket + invalidates token)
    a1.send_json(json!({ "type": "device_list", "req_id": "dl1" })).await;
    let list = a1.expect_type("devices").await;
    assert_eq!(list["req_id"], json!("dl1"));
    assert_eq!(list["devices"].as_array().unwrap().len(), 2);

    a1.send_json(json!({ "type": "device_rename", "req_id": "dr1", "device_name": "主力电脑" })).await;
    let ren = a1.expect_type("device_ok").await;
    assert_eq!(ren["device_name"], json!("主力电脑"));

    a1.send_json(json!({ "type": "device_revoke", "req_id": "rv-self", "device_id": "alice_dev_001" })).await;
    assert_eq!(a1.expect_type("error").await["code"], json!("cannot_revoke_self"));

    a1.send_json(json!({ "type": "device_revoke", "req_id": "rv2", "device_id": "alice_dev_002" })).await;
    let rev_ok = a1.expect_type("device_ok").await;
    assert_eq!(rev_ok["device_count"], json!(1));
    let kicked = a2.expect_type("error").await;
    assert_eq!(kicked["code"], json!("device_revoked"));

    let mut a2_after = TestClient::connect(port).await;
    a2_after
        .send_json(json!({ "type": "resume", "token": a2_token, "device_id": "alice_dev_002" }))
        .await;
    assert_eq!(a2_after.expect_type("error").await["code"], json!("bad_token"));
}

#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread")]
async fn round1_audit_regressions_migration_revoked_resume_cross_kind_and_partial_queue_full() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        data_dir: dir.path().to_path_buf(),
        queue_max: 5,
        ..Config::default()
    };
    let state = AppState::new(cfg, Verifier::AcceptAll).unwrap();
    let handle = serve(state, 0).await.unwrap();
    let port = handle.port;

    let a_fpr = fpr("1a");
    let b_fpr = fpr("2b");
    let c_fpr = fpr("3c");

    // [P1-01] Legacy account gets offline msg before registering first device -> migrated on first device auth
    let mut a1 = TestClient::connect(port).await;
    a1.send_json(json!({
        "type": "register", "fingerprint": a_fpr, "public_key": "KA", "sig_b64": "dGVzdA==",
        "device_id": "a_r1_dev_001", "device_name": "A1"
    })).await;
    let _ = a1.expect_type("register_ok").await;

    let mut b_leg = TestClient::connect(port).await;
    b_leg.register(&b_fpr).await;
    drop(b_leg);
    tokio::time::sleep(Duration::from_millis(60)).await;

    a1.send_json(json!({ "type": "send", "to": b_fpr, "msg_id": "PRE-UPG-RUST", "blocks": ["old"] })).await;
    assert_eq!(a1.expect_type("sent_ack").await["queued"], json!(true));

    let mut b1 = TestClient::connect(port).await;
    b1.send_json(json!({
        "type": "auth", "fingerprint": b_fpr, "sig_b64": "dGVzdA==",
        "device_id": "b_r1_dev_001", "device_name": "B1"
    })).await;
    let _ = b1.expect_type("auth_ok").await;
    let migrated = b1.expect_type("message").await;
    assert_eq!(migrated["msg_id"], json!("PRE-UPG-RUST"));
    b1.send_json(json!({ "type": "ack", "ids": [migrated["queue_id"].as_i64().unwrap()] })).await;
    assert_eq!(b1.expect_type("ack_ok").await["deleted"], json!(1));
    let _ = a1.expect_type("delivered").await;

    // [P1-02] Revoked device's bound token + explicit matching device_id rejects bad_token & never recreates device
    let mut a2 = TestClient::connect(port).await;
    a2.send_json(json!({
        "type": "auth", "fingerprint": a_fpr, "sig_b64": "dGVzdA==",
        "device_id": "a_r1_dev_002", "device_name": "A2"
    })).await;
    let a2_tok = a2.expect_type("auth_ok").await["token"].as_str().unwrap().to_string();
    let _ = a1.expect_type("devices_changed").await;
    a1.send_json(json!({ "type": "device_revoke", "req_id": "rv1", "device_id": "a_r1_dev_002" })).await;
    let _ = a1.expect_type("device_ok").await;
    assert_eq!(a2.expect_type("error").await["code"], json!("device_revoked"));
    let mut a2_res = TestClient::connect(port).await;
    a2_res.send_json(json!({ "type": "resume", "token": a2_tok, "device_id": "a_r1_dev_002" })).await;
    assert_eq!(a2_res.expect_type("error").await["code"], json!("bad_token"));
    a1.send_json(json!({ "type": "device_list", "req_id": "dl1" })).await;
    let devs = a1.expect_type("devices").await;
    assert_eq!(devs["devices"].as_array().unwrap().len(), 1);

    // [P1-03] Same msg_id across msg and sync does not collide
    let mut a3 = TestClient::connect(port).await;
    a3.send_json(json!({
        "type": "auth", "fingerprint": a_fpr, "sig_b64": "dGVzdA==",
        "device_id": "a_r1_dev_003", "device_name": "A3"
    })).await;
    let _ = a3.expect_type("auth_ok").await;
    let _ = a1.expect_type("devices_changed").await;
    a1.send_json(json!({ "type": "send", "to": a_fpr, "msg_id": "SAME-ID", "blocks": ["m"] })).await;
    let _ = a1.expect_type("message").await;
    let _ = a1.expect_type("sent_ack").await;
    a1.send_json(json!({ "type": "sync_send", "msg_id": "SAME-ID", "blocks": ["s"] })).await;
    assert_eq!(a1.expect_type("sync_ack").await["delivered"], json!(1));
    let f1 = a3.next_frame().await;
    let f2 = a3.next_frame().await;
    let types = [f1["type"].as_str().unwrap(), f2["type"].as_str().unwrap()];
    assert!(types.contains(&"message") && types.contains(&"sync_message"), "got {types:?}");

    // [P1-04] Full offline B2 does not block B1 or group chat; all-full rolls back atomically
    let mut c1 = TestClient::connect(port).await;
    c1.send_json(json!({
        "type": "register", "fingerprint": c_fpr, "public_key": "KC", "sig_b64": "dGVzdA==",
        "device_id": "c_r1_dev_001", "device_name": "C1"
    })).await;
    let _ = c1.expect_type("register_ok").await;
    let mut b2 = TestClient::connect(port).await;
    b2.send_json(json!({
        "type": "auth", "fingerprint": b_fpr, "sig_b64": "dGVzdA==",
        "device_id": "b_r1_dev_002", "device_name": "B2"
    })).await;
    let _ = b2.expect_type("auth_ok").await;
    let _ = b1.expect_type("devices_changed").await;
    drop(b2);
    tokio::time::sleep(Duration::from_millis(60)).await;
    for i in 0..5 {
        a1.send_json(json!({ "type": "send", "to": b_fpr, "msg_id": format!("FB2-{i}"), "blocks": ["x"] })).await;
        let _ = a1.expect_type("sent_ack").await;
        let bm = b1.expect_type("message").await;
        b1.send_json(json!({ "type": "ack", "ids": [bm["queue_id"].as_i64().unwrap()] })).await;
        let _ = b1.expect_type("ack_ok").await;
    }
    a1.send_json(json!({ "type": "send", "to": b_fpr, "msg_id": "SKIP-B2", "blocks": ["ok"] })).await;
    assert_eq!(a1.expect_type("sent_ack").await["queued"], json!(false));
    let _ = b1.expect_type("message").await;

    // Now fill B1 to queue_max = 5 (SKIP-B2 already occupies 1 un-ACKed slot) -> ALL of Bob's devices full -> group send rolls back with queue_full
    for i in 0..4 {
        a1.send_json(json!({ "type": "send", "to": b_fpr, "msg_id": format!("FB1-{i}"), "blocks": ["x"] })).await;
        let _ = a1.expect_type("sent_ack").await;
        let _ = b1.expect_type("message").await;
    }
    a1.send_json(json!({ "type": "group_create", "name": "G", "members": [b_fpr, c_fpr] })).await;
    let gid = a1.expect_type("group_state").await["group_id"].as_str().unwrap().to_string();
    let _ = b1.expect_type("group_state").await;
    let _ = c1.expect_type("group_state").await;
    a1.send_json(json!({ "type": "send", "to": gid, "msg_id": "ALL-FULL", "blocks": ["x"] })).await;
    assert_eq!(a1.expect_type("error").await["code"], json!("queue_full"));

    // Broadcast sync_send skips full sibling when another sibling has room; explicit target rejects queue_full
    let mut a4 = TestClient::connect(port).await;
    a4.send_json(json!({
        "type": "auth", "fingerprint": a_fpr, "sig_b64": "dGVzdA==",
        "device_id": "a_r1_dev_004", "device_name": "A4"
    })).await;
    let _ = a4.expect_type("auth_ok").await;
    let _ = a1.expect_type("devices_changed").await;
    drop(a3);
    tokio::time::sleep(Duration::from_millis(60)).await;
    // a_r1_dev_003 already holds 2 un-ACKed rows (SAME-ID msg + SAME-ID sync), so 3 more fill it to queue_max = 5
    for i in 0..3 {
        a1.send_json(json!({
            "type": "sync_send", "msg_id": format!("FA3-{i}"), "target_device_id": "a_r1_dev_003", "blocks": ["s"]
        })).await;
        let _ = a1.expect_type("sync_ack").await;
    }
    a1.send_json(json!({
        "type": "sync_send", "msg_id": "FA3-OVER", "target_device_id": "a_r1_dev_003", "blocks": ["s"]
    })).await;
    assert_eq!(a1.expect_type("error").await["code"], json!("queue_full"));
    a1.send_json(json!({ "type": "sync_send", "msg_id": "BC-SKIP-A3", "blocks": ["s"] })).await;
    assert_eq!(a1.expect_type("sync_ack").await, json!({ "type": "sync_ack", "msg_id": "BC-SKIP-A3", "delivered": 1, "queued": 0 }));
    assert_eq!(a4.expect_type("sync_message").await["msg_id"], json!("BC-SKIP-A3"));

    // [P2-01] Auth hitting too_many_devices MUST NOT mutate bundle
    for i in 4..=16 {
        let mut d = TestClient::connect(port).await;
        d.send_json(json!({
            "type": "auth", "fingerprint": a_fpr, "sig_b64": "dGVzdA==",
            "device_id": format!("a_r1_cap_{i:03}"), "device_name": "D"
        })).await;
        let _ = d.expect_type("auth_ok").await;
        let _ = a1.expect_type("devices_changed").await;
    }
    let mut over = TestClient::connect(port).await;
    over.send_json(json!({
        "type": "auth", "fingerprint": a_fpr, "sig_b64": "dGVzdA==",
        "bundle": "{\"v\":2,\"gen\":9}",
        "device_id": "a_r1_cap_017", "device_name": "Over"
    })).await;
    assert_eq!(over.expect_type("error").await["code"], json!("too_many_devices"));
    a1.send_json(json!({ "type": "key_lookup", "fingerprint": a_fpr })).await;
    let key_resp = a1.expect_type("key").await;
    assert!(key_resp["bundle"].is_null(), "bundle should not have been mutated: {key_resp}");

    let _ = handle.shutdown.send(true);
}
