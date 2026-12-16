// 协议级集成测试：启动真实服务端（testing 旁路验证器），用 WS 客户端走完整流程
use futures_util::{SinkExt, StreamExt};
use pigeon_relay::{serve, AppState, Config, Verifier};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

struct TestClient {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl TestClient {
    async fn connect(port: u16) -> Self {
        let (ws, _) = connect_async(format!("ws://127.0.0.1:{port}/ws"))
            .await
            .expect("connect");
        let mut c = TestClient { ws };
        let hello = c.expect_type("hello").await;
        assert!(hello["nonce"].as_str().is_some());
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
    async fn auth(&mut self, fpr: &str) -> usize {
        self.send_json(json!({ "type": "auth", "fingerprint": fpr, "sig_b64": "dGVzdA==" }))
            .await;
        let f = self.expect_type("auth_ok").await;
        f["queued"].as_u64().unwrap() as usize
    }

    async fn close(mut self) {
        let _ = self.ws.send(Message::Close(None)).await;
        let _ = self.ws.close(None).await;
    }
}

fn fpr(tag: &str) -> String {
    // 64 位十六进制指纹，不同 tag 不同
    let mut s = String::new();
    for c in tag.bytes() {
        s.push_str(&format!("{c:02x}"));
    }
    let pad = "ab".repeat((64 - s.len()) / 2);
    (s + &pad)[..64].to_string()
}

async fn spawn_server() -> (u16, tempfile::TempDir, pigeon_relay::ServerHandle) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.data_dir = dir.path().to_path_buf();
    config.server_name = "测试中继".into();
    let state = AppState::new(config, Verifier::AcceptAll).unwrap();
    let handle = serve(state, 0).await.unwrap();
    (handle.port, dir, handle)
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

    // 9. 发给未注册账号 → 报错
    b.send_json(json!({ "type": "send", "to": d_fpr, "msg_id": "M2", "blocks": ["x"] })).await;
    let err = b.expect_type("error").await;
    assert_eq!(err["code"], json!("unknown_account"));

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
