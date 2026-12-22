//! Bidirectional Phase 3 `openpgp.js` v6 <-> `pigeon-core::pgp` (`rPGP`) golden-vector
//! interoperability & conformance suite.
//!
//! Covers BOTH directions (TS -> Rust and Rust -> TS) for:
//! 1. `curve25519` (Ed25519 + X25519) and `p256` (NIST P-256) keys (protected & unprotected)
//! 2. `inspect_public_key` (fingerprint, uppercase 16-hex keyId, name/email across all UID forms,
//!    and rejecting private keys)
//! 3. `binary_public_key_to_armored` & `binary_private_key_to_armored` (rejecting mismatched key types)
//! 4. `import_identity`, `verify_passphrase_local`, `change_passphrase` (protect, rotate, strip,
//!    wrong passphrase -> `PassphraseMismatch`, corrupted/truncated/bad-CRC/public-in-private -> `Corrupted`)
//! 5. `encrypt_for_with_key` & `encrypt_for_many_with_key` (mixed curve25519 + p256) -> `decrypt_from_with_key`
//!    (UTF-8 CJK, emoji, LF/CRLF, empty text, leading BOM, `PIGEON_CTX_V1`, signatureOk true/false/none, signerKeyId)
//! 6. `sign_detached_b64_with_key` / `sign_detached_with_private_key_b64` -> `verify_detached_b64`
//!    including `bundle_pgp_binding_payload` & `pigeon-relay` auth challenge compatibility
//! 7. `peek_signer_key_id` on encrypted (None), unencrypted signed (Some uppercase 16-hex), and malformed bytes
//! 8. `encode_pgp_context` / `decode_pgp_context` and `safety_number_v1`
//!
//! Regenerate the checked-in Rust Phase 3 golden vectors with:
//!   `REGENERATE_RUST_PHASE3_VECTORS=1 cargo test --test phase3_interop`

use std::io::{Cursor, Read};
use std::path::PathBuf;

use pgp::armor::Dearmor;
use pgp::composed::{Deserializable, Message, SignedPublicKey, SignedSecretKey, StandaloneSignature};
use pgp::crypto::hash::HashAlgorithm;
use pgp::ser::Serialize as PgpSerialize;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};

use pigeon_core::bundle::bundle_pgp_binding_payload;
use pigeon_core::pgp::{
    binary_private_key_to_armored, binary_public_key_to_armored, change_passphrase,
    decode_pgp_context, decode_strict_b64, decrypt_from_with_key, decrypt_private_key_local,
    encode_b64, encode_pgp_context, encrypt_for_many_with_key, encrypt_for_with_key,
    generate_identity, import_identity, inspect_public_key, peek_signer_key_id, safety_number_v1,
    sign_detached_b64_with_key, sign_detached_with_private_key_b64, verify_detached_b64,
    verify_passphrase_local, CurveId, PgpMessageContext, PgpUnlockOutcome,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Phase3KeyFixture {
    label: String,
    curve: CurveId,
    passphrase: String,
    has_passphrase: bool,
    public_key: String,
    private_key: String,
    binary_public_key_b64: String,
    binary_private_key_b64: String,
    fingerprint: String,
    key_id: String,
    name: String,
    email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Phase3UidCase {
    label: String,
    public_key: String,
    fingerprint: String,
    key_id: String,
    expected_name: String,
    expected_email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Phase3PassphraseChanges {
    fingerprint: String,
    protected_from_plain: String,
    protected_from_plain_pass: String,
    changed_pass_key: String,
    changed_pass_new: String,
    changed_pass_old: String,
    stripped_to_plain: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Phase3MessageFixture {
    label: String,
    sender_label: String,
    recipient_labels: Vec<String>,
    plaintext_input: String,
    expected_decrypted_text: String,
    binary_b64: String,
    expected_signer_key_id: String,
    is_context_payload: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Phase3DetachedSigFixture {
    label: String,
    signer_label: String,
    data_b64: String,
    sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Phase3UnencryptedSigned {
    signer_label: String,
    expected_signer_key_id: String,
    binary_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Phase3ContextCase {
    label: String,
    encoded: String,
    expected_text: String,
    expected_ctx: Option<PgpMessageContext>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Phase3SafetyNumberCase {
    fpr_a: String,
    fpr_b: String,
    expected: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Phase3KeySet {
    alice_curve25519_protected: Phase3KeyFixture,
    bob_curve25519_plain: Phase3KeyFixture,
    carol_p256_protected: Phase3KeyFixture,
    dave_p256_plain: Phase3KeyFixture,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Phase3Fixture {
    producer: String,
    keys: Phase3KeySet,
    uid_cases: Vec<Phase3UidCase>,
    passphrase_changes: Phase3PassphraseChanges,
    messages: Vec<Phase3MessageFixture>,
    detached_sigs: Vec<Phase3DetachedSigFixture>,
    unencrypted_signed: Phase3UnencryptedSigned,
    context_cases: Vec<Phase3ContextCase>,
    safety_numbers: Vec<Phase3SafetyNumberCase>,
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn dearmor_to_bytes(armored: &str) -> Vec<u8> {
    let mut d = Dearmor::new(Cursor::new(armored.trim().as_bytes()));
    d.read_header().expect("valid armor header");
    let mut out = Vec::new();
    d.read_to_end(&mut out).expect("valid armor body/footer");
    out
}

fn make_key_fixture(
    label: &str,
    name: &str,
    email: &str,
    passphrase: &str,
    curve: CurveId,
) -> Phase3KeyFixture {
    let pass_opt = (!passphrase.is_empty()).then_some(passphrase);
    let gen = generate_identity(name, email, pass_opt, curve).expect("generate_identity");
    let info = inspect_public_key(&gen.public_key).expect("inspect_public_key");
    let pub_bin = dearmor_to_bytes(&gen.public_key);
    let priv_bin = dearmor_to_bytes(&gen.private_key);
    Phase3KeyFixture {
        label: label.to_string(),
        curve,
        passphrase: passphrase.to_string(),
        has_passphrase: !passphrase.is_empty(),
        public_key: gen.public_key,
        private_key: gen.private_key,
        binary_public_key_b64: encode_b64(&pub_bin),
        binary_private_key_b64: encode_b64(&priv_bin),
        fingerprint: gen.fingerprint,
        key_id: info.key_id,
        name: info.name,
        email: info.email,
    }
}

fn key_by_label<'a>(keys: &'a Phase3KeySet, label: &str) -> &'a Phase3KeyFixture {
    match label {
        "aliceCurve25519Protected" => &keys.alice_curve25519_protected,
        "bobCurve25519Plain" => &keys.bob_curve25519_plain,
        "carolP256Protected" => &keys.carol_p256_protected,
        "daveP256Plain" => &keys.dave_p256_plain,
        other => panic!("unknown key label: {other}"),
    }
}

fn flip_armor_crc(armored: &str) -> String {
    let mut lines: Vec<String> = armored.lines().map(str::to_string).collect();
    let idx = lines
        .iter()
        .position(|l| l.starts_with('='))
        .expect("CRC-24 line");
    let mut chars: Vec<char> = lines[idx].chars().collect();
    chars[1] = if chars[1] == 'A' { 'B' } else { 'A' };
    lines[idx] = chars.into_iter().collect();
    lines.join("\n")
}

fn generate_rust_phase3_fixture() -> Phase3Fixture {
    let alice = make_key_fixture(
        "aliceCurve25519Protected",
        "Alice",
        "alice@example.com",
        "AlicePass#2026",
        CurveId::Curve25519,
    );
    let bob = make_key_fixture(
        "bobCurve25519Plain",
        "Bob",
        "bob@example.com",
        "",
        CurveId::Curve25519,
    );
    let carol = make_key_fixture(
        "carolP256Protected",
        "Carol",
        "carol@example.com",
        "CarolP256#2026",
        CurveId::P256,
    );
    let dave = make_key_fixture(
        "daveP256Plain",
        "Dave",
        "dave@example.com",
        "",
        CurveId::P256,
    );

    let uid_specs = [
        ("name_and_email", "Alice", "alice@example.com", "Alice", "alice@example.com"),
        ("name_only", "Carol", "", "Carol", ""),
        ("email_only", "", "only@example.com", "", "only@example.com"),
        ("cjk_with_comment", "张三 (Dev)", "zs@example.com", "张三", "zs@example.com"),
        ("empty_uid", "", "", "", ""),
    ];
    let mut uid_cases = Vec::new();
    for (label, name, email, exp_name, exp_email) in uid_specs {
        let gen = generate_identity(name, email, None, CurveId::Curve25519).unwrap();
        let info = inspect_public_key(&gen.public_key).unwrap();
        assert_eq!(info.name, exp_name, "uid case {label}");
        assert_eq!(info.email, exp_email, "uid case {label}");
        uid_cases.push(Phase3UidCase {
            label: label.to_string(),
            public_key: gen.public_key,
            fingerprint: info.fingerprint,
            key_id: info.key_id,
            expected_name: exp_name.to_string(),
            expected_email: exp_email.to_string(),
        });
    }

    // Passphrase changes: plain -> protected -> rotated -> stripped
    let PgpUnlockOutcome::Ok {
        value: protected_from_plain,
    } = change_passphrase(&bob.private_key, "", "BobAdded#1")
    else {
        panic!("protect plain failed");
    };
    let PgpUnlockOutcome::Ok {
        value: changed_pass_key,
    } = change_passphrase(&protected_from_plain, "BobAdded#1", "BobRotated#2")
    else {
        panic!("rotate pass failed");
    };
    let PgpUnlockOutcome::Ok {
        value: stripped_to_plain,
    } = change_passphrase(&changed_pass_key, "BobRotated#2", "")
    else {
        panic!("strip pass failed");
    };

    let PgpUnlockOutcome::Ok { value: alice_sk } =
        decrypt_private_key_local(&alice.private_key, &alice.passphrase)
    else {
        panic!("alice unlock");
    };
    let PgpUnlockOutcome::Ok { value: carol_sk } =
        decrypt_private_key_local(&carol.private_key, &carol.passphrase)
    else {
        panic!("carol unlock");
    };

    let ctx_json = encode_pgp_context(
        "上下文密文\n第二行🕊️",
        &format!("  {}  ", alice.fingerprint.to_ascii_uppercase()),
        Some("room-phase3"),
        Some("MSG-PHASE3-001"),
        Some(&[bob.fingerprint.as_str(), carol.fingerprint.as_str(), bob.fingerprint.as_str()]),
        1_734_400_000_000,
    )
    .unwrap();

    let single_cjk = "你好，密鸽🕊️！\nline2\r\nline3\n";
    let single_cjk_ct = encrypt_for_with_key(single_cjk, &bob.public_key, &alice_sk).unwrap();
    let single_mixed_cr = "x\r\ny\nz\rw";
    let single_mixed_cr_ct =
        encrypt_for_with_key(single_mixed_cr, &bob.public_key, &alice_sk).unwrap();
    let single_empty_ct = encrypt_for_with_key("", &carol.public_key, &alice_sk).unwrap();
    let single_bom = "\u{FEFF}\u{FEFF}double-bom-and-mid\u{FEFF}bom";
    let single_bom_ct = encrypt_for_with_key(single_bom, &dave.public_key, &carol_sk).unwrap();
    let single_ctx_ct = encrypt_for_with_key(&ctx_json, &carol.public_key, &alice_sk).unwrap();
    let multi_mixed_plain = "群组混合曲线测试 Curve25519 + P-256\nlineB";
    let multi_mixed_ct = encrypt_for_many_with_key(
        multi_mixed_plain,
        &[
            alice.public_key.as_str(),
            bob.public_key.as_str(),
            carol.public_key.as_str(),
            dave.public_key.as_str(),
        ],
        &alice_sk,
    )
    .unwrap();

    let messages = vec![
        Phase3MessageFixture {
            label: "single_curve25519_cjk_emoji_crlf".to_string(),
            sender_label: "aliceCurve25519Protected".to_string(),
            recipient_labels: vec!["bobCurve25519Plain".to_string()],
            plaintext_input: single_cjk.to_string(),
            // A13: Binary UTF-8 framing preserves CRLF verbatim
            expected_decrypted_text: single_cjk.to_string(),
            binary_b64: encode_b64(&single_cjk_ct),
            expected_signer_key_id: alice.key_id.clone(),
            is_context_payload: false,
        },
        Phase3MessageFixture {
            label: "single_mixed_crlf_lf_lone_cr".to_string(),
            sender_label: "aliceCurve25519Protected".to_string(),
            recipient_labels: vec!["bobCurve25519Plain".to_string()],
            plaintext_input: single_mixed_cr.to_string(),
            expected_decrypted_text: single_mixed_cr.to_string(),
            binary_b64: encode_b64(&single_mixed_cr_ct),
            expected_signer_key_id: alice.key_id.clone(),
            is_context_payload: false,
        },
        Phase3MessageFixture {
            label: "single_curve25519_to_p256_empty".to_string(),
            sender_label: "aliceCurve25519Protected".to_string(),
            recipient_labels: vec!["carolP256Protected".to_string()],
            plaintext_input: String::new(),
            expected_decrypted_text: String::new(),
            binary_b64: encode_b64(&single_empty_ct),
            expected_signer_key_id: alice.key_id.clone(),
            is_context_payload: false,
        },
        Phase3MessageFixture {
            label: "single_p256_bom".to_string(),
            sender_label: "carolP256Protected".to_string(),
            recipient_labels: vec!["daveP256Plain".to_string()],
            plaintext_input: single_bom.to_string(),
            // A13: Binary UTF-8 framing preserves leading BOMs verbatim
            expected_decrypted_text: single_bom.to_string(),
            binary_b64: encode_b64(&single_bom_ct),
            expected_signer_key_id: carol.key_id.clone(),
            is_context_payload: false,
        },
        Phase3MessageFixture {
            label: "single_ctx_v1_payload".to_string(),
            sender_label: "aliceCurve25519Protected".to_string(),
            recipient_labels: vec!["carolP256Protected".to_string()],
            plaintext_input: ctx_json.clone(),
            expected_decrypted_text: ctx_json.clone(),
            binary_b64: encode_b64(&single_ctx_ct),
            expected_signer_key_id: alice.key_id.clone(),
            is_context_payload: true,
        },
        Phase3MessageFixture {
            label: "multi_recipient_mixed_curve25519_and_p256".to_string(),
            sender_label: "aliceCurve25519Protected".to_string(),
            recipient_labels: vec![
                "aliceCurve25519Protected".to_string(),
                "bobCurve25519Plain".to_string(),
                "carolP256Protected".to_string(),
                "daveP256Plain".to_string(),
            ],
            plaintext_input: multi_mixed_plain.to_string(),
            expected_decrypted_text: multi_mixed_plain.to_string(),
            binary_b64: encode_b64(&multi_mixed_ct),
            expected_signer_key_id: alice.key_id.clone(),
            is_context_payload: false,
        },
    ];

    // Detached signatures: bundlePgpBindingPayload + pigeon-relay auth challenge + P-256 register challenge
    let binding_payload = bundle_pgp_binding_payload(
        2,
        &alice.fingerprint,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
        "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=",
        1,
    )
    .unwrap();
    let binding_sig = sign_detached_b64_with_key(&binding_payload, &alice_sk).unwrap();

    let relay_auth = format!("pigeon-auth:{}:nonce-phase3-abc123", alice.fingerprint);
    let relay_auth_sig = sign_detached_with_private_key_b64(
        relay_auth.as_bytes(),
        &alice.private_key,
        &alice.passphrase,
    )
    .unwrap();

    let relay_reg_p256 = format!("pigeon-register:{}:nonce-p256-xyz789", carol.fingerprint);
    let relay_reg_p256_sig = sign_detached_b64_with_key(relay_reg_p256.as_bytes(), &carol_sk).unwrap();

    let detached_sigs = vec![
        Phase3DetachedSigFixture {
            label: "bundle_v2_pgp_binding".to_string(),
            signer_label: "aliceCurve25519Protected".to_string(),
            data_b64: encode_b64(&binding_payload),
            sig_b64: binding_sig,
        },
        Phase3DetachedSigFixture {
            label: "pigeon_relay_auth_curve25519".to_string(),
            signer_label: "aliceCurve25519Protected".to_string(),
            data_b64: encode_b64(relay_auth.as_bytes()),
            sig_b64: relay_auth_sig,
        },
        Phase3DetachedSigFixture {
            label: "pigeon_relay_register_p256".to_string(),
            signer_label: "carolP256Protected".to_string(),
            data_b64: encode_b64(relay_reg_p256.as_bytes()),
            sig_b64: relay_reg_p256_sig,
        },
    ];

    // Unencrypted signed message for peek_signer_key_id verification
    let (bob_ssk, _) = SignedSecretKey::from_armor_single(Cursor::new(bob.private_key.as_bytes())).unwrap();
    let unenc_signed = Message::new_literal_bytes("", b"unencrypted-signed-peek")
        .sign(OsRng, &bob_ssk.primary_key, String::new, HashAlgorithm::SHA2_256)
        .unwrap()
        .to_bytes()
        .unwrap();
    assert_eq!(peek_signer_key_id(&unenc_signed).as_deref(), Some(bob.key_id.as_str()));

    let ctx_decoded = decode_pgp_context(&ctx_json);
    let extra_ctx_raw = r#"{"v":1,"magic":"PIGEON_CTX_V1","text":"hi","from":"aa","ts":1734400000000,"extraField":99}"#;
    let extra_ctx_dec = decode_pgp_context(extra_ctx_raw);
    let context_cases = vec![
        Phase3ContextCase {
            label: "valid_context_payload".to_string(),
            encoded: ctx_json,
            expected_text: ctx_decoded.text,
            expected_ctx: ctx_decoded.ctx,
        },
        Phase3ContextCase {
            label: "plain_text_fallback".to_string(),
            encoded: "just plain text".to_string(),
            expected_text: "just plain text".to_string(),
            expected_ctx: None,
        },
        Phase3ContextCase {
            label: "invalid_version_fallback".to_string(),
            encoded: r#"{"v":2,"magic":"PIGEON_CTX_V1","text":"bad","from":"a","ts":1}"#.to_string(),
            expected_text: r#"{"v":2,"magic":"PIGEON_CTX_V1","text":"bad","from":"a","ts":1}"#.to_string(),
            expected_ctx: None,
        },
        Phase3ContextCase {
            label: "missing_ts_fallback".to_string(),
            encoded: r#"{"v":1,"magic":"PIGEON_CTX_V1","text":"no-ts","from":"a"}"#.to_string(),
            expected_text: r#"{"v":1,"magic":"PIGEON_CTX_V1","text":"no-ts","from":"a"}"#.to_string(),
            expected_ctx: None,
        },
        Phase3ContextCase {
            label: "string_ts_fallback".to_string(),
            encoded: r#"{"v":1,"magic":"PIGEON_CTX_V1","text":"str-ts","from":"a","ts":"123"}"#.to_string(),
            expected_text: r#"{"v":1,"magic":"PIGEON_CTX_V1","text":"str-ts","from":"a","ts":"123"}"#.to_string(),
            expected_ctx: None,
        },
        Phase3ContextCase {
            label: "extra_fields_stripped".to_string(),
            encoded: extra_ctx_raw.to_string(),
            expected_text: extra_ctx_dec.text,
            expected_ctx: extra_ctx_dec.ctx,
        },
    ];

    let safety_numbers = vec![
        Phase3SafetyNumberCase {
            fpr_a: alice.fingerprint.clone(),
            fpr_b: bob.fingerprint.clone(),
            expected: safety_number_v1(&alice.fingerprint, &bob.fingerprint),
        },
        Phase3SafetyNumberCase {
            fpr_a: format!("  {}  ", bob.fingerprint.to_ascii_uppercase()),
            fpr_b: format!("{} {}", &alice.fingerprint[..20], &alice.fingerprint[20..]),
            expected: safety_number_v1(&alice.fingerprint, &bob.fingerprint),
        },
        Phase3SafetyNumberCase {
            fpr_a: "AΣ 0123".to_string(),
            fpr_b: "FFFF 9999".to_string(),
            expected: safety_number_v1("AΣ 0123", "FFFF 9999"),
        },
    ];

    Phase3Fixture {
        producer: "rust-pigeon-core-phase3".to_string(),
        keys: Phase3KeySet {
            alice_curve25519_protected: alice,
            bob_curve25519_plain: bob.clone(),
            carol_p256_protected: carol,
            dave_p256_plain: dave,
        },
        uid_cases,
        passphrase_changes: Phase3PassphraseChanges {
            fingerprint: bob.fingerprint,
            protected_from_plain,
            protected_from_plain_pass: "BobAdded#1".to_string(),
            changed_pass_key,
            changed_pass_new: "BobRotated#2".to_string(),
            changed_pass_old: "BobAdded#1".to_string(),
            stripped_to_plain,
        },
        messages,
        detached_sigs,
        unencrypted_signed: Phase3UnencryptedSigned {
            signer_label: "bobCurve25519Plain".to_string(),
            expected_signer_key_id: bob.key_id,
            binary_b64: encode_b64(&unenc_signed),
        },
        context_cases,
        safety_numbers,
    }
}

fn verify_fixture_in_rust(fix: &Phase3Fixture) {
    let all_keys = [
        &fix.keys.alice_curve25519_protected,
        &fix.keys.bob_curve25519_plain,
        &fix.keys.carol_p256_protected,
        &fix.keys.dave_p256_plain,
    ];

    // 1) Inspect public keys, binary conversion, import, verify_passphrase, P0-01 negative classification
    for k in &all_keys {
        let info = inspect_public_key(&k.public_key).expect("inspect_public_key");
        assert_eq!(info.fingerprint, k.fingerprint, "key={}", k.label);
        assert_eq!(info.key_id, k.key_id, "key={}", k.label);
        assert_eq!(info.name, k.name, "key={}", k.label);
        assert_eq!(info.email, k.email, "key={}", k.label);
        assert!(inspect_public_key(&k.private_key).is_err(), "must reject private key");

        let pub_bin = decode_strict_b64(&k.binary_public_key_b64, "pub bin").unwrap();
        let priv_bin = decode_strict_b64(&k.binary_private_key_b64, "priv bin").unwrap();
        let re_pub = binary_public_key_to_armored(&pub_bin).unwrap();
        assert_eq!(inspect_public_key(&re_pub).unwrap().fingerprint, k.fingerprint);
        assert!(binary_public_key_to_armored(&priv_bin).is_err());
        let re_priv = binary_private_key_to_armored(&priv_bin).unwrap();
        assert!(matches!(
            verify_passphrase_local(&re_priv, &k.passphrase),
            PgpUnlockOutcome::Ok { .. }
        ));
        assert!(binary_private_key_to_armored(&pub_bin).is_err());

        let PgpUnlockOutcome::Ok { value: imp } = import_identity(&k.private_key, &k.passphrase) else {
            panic!("import_identity failed for {}", k.label);
        };
        assert_eq!(imp.fingerprint, k.fingerprint);
        assert_eq!(imp.has_passphrase, k.has_passphrase);
        assert_eq!(imp.name, k.name);
        assert_eq!(imp.email, k.email);
        assert_eq!(inspect_public_key(&imp.public_key).unwrap().fingerprint, k.fingerprint);

        assert!(matches!(
            verify_passphrase_local(&k.private_key, &k.passphrase),
            PgpUnlockOutcome::Ok { .. }
        ));
        if k.has_passphrase {
            assert!(matches!(
                verify_passphrase_local(&k.private_key, "wrong-passphrase-xyz"),
                PgpUnlockOutcome::PassphraseMismatch { .. }
            ));
            assert!(matches!(
                verify_passphrase_local(&k.private_key, ""),
                PgpUnlockOutcome::PassphraseMismatch { .. }
            ));
            assert!(matches!(
                import_identity(&k.private_key, "wrong-passphrase-xyz"),
                PgpUnlockOutcome::PassphraseMismatch { .. }
            ));
        }

        // Corrupted armor / truncated / bad CRC / public key in private slot -> Corrupted (NEVER PassphraseMismatch)
        assert!(matches!(
            verify_passphrase_local(&k.public_key, &k.passphrase),
            PgpUnlockOutcome::Corrupted { .. }
        ));
        let truncated = &k.private_key[..k.private_key.len() / 2];
        assert!(matches!(
            verify_passphrase_local(truncated, &k.passphrase),
            PgpUnlockOutcome::Corrupted { .. }
        ));
        let bad_crc = flip_armor_crc(&k.private_key);
        assert!(matches!(
            verify_passphrase_local(&bad_crc, &k.passphrase),
            PgpUnlockOutcome::Corrupted { .. }
        ));
    }

    // 2) UID inspection matrix
    for u in &fix.uid_cases {
        let info = inspect_public_key(&u.public_key).expect("uid inspect");
        assert_eq!(info.fingerprint, u.fingerprint, "uid={}", u.label);
        assert_eq!(info.key_id, u.key_id, "uid={}", u.label);
        assert_eq!(info.name, u.expected_name, "uid={}", u.label);
        assert_eq!(info.email, u.expected_email, "uid={}", u.label);
    }

    // 3) Passphrase changes produced by peer runtime
    let pc = &fix.passphrase_changes;
    assert!(matches!(
        verify_passphrase_local(&pc.protected_from_plain, &pc.protected_from_plain_pass),
        PgpUnlockOutcome::Ok { .. }
    ));
    assert!(matches!(
        verify_passphrase_local(&pc.protected_from_plain, ""),
        PgpUnlockOutcome::PassphraseMismatch { .. }
    ));
    assert!(matches!(
        verify_passphrase_local(&pc.changed_pass_key, &pc.changed_pass_new),
        PgpUnlockOutcome::Ok { .. }
    ));
    assert!(matches!(
        verify_passphrase_local(&pc.changed_pass_key, &pc.changed_pass_old),
        PgpUnlockOutcome::PassphraseMismatch { .. }
    ));
    let PgpUnlockOutcome::Ok { value: stripped_imp } = import_identity(&pc.stripped_to_plain, "") else {
        panic!("stripped_to_plain import failed");
    };
    assert!(!stripped_imp.has_passphrase);
    assert_eq!(stripped_imp.fingerprint, pc.fingerprint);

    // Also test change_passphrase in Rust on a peer-generated key
    let PgpUnlockOutcome::Ok { value: rust_reenc } = change_passphrase(
        &fix.keys.alice_curve25519_protected.private_key,
        &fix.keys.alice_curve25519_protected.passphrase,
        "RustRotated#99",
    ) else {
        panic!("rust change_passphrase on peer key failed");
    };
    assert!(matches!(
        verify_passphrase_local(&rust_reenc, "RustRotated#99"),
        PgpUnlockOutcome::Ok { .. }
    ));
    assert!(matches!(
        verify_passphrase_local(&rust_reenc, &fix.keys.alice_curve25519_protected.passphrase),
        PgpUnlockOutcome::PassphraseMismatch { .. }
    ));

    // 4) Encrypted messages (single & multi-recipient, mixed Curve25519 + P256)
    for m in &fix.messages {
        let sender = key_by_label(&fix.keys, &m.sender_label);
        let wrong_verifier = if m.sender_label == "daveP256Plain" {
            &fix.keys.alice_curve25519_protected
        } else {
            &fix.keys.dave_p256_plain
        };
        let ct = decode_strict_b64(&m.binary_b64, "message ct").unwrap();
        assert_eq!(peek_signer_key_id(&ct), None, "encrypted msg={}", m.label);

        for recip_label in &m.recipient_labels {
            let recip = key_by_label(&fix.keys, recip_label);
            let PgpUnlockOutcome::Ok { value: recip_sk } =
                decrypt_private_key_local(&recip.private_key, &recip.passphrase)
            else {
                panic!("unlock recipient {recip_label}");
            };
            let ok = decrypt_from_with_key(&ct, &recip_sk, Some(&sender.public_key))
                .expect("decrypt with right sender");
            assert_eq!(ok.text, m.expected_decrypted_text, "msg={} recip={recip_label}", m.label);
            assert!(ok.signature_ok, "msg={} recip={recip_label}", m.label);
            assert_eq!(ok.signer_key_id.as_deref(), Some(m.expected_signer_key_id.as_str()));

            let wrong = decrypt_from_with_key(&ct, &recip_sk, Some(&wrong_verifier.public_key))
                .expect("decrypt with wrong verifier");
            assert!(!wrong.signature_ok, "wrong verifier must fail sig for {}", m.label);
            assert_eq!(wrong.signer_key_id.as_deref(), Some(m.expected_signer_key_id.as_str()));

            let no_verify = decrypt_from_with_key(&ct, &recip_sk, None)
                .expect("decrypt without verifier");
            assert!(!no_verify.signature_ok);
            assert_eq!(no_verify.signer_key_id.as_deref(), Some(m.expected_signer_key_id.as_str()));

            // Reject private key passed as verification_pub_armored
            assert!(decrypt_from_with_key(&ct, &recip_sk, Some(&sender.private_key)).is_err());

            if m.is_context_payload {
                let decoded = decode_pgp_context(&ok.text);
                assert!(decoded.ctx.is_some());
                assert_eq!(decoded.text, "上下文密文\n第二行🕊️");
            }
        }
    }

    // 5) Detached signatures (including pigeon-relay StandaloneSignature::from_bytes compatibility!)
    for d in &fix.detached_sigs {
        let signer = key_by_label(&fix.keys, &d.signer_label);
        let other = if d.signer_label == "daveP256Plain" {
            &fix.keys.alice_curve25519_protected
        } else {
            &fix.keys.dave_p256_plain
        };
        let data = decode_strict_b64(&d.data_b64, "detached data").unwrap();
        assert!(
            verify_detached_b64(&data, &d.sig_b64, &signer.public_key),
            "detached sig={} failed",
            d.label
        );
        // Verify exact pigeon-relay::auth::verify_detached wire compatibility directly via rPGP
        let (relay_pk, _) =
            SignedPublicKey::from_armor_single(Cursor::new(signer.public_key.trim().as_bytes())).unwrap();
        let sig_bytes = decode_strict_b64(&d.sig_b64, "sig bytes").unwrap();
        let standalone = StandaloneSignature::from_bytes(Cursor::new(&sig_bytes)).unwrap();
        standalone
            .verify(&relay_pk, &data)
            .expect("pigeon-relay StandaloneSignature::verify compatibility");

        let mut tampered = data.clone();
        tampered.push(0xFF);
        assert!(!verify_detached_b64(&tampered, &d.sig_b64, &signer.public_key));
        assert!(!verify_detached_b64(&data, &d.sig_b64, &other.public_key));
        assert!(!verify_detached_b64(&data, &d.sig_b64, &signer.private_key));
        assert!(!verify_detached_b64(&data, &format!("{} ", d.sig_b64), &signer.public_key));
    }

    // 6) peek_signer_key_id on unencrypted signed & malformed bytes
    let unenc = decode_strict_b64(&fix.unencrypted_signed.binary_b64, "unencrypted signed").unwrap();
    assert_eq!(
        peek_signer_key_id(&unenc).as_deref(),
        Some(fix.unencrypted_signed.expected_signer_key_id.as_str())
    );
    assert_eq!(peek_signer_key_id(b"not-valid-openpgp"), None);

    // 7) Context encode/decode parity
    for c in &fix.context_cases {
        let dec = decode_pgp_context(&c.encoded);
        assert_eq!(dec.text, c.expected_text, "ctx={}", c.label);
        assert_eq!(dec.ctx, c.expected_ctx, "ctx={}", c.label);
    }

    // 8) Safety Number v1 parity
    for sn in &fix.safety_numbers {
        assert_eq!(safety_number_v1(&sn.fpr_a, &sn.fpr_b), sn.expected);
        assert_eq!(safety_number_v1(&sn.fpr_b, &sn.fpr_a), sn.expected);
    }
}

#[test]
fn verify_and_optionally_regenerate_rust_phase3_vectors() {
    let path = fixtures_dir().join("rust_phase3_vectors.json");
    if std::env::var("REGENERATE_RUST_PHASE3_VECTORS").as_deref() == Ok("1") {
        let generated = generate_rust_phase3_fixture();
        verify_fixture_in_rust(&generated);
        let json = serde_json::to_string_pretty(&generated).expect("serialize rust phase3 fixture");
        std::fs::write(&path, format!("{json}\n")).expect("write rust_phase3_vectors.json");
        return;
    }
    let raw = std::fs::read_to_string(&path)
        .expect("rust_phase3_vectors.json missing; run REGENERATE_RUST_PHASE3_VECTORS=1");
    let fix: Phase3Fixture = serde_json::from_str(&raw).expect("parse rust_phase3_vectors.json");
    verify_fixture_in_rust(&fix);
}

#[test]
fn verify_typescript_phase3_vectors_in_rust() {
    let path = fixtures_dir().join("ts_phase3_vectors.json");
    if !path.exists() && std::env::var("REGENERATE_RUST_PHASE3_VECTORS").as_deref() == Ok("1") {
        return;
    }
    let raw = std::fs::read_to_string(&path)
        .expect("ts_phase3_vectors.json missing; run REGENERATE_TS_PHASE3_VECTORS=1");
    let fix: Phase3Fixture = serde_json::from_str(&raw).expect("parse ts_phase3_vectors.json");
    assert_eq!(fix.producer, "ts-openpgp-v6-phase3");
    verify_fixture_in_rust(&fix);
}
