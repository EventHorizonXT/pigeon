//! Bidirectional Phase 2 TS <-> Rust golden-vector interoperability & boundary conformance suite.
//!
//! Covers:
//! - ECMAScript UTF-16 `canonicalJson` (ASCII, CJK, supplementary Unicode vs BMP, control chars, floats)
//! - `pqIdentityAnchor`, `pqFingerprint`, `bundlePgpBindingPayload`, `bundleCanonicalHash`,
//!   `buildBundle` / `verifyBundleSelfSig` (including extra fields, private key & tamper rejections)
//! - `inspectKeyMaterial` / `extractPgpPublicKey`
//! - `rotateKeyring` + `activeRetiringEpochs` (active vs expired grace)
//! - `issueCert` / `verifyCert` / `verifyChain` (3-level hierarchy + all negative failure modes)
//! - `issueRevocation` / `isAuthorizedRevoker` / `findActiveRevocation` (self, superior, unauthorized)
//! - `safetyNumberV2` (symmetry, whitespace/case normalization)
//! - `protectKeyring` / `unprotectKeyring` (encrypted/plaintext, distinct mismatch vs corrupted,
//!   binary64 adjacent fractions, strict canonical Base64, all 4 keypair self-tests)
//! - `sealV2` / `openSealV2` / `extractSenderBundle` / `isSealV2` / `parseSeal` / `sealToBytes`
//!   (single & multi-recipient, BOM preservation, `ctx`, `sb` rotation propagation & rollback guard,
//!   retiring key grace window, and tamper/context rejections)
//!
//! Regenerate the checked-in Rust Phase 2 golden vectors with:
//!   `REGENERATE_RUST_PHASE2_VECTORS=1 cargo test --test phase2_interop`

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use pigeon_core::bundle::{
    active_retiring_epochs, build_bundle, bundle_canonical_hash, bundle_canonical_hash_value,
    bundle_pgp_binding_payload, create_keyring, dual_sign, extract_pgp_public_key,
    find_active_revocation, inspect_key_material_structural, is_authorized_revoker, issue_cert,
    issue_revocation, keyring_fingerprint, keyring_identity_anchor, keyring_sign_keys,
    normalize_fpr, pq_fingerprint, pq_identity_anchor, protect_keyring_json_with_iters,
    protect_keyring_with_iters, rotate_keyring, safety_number_v2, unprotect_keyring,
    unprotect_keyring_detailed, validate_pq_keyring_structure, verify_bundle_self_sig,
    verify_bundle_self_sig_value, verify_cert, verify_chain, BundleSource, BundleV2, Cert,
    CertRole, ChainLookupKey, FindRevocationOptions, IssueCertOptions, KeyMaterialInspection,
    PqKeyring, Revocation, SignContext, UnprotectKeyringOutcome, VerifyChainOptions,
    MAX_KEYRING_PLAINTEXT_BYTES, MAX_KEYRING_STORED_BYTES,
};
use pigeon_core::canonical_json::canonical_json_value;
use pigeon_core::seal::{
    extract_sender_bundle, is_seal_v2, open_seal_v2, parse_seal, seal_to_bytes, seal_v2,
    OpenSealOptions, SealContext, SealRecipientInput, SealV2, SealV2Options,
};
use pigeon_core::CoreError;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalJsonCase {
    name: String,
    input: Value,
    expected: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityFixture {
    fpr: String,
    keyring: PqKeyring,
    bundle: BundleV2,
    pgp_binding_payload_hex: String,
    bundle_canonical_hash: String,
    pq_anchor: String,
    pq_fpr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExtraFieldBundleFixture {
    raw: Value,
    canonical_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotationFixture {
    before_keyring: PqKeyring,
    after_keyring: PqKeyring,
    rotated_at_ms: i64,
    grace_days: u32,
    within_grace_ms: i64,
    after_grace_ms: i64,
    after_bundle: BundleV2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertsFixture {
    root_cert: Cert,
    admin_cert: Cert,
    member_cert: Cert,
    other_org_root_cert: Cert,
    other_org_admin_cert: Cert,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RevocationsFixture {
    self_member: Revocation,
    admin_revokes_member: Revocation,
    root_revokes_admin: Revocation,
    member_revokes_admin: Revocation,
    other_org_admin_revokes_member: Revocation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SafetyNumberFixture {
    a_pgp: String,
    a_pq: String,
    b_pgp: String,
    b_pq: String,
    expected: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyringProtectionFixture {
    passphrase: String,
    iters: u32,
    encrypted: String,
    plaintext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealEntryFixture {
    seal: SealV2,
    bytes_b64: String,
    plaintext: String,
    ts: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    room_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    msg_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SealsFixture {
    single_no_ctx: SealEntryFixture,
    multi_with_ctx_and_sb: SealEntryFixture,
    for_retiring_key: SealEntryFixture,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentitiesFixture {
    root: IdentityFixture,
    admin: IdentityFixture,
    member: IdentityFixture,
    other_org_root: IdentityFixture,
    other_org_admin: IdentityFixture,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Phase2Fixture {
    producer: String,
    now_ms: i64,
    canonical_json: Vec<CanonicalJsonCase>,
    identities: IdentitiesFixture,
    extra_field_bundle: ExtraFieldBundleFixture,
    halfway_bundles: Vec<ExtraFieldBundleFixture>,
    rotation: RotationFixture,
    certs: CertsFixture,
    revocations: RevocationsFixture,
    safety_number: SafetyNumberFixture,
    keyring_protection: KeyringProtectionFixture,
    seals: SealsFixture,
}

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn make_identity(label: &str, fpr: &str, now_ms: i64) -> IdentityFixture {
    let keyring = create_keyring(now_ms).unwrap();
    let pgp_public = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nMOCK-PGP-{label}\n-----END PGP PUBLIC KEY BLOCK-----"
    );
    let pgp_sig = STANDARD.encode(format!("mock-pgp-sig-{label}"));
    let bundle = build_bundle(&BundleSource {
        pgp_public: &pgp_public,
        pgp_fpr: Some(fpr),
        pgp_sig: Some(&pgp_sig),
        gen: Some(1),
        keyring: &keyring,
        certs: Vec::new(),
        revocations: Vec::new(),
    })
    .unwrap();
    let binding_payload = bundle_pgp_binding_payload(
        bundle.v,
        fpr,
        &bundle.ed_pk,
        &bundle.mldsa_pk,
        &bundle.kem_pk,
        &bundle.x_pk,
        bundle.gen.unwrap_or(1),
    )
    .unwrap();
    IdentityFixture {
        fpr: normalize_fpr(fpr),
        pq_anchor: keyring_identity_anchor(&keyring),
        pq_fpr: keyring_fingerprint(&keyring),
        bundle_canonical_hash: bundle_canonical_hash(&bundle).unwrap(),
        pgp_binding_payload_hex: hex::encode(binding_payload),
        keyring,
        bundle,
    }
}

fn canonical_json_cases() -> Vec<CanonicalJsonCase> {
    let inputs: Vec<(&str, Value)> = vec![
        (
            "ascii_nested_arrays",
            json!({ "z": 1, "a": [true, null, "hi", { "b": 2, "a": 3 }], "m": "" }),
        ),
        (
            "cjk_and_escapes",
            json!({
                "中文": "quote\"backslash\\newline\ntab\tcr\rctrl\u{0000}\u{001f}",
                "alpha": "密鸽 Phase 2"
            }),
        ),
        (
            "utf16_surrogate_vs_bmp_order",
            json!({
                "\u{FF00}": "fullwidth-ff00",
                "\u{E000}": "pua-e000",
                "\u{1F600}": "emoji-d83d-de00",
                "\u{D7FF}": "bmp-d7ff",
                "a": "ascii-a"
            }),
        ),
        (
            "integral_floats_and_numbers",
            json!({
                "zero": 0,
                "neg": -42,
                "float": 3.5,
                "bigSafe": 9007199254740991i64,
                "tinySci": 1e-7,
                "minFixed": 1e-6,
                "subFixed": 1e-5,
                "tenth": 0.1,
                "nearOne": 0.9999999999999999f64,
                "e15": 1e15,
                "e16": 1e16,
                "e17": 1e17,
                "e20": 1e20,
                "e21": 1e21,
                "twoPow53": 9007199254740992i64,
                "negMinFixed": -1e-6,
                "negE20": -1e20,
                "negE21": -1e21,
                "fracSmall": 1.23456789e-6,
                "fracLarge": 1.23456789e20,
                "minSubnormal": 5e-324f64,
                "maxVal": 1.7976931348623157e308f64,
                "halfwayA": f64::from_bits(0x4314_3ff3_c1cb_0959),
                "halfwayB": f64::from_bits(0x430c_6bf5_2634_0002),
                "halfwayNeg": f64::from_bits(0xc314_3ff3_c1cb_0959)
            }),
        ),
    ];
    inputs
        .into_iter()
        .map(|(name, input)| {
            let expected = canonical_json_value(&input).unwrap();
            CanonicalJsonCase {
                name: name.to_string(),
                input,
                expected,
            }
        })
        .collect()
}

fn build_rust_phase2_fixture() -> Phase2Fixture {
    let now_ms = 1_734_400_000_000i64;
    let root = make_identity("ROOT", "1111111111111111111111111111111111111111", now_ms);
    let admin = make_identity("ADMIN", "2222222222222222222222222222222222222222", now_ms + 10);
    let member = make_identity("MEMBER", "3333333333333333333333333333333333333333", now_ms + 20);
    let other_org_root = make_identity(
        "OTHER-ROOT",
        "4444444444444444444444444444444444444444",
        now_ms + 30,
    );
    let other_org_admin = make_identity(
        "OTHER-ADMIN",
        "5555555555555555555555555555555555555555",
        now_ms + 40,
    );

    // Extra field bundle signed over canonical JSON preserving unknown keys + JCS numeric metadata (P1-02)
    let mut extra_val = serde_json::to_value(&root.bundle).unwrap();
    if let Some(obj) = extra_val.as_object_mut() {
        obj.remove("sigs");
        obj.insert("xCustomTag".into(), json!("phase2-ext-field"));
        obj.insert("xMeta".into(), json!({ "b": 2, "a": 1 }));
        obj.insert("resolution".into(), json!(1e-6));
        obj.insert("units".into(), json!(1e20));
    }
    let extra_canon = canonical_json_value(&extra_val).unwrap();
    let root_sign = keyring_sign_keys(&root.keyring).unwrap();
    let extra_sigs = dual_sign(&root_sign, extra_canon.as_bytes()).unwrap();
    if let Some(obj) = extra_val.as_object_mut() {
        obj.insert("sigs".into(), serde_json::to_value(&extra_sigs).unwrap());
    }
    let extra_hash = bundle_canonical_hash_value(&extra_val).unwrap();

    // P1-02: Signed bundles with halfway binary64 decimal tie-to-even values
    let mut halfway_bundles = Vec::new();
    for units in [
        f64::from_bits(0x4314_3ff3_c1cb_0959),
        f64::from_bits(0x430c_6bf5_2634_0002),
    ] {
        let mut hv = serde_json::to_value(&root.bundle).unwrap();
        if let Some(obj) = hv.as_object_mut() {
            obj.remove("sigs");
            obj.insert("units".into(), json!(units));
        }
        let h_canon = canonical_json_value(&hv).unwrap();
        let h_sigs = dual_sign(&root_sign, h_canon.as_bytes()).unwrap();
        if let Some(obj) = hv.as_object_mut() {
            obj.insert("sigs".into(), serde_json::to_value(&h_sigs).unwrap());
        }
        let h_hash = bundle_canonical_hash_value(&hv).unwrap();
        halfway_bundles.push(ExtraFieldBundleFixture {
            raw: hv,
            canonical_hash: h_hash,
        });
    }

    // Rotation fixture (on member)
    let rotated_at_ms = now_ms + 5_000;
    let grace_days = 14u32;
    let after_keyring = rotate_keyring(&member.keyring, grace_days, rotated_at_ms).unwrap();
    let after_bundle = build_bundle(&BundleSource {
        pgp_public: &member.bundle.pgp,
        pgp_fpr: Some(&member.fpr),
        pgp_sig: member.bundle.pgp_sig.as_deref(),
        gen: None,
        keyring: &after_keyring,
        certs: Vec::new(),
        revocations: Vec::new(),
    })
    .unwrap();

    // Cert hierarchy
    let admin_sign = keyring_sign_keys(&admin.keyring).unwrap();
    let member_sign = keyring_sign_keys(&member.keyring).unwrap();
    let other_root_sign = keyring_sign_keys(&other_org_root.keyring).unwrap();
    let other_admin_sign = keyring_sign_keys(&other_org_admin.keyring).unwrap();

    let root_cert = issue_cert(
        &SignContext {
            keys: &root_sign,
            issuer_fpr: &root.fpr,
        },
        &IssueCertOptions {
            org: "PigeonOrg",
            subject: &root.fpr,
            subject_pq: &root.pq_anchor,
            role: CertRole::Root,
            days: Some(365),
        },
        now_ms,
    )
    .unwrap();
    let admin_cert = issue_cert(
        &SignContext {
            keys: &root_sign,
            issuer_fpr: &root.fpr,
        },
        &IssueCertOptions {
            org: "PigeonOrg",
            subject: &admin.fpr,
            subject_pq: &admin.pq_anchor,
            role: CertRole::Admin,
            days: Some(180),
        },
        now_ms,
    )
    .unwrap();
    let member_cert = issue_cert(
        &SignContext {
            keys: &admin_sign,
            issuer_fpr: &admin.fpr,
        },
        &IssueCertOptions {
            org: "PigeonOrg",
            subject: &member.fpr,
            subject_pq: &member.pq_anchor,
            role: CertRole::Member,
            days: Some(90),
        },
        now_ms,
    )
    .unwrap();
    let other_org_root_cert = issue_cert(
        &SignContext {
            keys: &other_root_sign,
            issuer_fpr: &other_org_root.fpr,
        },
        &IssueCertOptions {
            org: "OtherOrg",
            subject: &other_org_root.fpr,
            subject_pq: &other_org_root.pq_anchor,
            role: CertRole::Root,
            days: Some(365),
        },
        now_ms,
    )
    .unwrap();
    let other_org_admin_cert = issue_cert(
        &SignContext {
            keys: &other_root_sign,
            issuer_fpr: &other_org_root.fpr,
        },
        &IssueCertOptions {
            org: "OtherOrg",
            subject: &other_org_admin.fpr,
            subject_pq: &other_org_admin.pq_anchor,
            role: CertRole::Admin,
            days: Some(180),
        },
        now_ms,
    )
    .unwrap();

    // Revocations
    let self_member = issue_revocation(
        &SignContext {
            keys: &member_sign,
            issuer_fpr: &member.fpr,
        },
        &member.fpr,
        "self-compromised",
        now_ms + 1_000,
    )
    .unwrap();
    let admin_revokes_member = issue_revocation(
        &SignContext {
            keys: &admin_sign,
            issuer_fpr: &admin.fpr,
        },
        &member.fpr,
        "member-offboard",
        now_ms + 1_100,
    )
    .unwrap();
    let root_revokes_admin = issue_revocation(
        &SignContext {
            keys: &root_sign,
            issuer_fpr: &root.fpr,
        },
        &admin.fpr,
        "admin-rotated-out",
        now_ms + 1_200,
    )
    .unwrap();
    let member_revokes_admin = issue_revocation(
        &SignContext {
            keys: &member_sign,
            issuer_fpr: &member.fpr,
        },
        &admin.fpr,
        "unauthorized-subordinate",
        now_ms + 1_300,
    )
    .unwrap();
    let other_org_admin_revokes_member = issue_revocation(
        &SignContext {
            keys: &other_admin_sign,
            issuer_fpr: &other_org_admin.fpr,
        },
        &member.fpr,
        "unauthorized-cross-org",
        now_ms + 1_400,
    )
    .unwrap();

    // Safety number v2
    let a_pgp = " 1111 1111 AA BB ";
    let b_pgp = "22222222ccdd";
    let safety_expected = safety_number_v2(a_pgp, &root.pq_fpr, b_pgp, &admin.pq_fpr);

    // Keyring protection
    let pass = "Phase2#KeyringPass!2026";
    let iters = 12_000u32;
    let encrypted = protect_keyring_with_iters(&member.keyring, pass, iters).unwrap();
    let plaintext = protect_keyring_with_iters(&member.keyring, "", iters).unwrap();

    // Seals
    let single_ts = now_ms + 2_000;
    let single_text = "Single recipient seal without context";
    let single_seal = seal_v2(
        single_text,
        &root.fpr,
        &root.keyring,
        &[SealRecipientInput {
            fpr: &admin.fpr,
            bundle: &admin.bundle,
        }],
        &SealV2Options::default(),
        single_ts,
    )
    .unwrap();
    let single_bytes = seal_to_bytes(&single_seal).unwrap();

    let multi_ts = now_ms + 3_000;
    let multi_text = "\u{FEFF}多收件人 + BOM + 上下文 😀";
    let multi_ctx = SealContext {
        room_id: Some("room:phase2-interop".into()),
        msg_id: Some("MSGPHASE2".into()),
        recipients: Some(vec![
            member.fpr.to_uppercase(),
            admin.fpr.to_uppercase(),
            admin.fpr.clone(),
        ]),
    };
    let multi_seal = seal_v2(
        multi_text,
        &root.fpr,
        &root.keyring,
        &[
            SealRecipientInput {
                fpr: &admin.fpr,
                bundle: &admin.bundle,
            },
            SealRecipientInput {
                fpr: &member.fpr,
                bundle: &member.bundle,
            },
        ],
        &SealV2Options {
            bundle: Some(&root.bundle),
            ctx: Some(&multi_ctx),
            ..Default::default()
        },
        multi_ts,
    )
    .unwrap();
    let multi_bytes = seal_to_bytes(&multi_seal).unwrap();

    // Sealed to member's pre-rotation bundle (gen 1) by admin's rotated gen 2 keyring/bundle
    // so rotated member opens via retiring key AND validates gen=2 rotation propagation + rollback guard
    let ret_ts = now_ms + 4_000;
    let admin_rot = rotate_keyring(&admin.keyring, 14, now_ms + 3_500).unwrap();
    let admin_b2 = build_bundle(&BundleSource {
        pgp_public: &admin.bundle.pgp,
        pgp_fpr: Some(&admin.fpr),
        pgp_sig: admin.bundle.pgp_sig.as_deref(),
        gen: None,
        keyring: &admin_rot,
        certs: Vec::new(),
        revocations: Vec::new(),
    })
    .unwrap();
    let ret_text = "sealed-before-rotation";
    let ret_seal = seal_v2(
        ret_text,
        &admin.fpr,
        &admin_rot,
        &[SealRecipientInput {
            fpr: &member.fpr,
            bundle: &member.bundle,
        }],
        &SealV2Options {
            bundle: Some(&admin_b2),
            ctx: None,
            ..Default::default()
        },
        ret_ts,
    )
    .unwrap();
    let ret_bytes = seal_to_bytes(&ret_seal).unwrap();
    let before_keyring = member.keyring.clone();
    let root_pq_fpr = root.pq_fpr.clone();
    let admin_pq_fpr = admin.pq_fpr.clone();

    Phase2Fixture {
        producer: "rust".into(),
        now_ms,
        canonical_json: canonical_json_cases(),
        identities: IdentitiesFixture {
            root,
            admin,
            member,
            other_org_root,
            other_org_admin,
        },
        extra_field_bundle: ExtraFieldBundleFixture {
            raw: extra_val,
            canonical_hash: extra_hash,
        },
        halfway_bundles,
        rotation: RotationFixture {
            before_keyring,
            after_keyring,
            rotated_at_ms,
            grace_days,
            within_grace_ms: rotated_at_ms + 5_000,
            after_grace_ms: rotated_at_ms + i64::from(grace_days) * 86_400_000 + 1_000,
            after_bundle,
        },
        certs: CertsFixture {
            root_cert,
            admin_cert,
            member_cert,
            other_org_root_cert,
            other_org_admin_cert,
        },
        revocations: RevocationsFixture {
            self_member,
            admin_revokes_member,
            root_revokes_admin,
            member_revokes_admin,
            other_org_admin_revokes_member,
        },
        safety_number: SafetyNumberFixture {
            a_pgp: a_pgp.into(),
            a_pq: root_pq_fpr,
            b_pgp: b_pgp.into(),
            b_pq: admin_pq_fpr,
            expected: safety_expected,
        },
        keyring_protection: KeyringProtectionFixture {
            passphrase: pass.into(),
            iters,
            encrypted,
            plaintext,
        },
        seals: SealsFixture {
            single_no_ctx: SealEntryFixture {
                seal: single_seal,
                bytes_b64: STANDARD.encode(single_bytes),
                plaintext: single_text.into(),
                ts: single_ts,
                room_id: None,
                msg_id: None,
            },
            multi_with_ctx_and_sb: SealEntryFixture {
                seal: multi_seal,
                bytes_b64: STANDARD.encode(multi_bytes),
                plaintext: multi_text.into(),
                ts: multi_ts,
                room_id: Some("room:phase2-interop".into()),
                msg_id: Some("MSGPHASE2".into()),
            },
            for_retiring_key: SealEntryFixture {
                seal: ret_seal,
                bytes_b64: STANDARD.encode(ret_bytes),
                plaintext: ret_text.into(),
                ts: ret_ts,
                room_id: None,
                msg_id: None,
            },
        },
    }
}

fn build_lookup_map(fixture: &Phase2Fixture) -> HashMap<String, ChainLookupKey> {
    let mut map = HashMap::new();
    for id in [
        &fixture.identities.root,
        &fixture.identities.admin,
        &fixture.identities.member,
        &fixture.identities.other_org_root,
        &fixture.identities.other_org_admin,
    ] {
        map.insert(
            normalize_fpr(&id.fpr),
            ChainLookupKey {
                ed_pk: STANDARD.decode(&id.bundle.ed_pk).unwrap(),
                pq_pk: STANDARD.decode(&id.bundle.mldsa_pk).unwrap(),
                pq_anchor: Some(id.pq_anchor.clone()),
                pq_fpr: Some(id.pq_fpr.clone()),
            },
        );
    }
    map
}

fn verify_fixture_in_rust(fixture: &Phase2Fixture) {
    // 1) canonicalJson cases
    for case in &fixture.canonical_json {
        assert_eq!(
            canonical_json_value(&case.input).unwrap(),
            case.expected,
            "canonicalJson mismatch for case {} from {}",
            case.name,
            fixture.producer
        );
    }

    // 2) Identities: anchor, pqFpr, pgpBindingPayload, canonicalHash, verifyBundleSelfSig, inspectKeyMaterial
    for id in [
        &fixture.identities.root,
        &fixture.identities.admin,
        &fixture.identities.member,
        &fixture.identities.other_org_root,
        &fixture.identities.other_org_admin,
    ] {
        validate_pq_keyring_structure(&id.keyring).unwrap();
        assert_eq!(keyring_identity_anchor(&id.keyring), id.pq_anchor);
        assert_eq!(pq_identity_anchor(&id.bundle.ed_pk, &id.bundle.mldsa_pk), id.pq_anchor);
        assert_eq!(keyring_fingerprint(&id.keyring), id.pq_fpr);
        assert_eq!(
            pq_fingerprint(&id.bundle.ed_pk, &id.bundle.mldsa_pk, &id.bundle.kem_pk, &id.bundle.x_pk),
            id.pq_fpr
        );
        assert_eq!(bundle_canonical_hash(&id.bundle).unwrap(), id.bundle_canonical_hash);
        let binding = bundle_pgp_binding_payload(
            id.bundle.v,
            &id.fpr,
            &id.bundle.ed_pk,
            &id.bundle.mldsa_pk,
            &id.bundle.kem_pk,
            &id.bundle.x_pk,
            id.bundle.gen.unwrap_or(1),
        )
        .unwrap();
        assert_eq!(hex::encode(binding), id.pgp_binding_payload_hex);
        assert!(verify_bundle_self_sig(&id.bundle));

        let bundle_json = serde_json::to_string(&id.bundle).unwrap();
        assert!(matches!(
            inspect_key_material_structural(Some(&bundle_json)),
            KeyMaterialInspection::BundleV2(_)
        ));
        assert_eq!(
            extract_pgp_public_key(Some(&bundle_json)).as_deref(),
            Some(id.bundle.pgp.as_str())
        );

        // Tamper bundle pqFpr, pqAnchor, sigs -> reject
        let mut bad_fpr = id.bundle.clone();
        bad_fpr.pq_fpr = "0".repeat(64);
        assert!(!verify_bundle_self_sig(&bad_fpr));
        let mut bad_anchor = id.bundle.clone();
        bad_anchor.pq_anchor = Some("f".repeat(64));
        assert!(!verify_bundle_self_sig(&bad_anchor));
        let mut bad_sig = id.bundle.clone();
        bad_sig.sigs.ed = STANDARD.encode([0u8; 64]);
        assert!(!verify_bundle_self_sig(&bad_sig));
    }

    // Extra field bundle preserves unknown keys & JCS numeric metadata in both raw Value and typed BundleV2
    assert!(verify_bundle_self_sig_value(&fixture.extra_field_bundle.raw));
    let typed_extra: BundleV2 = serde_json::from_value(fixture.extra_field_bundle.raw.clone()).unwrap();
    assert!(verify_bundle_self_sig(&typed_extra));
    assert_eq!(
        bundle_canonical_hash_value(&fixture.extra_field_bundle.raw).unwrap(),
        fixture.extra_field_bundle.canonical_hash
    );
    assert_eq!(
        bundle_canonical_hash(&typed_extra).unwrap(),
        fixture.extra_field_bundle.canonical_hash
    );
    let mut tampered_extra = fixture.extra_field_bundle.raw.clone();
    tampered_extra["xCustomTag"] = json!("mutated");
    assert!(!verify_bundle_self_sig_value(&tampered_extra));

    // P1-02: Halfway binary64 signed bundles verify identically via both raw Value and typed BundleV2
    assert_eq!(fixture.halfway_bundles.len(), 2);
    for hb in &fixture.halfway_bundles {
        assert!(verify_bundle_self_sig_value(&hb.raw));
        let typed_hb: BundleV2 = serde_json::from_value(hb.raw.clone()).unwrap();
        assert!(verify_bundle_self_sig(&typed_hb));
        assert_eq!(bundle_canonical_hash_value(&hb.raw).unwrap(), hb.canonical_hash);
        assert_eq!(bundle_canonical_hash(&typed_hb).unwrap(), hb.canonical_hash);
    }

    // 3) Rotation & retiring grace period
    validate_pq_keyring_structure(&fixture.rotation.after_keyring).unwrap();
    assert_eq!(
        keyring_identity_anchor(&fixture.rotation.before_keyring),
        keyring_identity_anchor(&fixture.rotation.after_keyring)
    );
    assert_ne!(
        keyring_fingerprint(&fixture.rotation.before_keyring),
        keyring_fingerprint(&fixture.rotation.after_keyring)
    );
    assert_eq!(
        active_retiring_epochs(&fixture.rotation.after_keyring, fixture.rotation.within_grace_ms).len(),
        1
    );
    assert!(
        active_retiring_epochs(&fixture.rotation.after_keyring, fixture.rotation.after_grace_ms).is_empty()
    );
    assert!(verify_bundle_self_sig(&fixture.rotation.after_bundle));

    // 4) Certs & chain verification (3-level + all negative modes)
    let lookup_map = build_lookup_map(fixture);
    let lookup = |fpr: &str| lookup_map.get(&normalize_fpr(fpr)).cloned();
    let valid_now = fixture.now_ms + 10_000;
    let certs = vec![
        fixture.certs.root_cert.clone(),
        fixture.certs.admin_cert.clone(),
        fixture.certs.member_cert.clone(),
        fixture.certs.other_org_root_cert.clone(),
        fixture.certs.other_org_admin_cert.clone(),
    ];

    let root_key = lookup(&fixture.identities.root.fpr).unwrap();
    assert!(verify_cert(
        &fixture.certs.root_cert,
        &root_key.ed_pk,
        &root_key.pq_pk,
        valid_now
    ));

    let trusted: HashSet<String> = [fixture.identities.root.fpr.clone()].into_iter().collect();
    let res = verify_chain(
        &certs,
        &fixture.identities.member.fpr,
        lookup,
        valid_now,
        Some(&VerifyChainOptions {
            trusted_roots: Some(&trusted),
        }),
    );
    assert!(res.ok, "verify_chain failed: {:?}", res.reason);
    assert_eq!(res.role, Some(CertRole::Member));
    assert_eq!(res.org.as_deref(), Some("PigeonOrg"));
    assert_eq!(res.root_fpr.as_deref(), Some(fixture.identities.root.fpr.as_str()));

    // Untrusted root rejected
    let other_trusted: HashSet<String> = [fixture.identities.other_org_root.fpr.clone()]
        .into_iter()
        .collect();
    assert!(!verify_chain(
        &certs,
        &fixture.identities.member.fpr,
        lookup,
        valid_now,
        Some(&VerifyChainOptions {
            trusted_roots: Some(&other_trusted),
        }),
    )
    .ok);

    // Expired rejected
    assert!(!verify_chain(
        &certs,
        &fixture.identities.member.fpr,
        lookup,
        fixture.certs.member_cert.not_after + 1,
        None,
    )
    .ok);

    // 5) Revocations
    let rev_opts = FindRevocationOptions {
        certs: Some(&certs),
        trusted_roots: Some(&trusted),
        now_ms: valid_now,
    };
    // Self revocation succeeds even without certs
    assert!(find_active_revocation(
        std::slice::from_ref(&fixture.revocations.self_member),
        &fixture.identities.member.fpr,
        lookup,
        None,
    )
    .is_some());
    // Admin -> member fails closed without certs, succeeds with certs
    assert!(find_active_revocation(
        std::slice::from_ref(&fixture.revocations.admin_revokes_member),
        &fixture.identities.member.fpr,
        lookup,
        None,
    )
    .is_none());
    assert!(find_active_revocation(
        std::slice::from_ref(&fixture.revocations.admin_revokes_member),
        &fixture.identities.member.fpr,
        lookup,
        Some(&rev_opts),
    )
    .is_some());
    // Root -> admin succeeds
    assert!(is_authorized_revoker(
        &fixture.identities.root.fpr,
        &fixture.identities.admin.fpr,
        &certs,
        lookup,
        valid_now,
        Some(&trusted),
    ));
    assert!(find_active_revocation(
        std::slice::from_ref(&fixture.revocations.root_revokes_admin),
        &fixture.identities.admin.fpr,
        lookup,
        Some(&rev_opts),
    )
    .is_some());
    // Unauthorized: member -> admin & otherOrgAdmin -> member rejected
    assert!(find_active_revocation(
        std::slice::from_ref(&fixture.revocations.member_revokes_admin),
        &fixture.identities.admin.fpr,
        lookup,
        Some(&rev_opts),
    )
    .is_none());
    assert!(find_active_revocation(
        std::slice::from_ref(&fixture.revocations.other_org_admin_revokes_member),
        &fixture.identities.member.fpr,
        lookup,
        Some(&rev_opts),
    )
    .is_none());

    // 6) Safety Number v2 symmetry
    let sn1 = safety_number_v2(
        &fixture.safety_number.a_pgp,
        &fixture.safety_number.a_pq,
        &fixture.safety_number.b_pgp,
        &fixture.safety_number.b_pq,
    );
    let sn2 = safety_number_v2(
        &fixture.safety_number.b_pgp,
        &fixture.safety_number.b_pq,
        &fixture.safety_number.a_pgp,
        &fixture.safety_number.a_pq,
    );
    assert_eq!(sn1, fixture.safety_number.expected);
    assert_eq!(sn2, fixture.safety_number.expected);

    // 7) Keyring protection (encrypted + plaintext + mismatch + corrupted)
    let dec_enc = unprotect_keyring(
        &fixture.keyring_protection.encrypted,
        &fixture.keyring_protection.passphrase,
    )
    .unwrap();
    assert_eq!(dec_enc.ed_pk, fixture.identities.member.keyring.ed_pk);
    assert_eq!(dec_enc.mldsa_pk, fixture.identities.member.keyring.mldsa_pk);
    let dec_plain = unprotect_keyring(&fixture.keyring_protection.plaintext, "").unwrap();
    assert_eq!(dec_plain.ed_pk, fixture.identities.member.keyring.ed_pk);
    assert!(matches!(
        unprotect_keyring(&fixture.keyring_protection.encrypted, "WrongPass"),
        Err(CoreError::KeyringPassphraseMismatch(_))
    ));
    assert!(matches!(
        unprotect_keyring(&fixture.keyring_protection.encrypted, ""),
        Err(CoreError::KeyringPassphraseMismatch(_))
    ));

    // 8) Seals: single, multi+ctx+sb+BOM, retiring key + rotation propagation & rollback guard
    //    Also assert P2-03 exact byte-for-byte wire round-trip on all 3 seals (including sigs-before-sb)!
    let s1_bytes = STANDARD.decode(&fixture.seals.single_no_ctx.bytes_b64).unwrap();
    assert!(is_seal_v2(&s1_bytes));
    let s1_parsed = parse_seal(&s1_bytes).unwrap();
    assert_eq!(s1_parsed, fixture.seals.single_no_ctx.seal);
    assert_eq!(seal_to_bytes(&s1_parsed).unwrap(), s1_bytes);
    let o1 = open_seal_v2(
        &s1_parsed,
        &fixture.identities.admin.fpr,
        &fixture.identities.admin.keyring,
        &fixture.identities.root.bundle.ed_pk,
        &fixture.identities.root.bundle.mldsa_pk,
        &OpenSealOptions {
            now_ms: valid_now,
            expected_from: Some(&fixture.identities.root.fpr),
            expected_room_id: None,
            expected_msg_id: None,
            current_sender_bundle_gen: Some(1),
            require_recipients: false,
        },
    )
    .unwrap();
    assert_eq!(o1.text, fixture.seals.single_no_ctx.plaintext);
    assert_eq!(o1.ts, fixture.seals.single_no_ctx.ts);
    assert!(o1.sig_ok && !o1.via_retiring_key && !o1.sb_authentic && !o1.bundle_updated && o1.context_ok);

    // Multi-recipient with ctx, sb, and leading BOM (P2-03 byte-for-byte round-trip + extra transport extension)
    let s2_bytes = STANDARD
        .decode(&fixture.seals.multi_with_ctx_and_sb.bytes_b64)
        .unwrap();
    assert!(is_seal_v2(&s2_bytes));
    let s2_parsed = parse_seal(&s2_bytes).unwrap();
    assert_eq!(seal_to_bytes(&s2_parsed).unwrap(), s2_bytes);
    assert!(extract_sender_bundle(&s2_parsed).is_some());

    // P2-03: unknown top-level transport field survives parse/serialize and keeps sig_ok + context_ok
    let mut s2_ext_val: Value = serde_json::from_slice(&s2_bytes).unwrap();
    s2_ext_val
        .as_object_mut()
        .unwrap()
        .insert("displayName".into(), json!("Alice 🕊️"));
    let s2_ext_bytes = serde_json::to_vec(&s2_ext_val).unwrap();
    let s2_ext_parsed = parse_seal(&s2_ext_bytes).unwrap();
    assert_eq!(
        s2_ext_parsed.extra.get("displayName"),
        Some(&json!("Alice 🕊️"))
    );
    let s2_ext_reserialized: Value =
        serde_json::from_slice(&seal_to_bytes(&s2_ext_parsed).unwrap()).unwrap();
    assert_eq!(s2_ext_reserialized.get("displayName"), Some(&json!("Alice 🕊️")));
    let o2_ext = open_seal_v2(
        &s2_ext_parsed,
        &fixture.identities.admin.fpr,
        &fixture.identities.admin.keyring,
        &fixture.identities.root.bundle.ed_pk,
        &fixture.identities.root.bundle.mldsa_pk,
        &OpenSealOptions {
            now_ms: valid_now,
            expected_from: Some(&fixture.identities.root.fpr),
            expected_room_id: fixture.seals.multi_with_ctx_and_sb.room_id.as_deref(),
            expected_msg_id: fixture.seals.multi_with_ctx_and_sb.msg_id.as_deref(),
            current_sender_bundle_gen: Some(1),
            require_recipients: true,
        },
    )
    .unwrap();
    assert!(o2_ext.sig_ok && o2_ext.context_ok && o2_ext.sb_authentic);
    for rec_id in [&fixture.identities.admin, &fixture.identities.member] {
        let o2 = open_seal_v2(
            &s2_parsed,
            &rec_id.fpr,
            &rec_id.keyring,
            &fixture.identities.root.bundle.ed_pk,
            &fixture.identities.root.bundle.mldsa_pk,
            &OpenSealOptions {
                now_ms: valid_now,
                expected_from: Some(&fixture.identities.root.fpr),
                expected_room_id: fixture.seals.multi_with_ctx_and_sb.room_id.as_deref(),
                expected_msg_id: fixture.seals.multi_with_ctx_and_sb.msg_id.as_deref(),
                current_sender_bundle_gen: Some(1),
                require_recipients: true,
            },
        )
        .unwrap();
        assert_eq!(o2.text, fixture.seals.multi_with_ctx_and_sb.plaintext);
        assert!(o2.text.starts_with('\u{FEFF}'), "leading BOM must be preserved verbatim");
        assert!(o2.sig_ok && o2.sb_authentic && o2.bundle_updated && o2.context_ok);
    }

    // Wrong context checks fail context_ok
    let bad_room = open_seal_v2(
        &s2_parsed,
        &fixture.identities.admin.fpr,
        &fixture.identities.admin.keyring,
        &fixture.identities.root.bundle.ed_pk,
        &fixture.identities.root.bundle.mldsa_pk,
        &OpenSealOptions {
            now_ms: valid_now,
            expected_from: Some(&fixture.identities.root.fpr),
            expected_room_id: Some("room:wrong"),
            expected_msg_id: fixture.seals.multi_with_ctx_and_sb.msg_id.as_deref(),
            current_sender_bundle_gen: Some(1),
            require_recipients: true,
        },
    )
    .unwrap();
    assert!(!bad_room.context_ok);
    let bad_msg = open_seal_v2(
        &s2_parsed,
        &fixture.identities.admin.fpr,
        &fixture.identities.admin.keyring,
        &fixture.identities.root.bundle.ed_pk,
        &fixture.identities.root.bundle.mldsa_pk,
        &OpenSealOptions {
            now_ms: valid_now,
            expected_from: Some(&fixture.identities.root.fpr),
            expected_room_id: fixture.seals.multi_with_ctx_and_sb.room_id.as_deref(),
            expected_msg_id: Some("WRONGMSG"),
            current_sender_bundle_gen: Some(1),
            require_recipients: true,
        },
    )
    .unwrap();
    assert!(!bad_msg.context_ok);
    // Missing require_recipients on s1 fails context_ok
    let missing_rec = open_seal_v2(
        &s1_parsed,
        &fixture.identities.admin.fpr,
        &fixture.identities.admin.keyring,
        &fixture.identities.root.bundle.ed_pk,
        &fixture.identities.root.bundle.mldsa_pk,
        &OpenSealOptions {
            now_ms: valid_now,
            expected_from: None,
            expected_room_id: None,
            expected_msg_id: None,
            current_sender_bundle_gen: None,
            require_recipients: true,
        },
    )
    .unwrap();
    assert!(!missing_rec.context_ok);

    // Tampered header sig fails sig_ok; tampered sb fails sb_authentic; tampered CEK wrap fails decrypt
    let mut bad_hdr = s2_parsed.clone();
    bad_hdr.sigs.ed = STANDARD.encode([0u8; 64]);
    let o_bad_hdr = open_seal_v2(
        &bad_hdr,
        &fixture.identities.admin.fpr,
        &fixture.identities.admin.keyring,
        &fixture.identities.root.bundle.ed_pk,
        &fixture.identities.root.bundle.mldsa_pk,
        &OpenSealOptions {
            now_ms: valid_now,
            expected_from: None,
            expected_room_id: None,
            expected_msg_id: None,
            current_sender_bundle_gen: None,
            require_recipients: false,
        },
    )
    .unwrap();
    assert!(!o_bad_hdr.sig_ok && !o_bad_hdr.bundle_updated);

    let mut bad_sb = s2_parsed.clone();
    bad_sb.sb = Some(fixture.identities.admin.bundle.clone());
    assert!(extract_sender_bundle(&bad_sb).is_none());

    let mut bad_wrap = s2_parsed.clone();
    bad_wrap.rec[0].wk = STANDARD.encode([0u8; 48]);
    assert!(open_seal_v2(
        &bad_wrap,
        &fixture.identities.admin.fpr,
        &fixture.identities.admin.keyring,
        &fixture.identities.root.bundle.ed_pk,
        &fixture.identities.root.bundle.mldsa_pk,
        &OpenSealOptions {
            now_ms: valid_now,
            expected_from: None,
            expected_room_id: None,
            expected_msg_id: None,
            current_sender_bundle_gen: None,
            require_recipients: false,
        },
    )
    .is_err());

    // Retiring key seal: opens with rotated member keyring within grace, fails after grace;
    // carries sender gen=2 bundle so min_gen=1 -> bundle_updated=true, min_gen=3 -> bundle_updated=false
    let s3_bytes = STANDARD
        .decode(&fixture.seals.for_retiring_key.bytes_b64)
        .unwrap();
    let s3_parsed = parse_seal(&s3_bytes).unwrap();
    assert_eq!(seal_to_bytes(&s3_parsed).unwrap(), s3_bytes);
    let o3 = open_seal_v2(
        &s3_parsed,
        &fixture.identities.member.fpr,
        &fixture.rotation.after_keyring,
        &fixture.identities.admin.bundle.ed_pk,
        &fixture.identities.admin.bundle.mldsa_pk,
        &OpenSealOptions {
            now_ms: fixture.rotation.within_grace_ms,
            expected_from: Some(&fixture.identities.admin.fpr),
            expected_room_id: None,
            expected_msg_id: None,
            current_sender_bundle_gen: Some(1),
            require_recipients: false,
        },
    )
    .unwrap();
    assert_eq!(o3.text, fixture.seals.for_retiring_key.plaintext);
    assert!(o3.via_retiring_key && o3.sig_ok && o3.sb_authentic && o3.bundle_updated);

    let o3_rollback = open_seal_v2(
        &s3_parsed,
        &fixture.identities.member.fpr,
        &fixture.rotation.after_keyring,
        &fixture.identities.admin.bundle.ed_pk,
        &fixture.identities.admin.bundle.mldsa_pk,
        &OpenSealOptions {
            now_ms: fixture.rotation.within_grace_ms,
            expected_from: Some(&fixture.identities.admin.fpr),
            expected_room_id: None,
            expected_msg_id: None,
            current_sender_bundle_gen: Some(3),
            require_recipients: false,
        },
    )
    .unwrap();
    assert!(!o3_rollback.bundle_updated);

    assert!(open_seal_v2(
        &s3_parsed,
        &fixture.identities.member.fpr,
        &fixture.rotation.after_keyring,
        &fixture.identities.admin.bundle.ed_pk,
        &fixture.identities.admin.bundle.mldsa_pk,
        &OpenSealOptions {
            now_ms: fixture.rotation.after_grace_ms,
            expected_from: None,
            expected_room_id: None,
            expected_msg_id: None,
            current_sender_bundle_gen: None,
            require_recipients: false,
        },
    )
    .is_err());
}

#[test]
fn verify_and_optionally_regenerate_rust_phase2_vectors() {
    let path = fixture_path("rust_phase2_vectors.json");
    if std::env::var("REGENERATE_RUST_PHASE2_VECTORS").as_deref() == Ok("1") {
        let fixture = build_rust_phase2_fixture();
        verify_fixture_in_rust(&fixture);
        let serialized = serde_json::to_string_pretty(&fixture).unwrap();
        std::fs::write(&path, serialized).unwrap();
        return;
    }
    let raw = std::fs::read_to_string(&path)
        .expect("rust_phase2_vectors.json must exist; run REGENERATE_RUST_PHASE2_VECTORS=1");
    let fixture: Phase2Fixture = serde_json::from_str(&raw).unwrap();
    assert_eq!(fixture.producer, "rust");
    verify_fixture_in_rust(&fixture);
}

#[test]
fn verify_typescript_phase2_vectors_in_rust() {
    let path = fixture_path("ts_phase2_vectors.json");
    if !path.exists() {
        panic!("ts_phase2_vectors.json must exist; run REGENERATE_TS_PHASE2_VECTORS=1 npm test -- src/__tests__/phase2Interop.test.ts");
    }
    let raw = std::fs::read_to_string(&path).unwrap();
    let fixture: Phase2Fixture = serde_json::from_str(&raw).unwrap();
    assert_eq!(fixture.producer, "typescript");
    verify_fixture_in_rust(&fixture);
}

#[test]
fn phase2_shared_boundary_and_negative_conformance() {
    let now = 1_734_400_000_000i64;
    let kr = create_keyring(now).unwrap();
    let kr_other = create_keyring(now + 1).unwrap();
    let enc = protect_keyring_with_iters(&kr, "BoundPass#1", 12_000).unwrap();

    // 1) Keyring protection corruption vs passphrase mismatch boundaries
    let corrupt_cases: Vec<(&str, String)> = vec![
        ("malformed_json", "{not-json".into()),
        ("array_json", "[]".into()),
        ("enc_null", enc.replace("\"PBKDF2-SHA256/XChaCha20-Poly1305\"", "null")),
        ("enc_empty", enc.replace("\"PBKDF2-SHA256/XChaCha20-Poly1305\"", "\"\"")),
        ("enc_wrong", enc.replace("PBKDF2-SHA256/XChaCha20-Poly1305", "AES-GCM")),
        ("iters_null", enc.replace("12000", "null")),
        ("iters_low", enc.replace("12000", "9999")),
        ("iters_high", enc.replace("12000", "1000001")),
        ("iters_adj_below_min", enc.replace("12000", "9999.999999999999")),
        ("iters_adj_above", enc.replace("12000", "12000.000000000002")),
        ("iters_half", enc.replace("12000", "12000.5")),
    ];
    for (name, payload) in corrupt_cases {
        assert!(
            matches!(unprotect_keyring(&payload, "BoundPass#1"), Err(CoreError::KeyringCorrupted(_))),
            "expected KeyringCorrupted for {name}"
        );
        assert!(
            matches!(
                unprotect_keyring_detailed(&payload, "BoundPass#1").unwrap(),
                UnprotectKeyringOutcome::Corrupted { .. }
            ),
            "expected Corrupted outcome for {name}"
        );
    }

    // Integral float 12000.0 accepted identically to JS JSON.parse
    let float_int = enc.replace("12000", "12000.0");
    assert_eq!(unprotect_keyring(&float_int, "BoundPass#1").unwrap().ed_pk, kr.ed_pk);

    // Non-canonical Base64 (unpadded, whitespace, non-zero trailing pad bits) rejected
    let mut env_val: Value = serde_json::from_str(&enc).unwrap();
    let salt_orig = env_val["salt"].as_str().unwrap().to_string();
    env_val["salt"] = json!(salt_orig.trim_end_matches('='));
    assert!(matches!(
        unprotect_keyring(&env_val.to_string(), "BoundPass#1"),
        Err(CoreError::KeyringCorrupted(_))
    ));
    env_val["salt"] = json!(format!("{salt_orig}\n"));
    assert!(matches!(
        unprotect_keyring(&env_val.to_string(), "BoundPass#1"),
        Err(CoreError::KeyringCorrupted(_))
    ));
    // Non-zero pad bits: 16B salt encodes to 22 chars + "=="; last char before "==" must have low 4 bits == 0
    let mut chars: Vec<char> = salt_orig.chars().collect();
    chars[21] = if chars[21] == 'B' { 'C' } else { 'B' };
    env_val["salt"] = json!(chars.into_iter().collect::<String>());
    assert!(matches!(
        unprotect_keyring(&env_val.to_string(), "BoundPass#1"),
        Err(CoreError::KeyringCorrupted(_))
    ));

    // All 4 keypair mathematical self-tests reject mismatches as KeyringCorrupted
    let mut bad_ed = kr.clone();
    bad_ed.ed_pk = kr_other.ed_pk.clone();
    assert!(matches!(
        validate_pq_keyring_structure(&bad_ed),
        Err(CoreError::KeyringCorrupted(_))
    ));
    let mut bad_dsa = kr.clone();
    bad_dsa.mldsa_pk = kr_other.mldsa_pk.clone();
    assert!(matches!(
        validate_pq_keyring_structure(&bad_dsa),
        Err(CoreError::KeyringCorrupted(_))
    ));
    let mut bad_x = kr.clone();
    bad_x.kem.x_pk = kr_other.kem.x_pk.clone();
    assert!(matches!(
        validate_pq_keyring_structure(&bad_x),
        Err(CoreError::KeyringCorrupted(_))
    ));
    let mut bad_kem = kr.clone();
    bad_kem.kem.pk = kr_other.kem.pk.clone();
    assert!(matches!(
        validate_pq_keyring_structure(&bad_kem),
        Err(CoreError::KeyringCorrupted(_))
    ));

    // Plaintext keyring carrying unexpected "enc" property or unsafe integer createdAt (2^53) rejected
    let mut enc_injected = serde_json::to_value(&kr).unwrap();
    enc_injected.as_object_mut().unwrap().insert("enc".into(), json!(null));
    assert!(matches!(
        unprotect_keyring(&enc_injected.to_string(), ""),
        Err(CoreError::KeyringCorrupted(_))
    ));
    let mut unsafe_ts = serde_json::to_value(&kr).unwrap();
    unsafe_ts["createdAt"] = json!(9_007_199_254_740_992i64);
    assert!(matches!(
        unprotect_keyring(&unsafe_ts.to_string(), ""),
        Err(CoreError::KeyringCorrupted(_))
    ));

    // 2) Negative cert chain cases: cycle, member issuing, non-root self-sign, org mismatch, bad subjectPq, missing key
    let k1 = create_keyring(now).unwrap();
    let k2 = create_keyring(now).unwrap();
    let s1 = keyring_sign_keys(&k1).unwrap();
    let s2 = keyring_sign_keys(&k2).unwrap();
    let f1 = "a".repeat(40);
    let f2 = "b".repeat(40);
    let a1 = keyring_identity_anchor(&k1);
    let a2 = keyring_identity_anchor(&k2);
    let mut map: BTreeMap<String, ChainLookupKey> = BTreeMap::new();
    for (f, k, a) in [(&f1, &k1, &a1), (&f2, &k2, &a2)] {
        map.insert(
            f.clone(),
            ChainLookupKey {
                ed_pk: STANDARD.decode(&k.ed_pk).unwrap(),
                pq_pk: STANDARD.decode(&k.mldsa_pk).unwrap(),
                pq_anchor: Some(a.clone()),
                pq_fpr: Some(keyring_fingerprint(k)),
            },
        );
    }
    let lookup = |f: &str| map.get(f).cloned();

    // Cycle: f1 signed by f2, f2 signed by f1
    let c12 = issue_cert(
        &SignContext { keys: &s2, issuer_fpr: &f2 },
        &IssueCertOptions { org: "Org", subject: &f1, subject_pq: &a1, role: CertRole::Admin, days: Some(30) },
        now,
    )
    .unwrap();
    let c21 = issue_cert(
        &SignContext { keys: &s1, issuer_fpr: &f1 },
        &IssueCertOptions { org: "Org", subject: &f2, subject_pq: &a2, role: CertRole::Admin, days: Some(30) },
        now,
    )
    .unwrap();
    assert!(!verify_chain(&[c12, c21], &f1, lookup, now + 100, None).ok);

    // Non-root self-sign rejected
    let self_admin = issue_cert(
        &SignContext { keys: &s1, issuer_fpr: &f1 },
        &IssueCertOptions { org: "Org", subject: &f1, subject_pq: &a1, role: CertRole::Admin, days: Some(30) },
        now,
    )
    .unwrap();
    assert!(!verify_chain(&[self_admin], &f1, lookup, now + 100, None).ok);

    // Member trying to issue another member rejected
    let root_f1 = issue_cert(
        &SignContext { keys: &s1, issuer_fpr: &f1 },
        &IssueCertOptions { org: "Org", subject: &f1, subject_pq: &a1, role: CertRole::Root, days: Some(30) },
        now,
    )
    .unwrap();
    let mem_f2 = issue_cert(
        &SignContext { keys: &s1, issuer_fpr: &f1 },
        &IssueCertOptions { org: "Org", subject: &f2, subject_pq: &a2, role: CertRole::Member, days: Some(30) },
        now,
    )
    .unwrap();
    let k3 = create_keyring(now).unwrap();
    let f3 = "c".repeat(40);
    let a3 = keyring_identity_anchor(&k3);
    let bad_child = issue_cert(
        &SignContext { keys: &s2, issuer_fpr: &f2 },
        &IssueCertOptions { org: "Org", subject: &f3, subject_pq: &a3, role: CertRole::Member, days: Some(30) },
        now,
    )
    .unwrap();
    assert!(!verify_chain(&[root_f1.clone(), mem_f2, bad_child], &f3, lookup, now + 100, None).ok);

    // Org mismatch rejected
    let cross_org_child = issue_cert(
        &SignContext { keys: &s1, issuer_fpr: &f1 },
        &IssueCertOptions { org: "OtherOrg", subject: &f2, subject_pq: &a2, role: CertRole::Admin, days: Some(30) },
        now,
    )
    .unwrap();
    assert!(!verify_chain(&[root_f1.clone(), cross_org_child], &f2, lookup, now + 100, None).ok);

    // Bad subjectPq (wrong hex / mismatched anchor) rejected
    let bad_pq_cert = issue_cert(
        &SignContext { keys: &s1, issuer_fpr: &f1 },
        &IssueCertOptions { org: "Org", subject: &f2, subject_pq: &"0".repeat(64), role: CertRole::Member, days: Some(30) },
        now,
    )
    .unwrap();
    assert!(!verify_chain(&[root_f1.clone(), bad_pq_cert], &f2, lookup, now + 100, None).ok);

    // Missing issuer key rejected
    assert!(!verify_chain(&[root_f1], &f1, |_| None, now + 100, None).ok);

    // 3) Key material structural inspection & invalid bundle gen/private-key edge cases
    assert_eq!(inspect_key_material_structural(None), KeyMaterialInspection::Empty);
    assert_eq!(inspect_key_material_structural(Some("   \n ")), KeyMaterialInspection::Empty);
    assert!(matches!(
        inspect_key_material_structural(Some("-----begin pgp private key block-----\nabc")),
        KeyMaterialInspection::Invalid { .. }
    ));
    assert!(matches!(
        inspect_key_material_structural(Some("-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc")),
        KeyMaterialInspection::PgpV1 { .. }
    ));
    assert!(matches!(
        inspect_key_material_structural(Some("{\"v\":2,\"bad\":true}")),
        KeyMaterialInspection::Invalid { .. }
    ));
    let mut bad_gen_val = serde_json::to_value(
        build_bundle(&BundleSource {
            pgp_public: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nX\n-----END PGP PUBLIC KEY BLOCK-----",
            pgp_fpr: Some(&f1),
            pgp_sig: None,
            gen: Some(1),
            keyring: &k1,
            certs: Vec::new(),
            revocations: Vec::new(),
        })
        .unwrap(),
    )
    .unwrap();
    for bad_gen in [json!(0), json!(1.5), json!(0.9999999999999999f64)] {
        bad_gen_val["gen"] = bad_gen;
        assert!(!verify_bundle_self_sig_value(&bad_gen_val));
    }

    // 4) Invalid UTF-8 inside decrypted keyring plaintext & invalid UTF-8 SealV2 bytes rejected
    let salt = [0x11u8; 16];
    let nonce = [0x22u8; 24];
    let km = pigeon_core::kdf::derive_pbkdf2_sha256(b"Utf8Pass#1", &salt, 10_000).unwrap();
    let bad_utf8_ct = pigeon_core::pq::aead_encrypt(
        km.as_slice(),
        &nonce,
        &[0xff, 0xfe, 0x80],
        None,
    )
    .unwrap();
    let bad_utf8_env = json!({
        "enc": "PBKDF2-SHA256/XChaCha20-Poly1305",
        "iters": 10000,
        "salt": STANDARD.encode(salt),
        "nonce": STANDARD.encode(nonce),
        "ct": STANDARD.encode(&bad_utf8_ct),
    })
    .to_string();
    assert!(matches!(
        unprotect_keyring(&bad_utf8_env, "Utf8Pass#1"),
        Err(CoreError::KeyringCorrupted(_))
    ));
    assert!(!is_seal_v2(&[0xff, 0xfe, 0x7b, 0x7d]));
    assert!(parse_seal(&[0xff, 0xfe, 0x7b, 0x7d]).is_err());

    // 5) P1-01: Exact 2,097,152-byte multibyte UTF-8 keyring round-trips both clear & encrypted;
    //    2,097,153-byte plaintext rejected on protect & unencrypted read; >3 MiB stored rejected.
    let make_padded_keyring_json = |target_utf8_bytes: usize| -> String {
        let mut val = serde_json::to_value(&kr).unwrap();
        val.as_object_mut()
            .unwrap()
            .insert("pad".into(), json!(""));
        let base_len = val.to_string().len();
        let needed = target_utf8_bytes - base_len;
        let cjk_count = needed / 3;
        let rem = needed % 3;
        let mut pad = "密".repeat(cjk_count);
        pad.push_str(&"a".repeat(rem));
        val.as_object_mut().unwrap().insert("pad".into(), json!(pad));
        let out = val.to_string();
        assert_eq!(out.len(), target_utf8_bytes);
        out
    };
    let exact_2m = make_padded_keyring_json(MAX_KEYRING_PLAINTEXT_BYTES);
    let clear_2m = protect_keyring_json_with_iters(&exact_2m, "", 12_000).unwrap();
    assert_eq!(clear_2m.len(), MAX_KEYRING_PLAINTEXT_BYTES);
    match unprotect_keyring_detailed(&clear_2m, "").unwrap() {
        UnprotectKeyringOutcome::Ok { keyring } => {
            assert_eq!(keyring["edPk"], json!(kr.ed_pk));
            assert_eq!(keyring["pad"].as_str().unwrap().len(), exact_2m.len() - serde_json::to_value(&kr).unwrap().to_string().len() - 9);
        }
        other => panic!("expected Ok for exact 2 MiB clear keyring, got {other:?}"),
    }
    let enc_2m = protect_keyring_json_with_iters(&exact_2m, "CapPass#2026", 12_000).unwrap();
    assert!(enc_2m.len() > MAX_KEYRING_PLAINTEXT_BYTES);
    assert!(enc_2m.len() <= MAX_KEYRING_STORED_BYTES);
    match unprotect_keyring_detailed(&enc_2m, "CapPass#2026").unwrap() {
        UnprotectKeyringOutcome::Ok { keyring } => {
            assert_eq!(keyring["edPk"], json!(kr.ed_pk));
            assert_eq!(keyring.to_string().len(), MAX_KEYRING_PLAINTEXT_BYTES);
        }
        other => panic!("expected Ok for exact 2 MiB encrypted keyring, got {other:?}"),
    }
    let over_2m = make_padded_keyring_json(MAX_KEYRING_PLAINTEXT_BYTES + 1);
    assert!(matches!(
        protect_keyring_json_with_iters(&over_2m, "", 12_000),
        Err(CoreError::KeyringCorrupted(_))
    ));
    assert!(matches!(
        protect_keyring_json_with_iters(&over_2m, "CapPass#2026", 12_000),
        Err(CoreError::KeyringCorrupted(_))
    ));
    assert!(matches!(
        unprotect_keyring_detailed(&over_2m, "").unwrap(),
        UnprotectKeyringOutcome::Corrupted { .. }
    ));
    let over_3m_stored = format!("{{\"enc\":\"PBKDF2-SHA256/XChaCha20-Poly1305\",\"pad\":\"{}\"}}", "x".repeat(MAX_KEYRING_STORED_BYTES));
    assert!(over_3m_stored.len() > MAX_KEYRING_STORED_BYTES);
    assert!(matches!(
        unprotect_keyring_detailed(&over_3m_stored, "CapPass#2026").unwrap(),
        UnprotectKeyringOutcome::Corrupted { .. }
    ));

    // 6) P1-02: Raw JSON JCS formatting including -0.0 and 9007199254740993
    let jcs_raw_cases: &[(&str, &str)] = &[
        ("-0.0", "0"),
        ("1e-6", "0.000001"),
        ("1e-7", "1e-7"),
        ("1e16", "10000000000000000"),
        ("1e17", "100000000000000000"),
        ("1e20", "100000000000000000000"),
        ("1e21", "1e+21"),
        ("9007199254740993", "9007199254740992"),
        ("1424953923781206.25", "1424953923781206.2"),
        ("1000000000000000.25", "1000000000000000.2"),
        ("-1424953923781206.25", "-1424953923781206.2"),
    ];
    for (raw, expected) in jcs_raw_cases {
        let v: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(canonical_json_value(&v).unwrap(), *expected);
    }

    // 7) P2-01: Contact import BOM & tab/CRLF whitespace parity
    let armor = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nARMOR-P2-01\n-----END PGP PUBLIC KEY BLOCK-----";
    let b_p201 = build_bundle(&BundleSource {
        pgp_public: armor,
        pgp_fpr: Some(&f1),
        pgp_sig: None,
        gen: Some(1),
        keyring: &k1,
        certs: Vec::new(),
        revocations: Vec::new(),
    })
    .unwrap();
    let b_p201_json = serde_json::to_string(&b_p201).unwrap();
    let bom_bundle = format!("\u{FEFF}{b_p201_json}");
    assert!(matches!(
        inspect_key_material_structural(Some(&bom_bundle)),
        KeyMaterialInspection::BundleV2(_)
    ));
    assert_eq!(extract_pgp_public_key(Some(&bom_bundle)).as_deref(), Some(armor));

    let bom_armor = format!("\u{FEFF}{armor}");
    assert_eq!(
        inspect_key_material_structural(Some(&bom_armor)),
        KeyMaterialInspection::PgpV1 {
            pgp_armor: armor.to_string(),
        }
    );
    assert_eq!(extract_pgp_public_key(Some(&bom_armor)).as_deref(), Some(armor));

    let padded_bundle = format!("\t\r\n  {b_p201_json}\r\n\t ");
    assert!(matches!(
        inspect_key_material_structural(Some(&padded_bundle)),
        KeyMaterialInspection::BundleV2(_)
    ));
    assert_eq!(extract_pgp_public_key(Some(&padded_bundle)).as_deref(), Some(armor));

    // 8) P2-02: ECMAScript whitespace (\uFEFF stripped, \u0085 preserved) in normalize_fpr & safety_number_v2
    assert_eq!(normalize_fpr("\u{FEFF} AA\tBB\u{0085}CC "), "aabb\u{0085}cc");
    let sn_ws_a = safety_number_v2(
        "\u{FEFF}AA BB\u{0085}CC",
        "deadbeef",
        "\tDD EE\u{1F600}",
        "cafe",
    );
    let sn_ws_b = safety_number_v2(
        "dd ee\u{1F600}",
        "CAFE",
        "aabb\u{0085}cc",
        "DEADBEEF",
    );
    assert_eq!(sn_ws_a, sn_ws_b);
    assert_eq!(
        sn_ws_a,
        "69455 17125 15732 43802 92443 13672 08962 69898 89951 17167 53614 83434"
    );
    // R2-01: Whole-string Unicode lowercasing (Greek final sigma) before whitespace stripping
    assert_eq!(normalize_fpr("aΣ"), "aς");
    assert_eq!(normalize_fpr("aΣ b"), "aςb");
    assert_eq!(
        safety_number_v2("aΣ b", "aΣ", "cΣ", "dΣ"),
        "05379 03845 93009 49926 18758 14542 02318 44999 92958 31133 55224 17008"
    );

    // 9) P2-04: Terminal generation u32::MAX accepted by validator, rejected on next rotation
    let mut max_gen_kr = kr.clone();
    max_gen_kr.gen = Some(u32::MAX);
    validate_pq_keyring_structure(&max_gen_kr).unwrap();
    assert!(rotate_keyring(&max_gen_kr, 14, now + 100).is_err());
}
