//! Stable-Rust adversarial fuzz smoke suite mirroring all 5 `pigeon-core/fuzz/` LibFuzzer targets
//! so every CI and MSRV 1.85 run verifies panic-freedom across fixed-seed mutations of static
//! wire fixtures and freshly constructed protocol seeds, while asserting that core parser and
//! cryptographic verification paths are reached.
//! (Note: freshly constructed ciphertext seeds draw random nonces/salts via `OsRng`, while the
//! static fixture bytes and XorShift64 mutation schedule are fixed across runs.)

use pigeon_core::bundle::{
    build_bundle, bundle_canonical_hash_value, find_active_revocation,
    inspect_key_material_structural, issue_cert, issue_revocation, keyring_identity_anchor,
    keyring_sign_keys, protect_keyring, unprotect_keyring_detailed, verify_bundle_self_sig_value,
    verify_chain, BundleSource, Cert, CertRole, ChainLookupKey, FindRevocationOptions,
    IssueCertOptions, KemEpoch, PqKeyring, Revocation, SignContext, UnprotectKeyringOutcome,
    VerifyChainOptions,
};
use pigeon_core::canonical_json::canonical_json_value;
use pigeon_core::envelope::{
    parse_blocks, reassemble_blocks, split_message, split_message_for_network, NetworkBlockLimits,
};
use pigeon_core::file_v1::{
    build_offline_cipher_file, decrypt_file_chunk_raw, encrypt_file_chunk, encrypt_file_chunk_raw,
    stream_parse_offline_cipher_file, OfflineEncryptedChunk,
};
use pigeon_core::kdf::{create_wipe_verifier, inspect_wipe_verifier, WipeVerifierInspection};
use pigeon_core::local_crypto::{
    decrypt_local_attachment_bytes, decrypt_local_string, encrypt_local_attachment_chunk,
    encrypt_local_string, StreamDecryptOptions,
};
use pigeon_core::pgp::{
    binary_private_key_to_armored, binary_public_key_to_armored, decode_pgp_context,
    decode_strict_b64_bounded, decrypt_from_with_key, decrypt_private_key_local, encode_b64,
    encode_pgp_context, encrypt_for_with_key, import_identity, inspect_public_key,
    peek_signer_key_id, sign_detached_b64_with_key, validate_public_key_active_at,
    verify_detached_b64, verify_detached_bytes_at, PgpUnlockOutcome, UnlockedSecretKey,
};
use pigeon_core::pq::{
    dsa_keygen_from_seed, ed25519_keygen_from_seed, kem_keygen_from_seed, x25519_keygen_from_seed,
};
use pigeon_core::seal::{
    extract_sender_bundle, is_seal_v2, open_seal_v2, parse_seal, seal_to_bytes, seal_v2,
    OpenSealOptions, SealRecipientInput, SealV2Options,
};
use std::collections::{HashMap, HashSet};
use std::io::Cursor;

/// Static deterministic Curve25519 OpenPGP test fixture created at 2023-11-14T19:26:40Z (1_699_990_000)
/// for `fuzz@example.invalid` (zero `OsRng` / `SystemTime::now()` dependency).
const STATIC_PGP_FPR: &str = "c39ed348ad0cd45e15def53421ee01ef6ede92a2";
const STATIC_PGP_PUB: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n\
xjMEZVPJ8BYJKwYBBAHaRw8BAQdAiI7XbOnECKn5DT0aiVU5ReFY8k9gWN2Q\n\
R6/0ZVaYr5HNKVBpZ2VvbiBGdXp6IFN0YXRpYyA8ZnV6ekBleGFtcGxlLmlu\n\
dmFsaWQ+wsATBBMWCgCFBYJlU8nwAwsJBwkQIe4B727ekqJFFAAAAAAAHAAg\n\
c2FsdEBub3RhdGlvbnMub3BlbnBncGpzLm9yZ7J6nB3ZpDm5tzc+msYB2wdY\n\
Xdai1GhLL3x6jUe/GbngBRUKCA4MBBYAAgECGQECmwMCHgEWIQTDntNIrQzU\n\
XhXe9TQh7gHvbt6SogAA7BcBAIQjGkXVienDYShIT43BJ7M3ATBZCIQs8Gnu\n\
iUDEvdlAAPwLElsH4PKYTXVJTfcVzt+p9e/Xv49xtabtuZC/JUGpAs44BGVT\n\
yfASCisGAQQBl1UBBQEBB0A9A6fc4l8MPO3ePFWRC9WMsSqA3RwCK9S45ajM\n\
ulR0ZwMBCAfCvgQYFgoAcAWCZVPJ8AkQIe4B727ekqJFFAAAAAAAHAAgc2Fs\n\
dEBub3RhdGlvbnMub3BlbnBncGpzLm9yZ62blUqZIFsAeFNOeRhBSdtIDFMQ\n\
yIg+BWhPkhFxiexKApsMFiEEw57TSK0M1F4V3vU0Ie4B727ekqIAAIPwAP4h\n\
9lUvTKG8jNa2xfIlXup/spUtUa9k23/YUoT4shxAIgEAwix3QeVrcUWG9B0+\n\
Yep5z05NL7mK6surwCw2ywzpkAE=\n\
=vr0D\n\
-----END PGP PUBLIC KEY BLOCK-----\n";

const STATIC_PGP_PRIV: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n\
xVgEZVPJ8BYJKwYBBAHaRw8BAQdAiI7XbOnECKn5DT0aiVU5ReFY8k9gWN2Q\n\
R6/0ZVaYr5EAAQCJD+/LjkLtKlBJ1X7I/cW+isMGEEYpVM29zrnDQ8+qlxG7\n\
zSlQaWdlb24gRnV6eiBTdGF0aWMgPGZ1enpAZXhhbXBsZS5pbnZhbGlkPsLA\n\
EwQTFgoAhQWCZVPJ8AMLCQcJECHuAe9u3pKiRRQAAAAAABwAIHNhbHRAbm90\n\
YXRpb25zLm9wZW5wZ3Bqcy5vcmeyepwd2aQ5ubc3PprGAdsHWF3WotRoSy98\n\
eo1Hvxm54AUVCggODAQWAAIBAhkBApsDAh4BFiEEw57TSK0M1F4V3vU0Ie4B\n\
727ekqIAAOwXAQCEIxpF1Ynpw2EoSE+NwSezNwEwWQiELPBp7olAxL3ZQAD8\n\
CxJbB+DymE11SU33Fc7fqfXv17+PcbWm7bmQvyVBqQLHXQRlU8nwEgorBgEE\n\
AZdVAQUBAQdAPQOn3OJfDDzt3jxVkQvVjLEqgN0cAivUuOWozLpUdGcDAQgH\n\
AAD/bdY3QXqJb9rwigldGn+ETgdO+nR8XBkcM/TaQ3xqQ0AOzsK+BBgWCgBw\n\
BYJlU8nwCRAh7gHvbt6SokUUAAAAAAAcACBzYWx0QG5vdGF0aW9ucy5vcGVu\n\
cGdwanMub3JnrZuVSpkgWwB4U055GEFJ20gMUxDIiD4FaE+SEXGJ7EoCmwwW\n\
IQTDntNIrQzUXhXe9TQh7gHvbt6SogAAg/AA/iH2VS9MobyM1rbF8iVe6n+y\n\
lS1Rr2Tbf9hShPiyHEAiAQDCLHdB5WtxRYb0HT5h6nnPTk0vuYrqy6vALDbL\n\
DOmQAQ==\n\
=DSLm\n\
-----END PGP PRIVATE KEY BLOCK-----\n";

const ADMIN_FPR: &str = "2222222222222222222222222222222222222222";
const MEMBER_FPR: &str = "3333333333333333333333333333333333333333";

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn deterministic_keyring_with_tag(tag: u8) -> PqKeyring {
    let ed = ed25519_keygen_from_seed(&[tag.wrapping_add(0x11); 32]).expect("ed");
    let dsa = dsa_keygen_from_seed(&[tag.wrapping_add(0x22); 32]).expect("dsa");
    let kem1 = kem_keygen_from_seed(&[tag.wrapping_add(0x33); 64]).expect("kem1");
    let x1 = x25519_keygen_from_seed(&[tag.wrapping_add(0x44); 32]).expect("x1");
    let kem2 = kem_keygen_from_seed(&[tag.wrapping_add(0x55); 64]).expect("kem2");
    let x2 = x25519_keygen_from_seed(&[tag.wrapping_add(0x66); 32]).expect("x2");
    let retiring = KemEpoch {
        pk: encode_b64(&kem1.public_key),
        sk: encode_b64(kem1.secret_key.as_slice()),
        x_pk: encode_b64(&x1.public_key),
        x_sk: encode_b64(x1.secret_key.as_slice()),
        created_at: 1_700_000_000_000,
        until: Some(1_701_209_600_000),
    };
    PqKeyring {
        ed_pk: encode_b64(&ed.public_key),
        ed_sk: encode_b64(ed.secret_key.as_slice()),
        mldsa_pk: encode_b64(&dsa.public_key),
        mldsa_sk: encode_b64(dsa.secret_key.as_slice()),
        gen: Some(2),
        kem: KemEpoch {
            pk: encode_b64(&kem2.public_key),
            sk: encode_b64(kem2.secret_key.as_slice()),
            x_pk: encode_b64(&x2.public_key),
            x_sk: encode_b64(x2.secret_key.as_slice()),
            created_at: 1_700_000_000_500,
            until: None,
        },
        kem_retiring: Some(retiring.clone()),
        kem_retiring_list: Some(vec![retiring]),
        kem_prev_pk: None,
        x_prev_pk: None,
        created_at: 1_700_000_000_000,
    }
}

fn keyring_to_lookup(kr: &PqKeyring) -> ChainLookupKey {
    let ed_pk = decode_strict_b64_bounded(&kr.ed_pk, "edPk", 128).expect("edPk");
    let pq_pk = decode_strict_b64_bounded(&kr.mldsa_pk, "mldsaPk", 4096).expect("mldsaPk");
    ChainLookupKey {
        ed_pk,
        pq_pk,
        pq_anchor: Some(keyring_identity_anchor(kr)),
        pq_fpr: None,
    }
}

struct SeedBundle {
    seeds: Vec<Vec<u8>>,
    lookup_map: HashMap<String, ChainLookupKey>,
    trusted_roots: HashSet<String>,
    org_certs: Vec<Cert>,
}

fn build_real_and_adversarial_seeds(
    root_kr: &PqKeyring,
    dummy_key: &[u8; 32],
    unlocked_sk: &UnlockedSecretKey,
) -> SeedBundle {
    let now_ms = 1_700_000_001_000i64;
    let admin_kr = deterministic_keyring_with_tag(0x40);
    let member_kr = deterministic_keyring_with_tag(0x80);

    let mut lookup_map = HashMap::new();
    lookup_map.insert(STATIC_PGP_FPR.to_string(), keyring_to_lookup(root_kr));
    lookup_map.insert(ADMIN_FPR.to_string(), keyring_to_lookup(&admin_kr));
    lookup_map.insert(MEMBER_FPR.to_string(), keyring_to_lookup(&member_kr));
    let trusted_roots: HashSet<String> = [STATIC_PGP_FPR.to_string()].into_iter().collect();

    let bundle = build_bundle(&BundleSource {
        pgp_public: STATIC_PGP_PUB,
        pgp_fpr: Some(STATIC_PGP_FPR),
        pgp_sig: None,
        gen: Some(2),
        keyring: root_kr,
        certs: Vec::new(),
        revocations: Vec::new(),
    })
    .expect("build bundle");
    let bundle_json = serde_json::to_vec(&bundle).expect("bundle json");

    // Real PigeonSeal v2 (bucket-padded)
    let seal = seal_v2(
        "hello-fuzz-seal",
        STATIC_PGP_FPR,
        root_kr,
        &[SealRecipientInput {
            fpr: STATIC_PGP_FPR,
            bundle: &bundle,
        }],
        &SealV2Options {
            bundle: Some(&bundle),
            ctx: None,
            pad_bucket: true,
        },
        now_ms,
    )
    .expect("seal_v2");
    let seal_bytes = seal_to_bytes(&seal).expect("seal_to_bytes");

    // Real Pigeon envelope blocks
    let env_blocks = split_message(b"payload-for-envelope-seed", Some(256), Some("SEED0001"))
        .expect("split_message");
    let env_text = env_blocks
        .iter()
        .map(|b| b.text.as_str())
        .collect::<Vec<_>>()
        .join("\n\n");

    // Real PigeonFile v1 offline stream + raw nonce||ct seed
    let file_sha = "a".repeat(64);
    let enc_chunk = encrypt_file_chunk(dummy_key, "seedfile01", 0, 1, &file_sha, b"file-plain")
        .expect("encrypt_file_chunk");
    let (raw_nonce, raw_ct) =
        encrypt_file_chunk_raw(dummy_key, "seedfile01", 0, 1, &file_sha, b"raw-chunk-plain")
            .expect("encrypt_file_chunk_raw");
    let mut raw_chunk_seed = Vec::with_capacity(24 + raw_ct.len());
    raw_chunk_seed.extend_from_slice(&raw_nonce);
    raw_chunk_seed.extend_from_slice(&raw_ct);

    let offline_file = build_offline_cipher_file(
        &env_blocks.iter().map(|b| b.text.clone()).collect::<Vec<_>>(),
        &[OfflineEncryptedChunk {
            idx: 0,
            nonce_b64: enc_chunk.nonce_b64,
            ct_b64: enc_chunk.ct_b64,
        }],
    )
    .expect("build_offline_cipher_file");

    // Real PGA2 local encrypted attachment & local encrypted string
    let local_str = encrypt_local_string(dummy_key, "local-secret-seed", "smoke-scope")
        .expect("encrypt_local_string");
    let local_att = encrypt_local_attachment_chunk(dummy_key, "smoke-storage", 0, b"att-data", 1)
        .expect("encrypt_local_attachment_chunk");

    // Real PGP context JSON, encrypted binary PGP message, and detached signature (binary & base64)
    let pgp_ctx = encode_pgp_context(
        "context-body",
        STATIC_PGP_FPR,
        Some("room-seed"),
        Some("msg-seed"),
        Some(&[STATIC_PGP_FPR]),
        now_ms,
    )
    .expect("encode_pgp_context");
    let pgp_ct = encrypt_for_with_key(&pgp_ctx, STATIC_PGP_PUB, unlocked_sk)
        .expect("encrypt_for_with_key");
    let pgp_sig_b64 =
        sign_detached_b64_with_key(b"smoke-payload", unlocked_sk).expect("sign_detached");
    let pgp_sig =
        decode_strict_b64_bounded(&pgp_sig_b64, "smoke-sig", 64 * 1024).expect("decode sig");

    // Real PBKDF2 wipe verifier, encrypted keyring wrapper, multi-hop cert chain & superior/self revocations
    let wipe_ver = create_wipe_verifier("smoke-pass", 10_000).expect("wipe verifier");
    let bad_argon2_ver = br#"{"v":2,"alg":"ARGON2ID","mKiB":999999999,"t":9999,"p":99,"saltB64":"AQEBAQEBAQEBAQEBAQEBAQ==","hashB64":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="}"#.to_vec();
    let bad_argon2_kr = br#"{"v":2,"kdf":"ARGON2ID","enc":"ARGON2ID/XChaCha20-Poly1305","mKiB":999999999,"t":99,"p":9,"salt":"AQ==","nonce":"AQ==","ct":"AQ=="}"#.to_vec();
    let protected_kr = protect_keyring(root_kr, "smoke-pass").expect("protect_keyring");

    let root_sign_keys = keyring_sign_keys(root_kr).expect("root sign keys");
    let admin_sign_keys = keyring_sign_keys(&admin_kr).expect("admin sign keys");
    let root_anchor = keyring_identity_anchor(root_kr);
    let admin_anchor = keyring_identity_anchor(&admin_kr);
    let member_anchor = keyring_identity_anchor(&member_kr);

    let root_cert = issue_cert(
        &SignContext {
            keys: &root_sign_keys,
            issuer_fpr: STATIC_PGP_FPR,
        },
        &IssueCertOptions {
            org: "smoke-org",
            subject: STATIC_PGP_FPR,
            subject_pq: &root_anchor,
            role: CertRole::Root,
            days: Some(30),
        },
        now_ms,
    )
    .expect("root cert");
    let admin_cert = issue_cert(
        &SignContext {
            keys: &root_sign_keys,
            issuer_fpr: STATIC_PGP_FPR,
        },
        &IssueCertOptions {
            org: "smoke-org",
            subject: ADMIN_FPR,
            subject_pq: &admin_anchor,
            role: CertRole::Admin,
            days: Some(30),
        },
        now_ms,
    )
    .expect("admin cert");
    let member_cert = issue_cert(
        &SignContext {
            keys: &admin_sign_keys,
            issuer_fpr: ADMIN_FPR,
        },
        &IssueCertOptions {
            org: "smoke-org",
            subject: MEMBER_FPR,
            subject_pq: &member_anchor,
            role: CertRole::Member,
            days: Some(30),
        },
        now_ms,
    )
    .expect("member cert");
    let org_certs = vec![root_cert, admin_cert, member_cert];

    // Superior revocation (Admin revokes Member) + self-revocation (Root revokes Root)
    let superior_rev = issue_revocation(
        &SignContext {
            keys: &admin_sign_keys,
            issuer_fpr: ADMIN_FPR,
        },
        MEMBER_FPR,
        "smoke-superior-rev",
        now_ms,
    )
    .expect("superior rev");
    let self_rev = issue_revocation(
        &SignContext {
            keys: &root_sign_keys,
            issuer_fpr: STATIC_PGP_FPR,
        },
        STATIC_PGP_FPR,
        "smoke-self-rev",
        now_ms,
    )
    .expect("self rev");

    let seeds = vec![
        vec![],
        vec![0u8],
        vec![0xffu8; 64],
        b"{}".to_vec(),
        b"[]".to_vec(),
        b"null".to_vec(),
        // Static byte-exact wire regression fixtures (zero OsRng dependency across runs)
        b"-----BEGIN PIGEON MESSAGE-----\nID: FIX00001 PART: 1/1\n\nYWJj\n-----END PIGEON MESSAGE-----".to_vec(),
        b"PIGEON-FILE-V1\nM:1:1:FIX00001:YWJj\nC:0:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBB==".to_vec(),
        br#"{"v":1,"alg":"PBKDF2-SHA256","iter":10000,"saltB64":"AQEBAQEBAQEBAQEBAQEBAQ==","hashB64":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="}"#.to_vec(),
        b"PGA2\x00\x00\x00\x00\x00\x00\x00\x01\x01".to_vec(),
        b"PGS2\x00\x00\x00\x02{}".to_vec(),
        env_text.into_bytes(),
        seal_bytes,
        offline_file.into_bytes(),
        raw_chunk_seed,
        local_str.into_bytes(),
        local_att,
        pgp_ctx.into_bytes(),
        STATIC_PGP_PUB.as_bytes().to_vec(),
        STATIC_PGP_PRIV.as_bytes().to_vec(),
        pgp_ct,
        pgp_sig,
        pgp_sig_b64.into_bytes(),
        bundle_json,
        wipe_ver.into_bytes(),
        bad_argon2_ver,
        bad_argon2_kr,
        protected_kr.into_bytes(),
        serde_json::to_vec(&org_certs).expect("certs json"),
        serde_json::to_vec(&vec![superior_rev, self_rev]).expect("revs json"),
        vec![0x80, 0x00, 0x00],
        vec![0xc0, 0x00],
    ];
    SeedBundle {
        seeds,
        lookup_map,
        trusted_roots,
        org_certs,
    }
}

fn build_corpus(seed: u64, base_seeds: Vec<Vec<u8>>, count: usize) -> Vec<Vec<u8>> {
    let mut rng = XorShift64(seed);
    let mut items = base_seeds;
    let seed_len = items.len();
    for i in 0..count {
        if i % 2 == 0 {
            let mut mutated = items[i % seed_len].clone();
            if mutated.is_empty() {
                mutated.push((rng.next_u64() & 0xff) as u8);
            } else {
                let idx = (rng.next_u64() as usize) % mutated.len();
                mutated[idx] ^= ((rng.next_u64() & 0xff) as u8).max(1);
                if (rng.next_u64() & 3) == 0 && mutated.len() > 1 {
                    mutated.truncate((rng.next_u64() as usize) % mutated.len());
                } else if (rng.next_u64() & 3) == 1 {
                    mutated.push((rng.next_u64() & 0xff) as u8);
                }
            }
            items.push(mutated);
        } else {
            let len = (rng.next_u64() as usize) % 512;
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);
            items.push(buf);
        }
    }
    items
}

#[test]
fn fuzz_smoke_envelope_file_seal_bundle_and_pgp_never_panic() {
    let dummy_key = [0x42u8; 32];
    let dummy_sha = "a".repeat(64);
    let kr = deterministic_keyring_with_tag(0);
    let PgpUnlockOutcome::Ok { value: unlocked_sk } =
        decrypt_private_key_local(STATIC_PGP_PRIV, "")
    else {
        panic!("unlock static smoke pgp");
    };
    let pub_info = inspect_public_key(STATIC_PGP_PUB).expect("inspect static pub");
    assert_eq!(pub_info.fingerprint, STATIC_PGP_FPR);

    let bundle_seeds = build_real_and_adversarial_seeds(&kr, &dummy_key, &unlocked_sk);
    let lookup_map = bundle_seeds.lookup_map;
    let trusted_roots = bundle_seeds.trusted_roots;
    let org_certs = bundle_seeds.org_certs;
    let corpus = build_corpus(0x5049_4745_4f4e_3236, bundle_seeds.seeds, 360);

    let lookup = |fpr: &str| lookup_map.get(fpr).cloned();
    let chain_opts = VerifyChainOptions {
        trusted_roots: Some(&trusted_roots),
    };
    let rev_opts = FindRevocationOptions {
        certs: Some(&org_certs),
        trusted_roots: Some(&trusted_roots),
        now_ms: 1_700_000_001_000,
    };

    let seal_opts = OpenSealOptions {
        now_ms: 1_700_000_001_000,
        expected_from: None,
        expected_room_id: None,
        expected_msg_id: None,
        current_sender_bundle_gen: None,
        require_recipients: false,
    };
    let stream_opts = StreamDecryptOptions {
        format: None,
        require_encrypted: true,
        expected_plain_size: None,
        expected_sha256: None,
        expected_total_chunks: None,
    };
    let net_limits = NetworkBlockLimits {
        max_blocks: 128,
        max_block_bytes: 8192,
        max_body_bytes: None,
    };

    let mut hit_envelope_blocks = 0usize;
    let mut hit_pf1_header = 0usize;
    let mut hit_pf1_chunk = 0usize;
    let mut hit_raw_chunk_decrypt_ok = 0usize;
    let mut hit_local_str_ok = 0usize;
    let mut hit_local_att_ok = 0usize;
    let mut hit_seal_parse = 0usize;
    let mut hit_seal_open_ok = 0usize;
    let mut hit_bundle_self_sig = 0usize;
    let mut hit_wipe_valid = 0usize;
    let mut hit_wipe_corrupted = 0usize;
    let mut hit_kr_pass_mismatch = 0usize;
    let mut hit_kr_corrupted = 0usize;
    let mut hit_pgp_ctx = 0usize;
    let mut hit_pgp_pub_valid = 0usize;
    let mut hit_pgp_decrypt_ok = 0usize;
    let mut hit_pgp_sig_ok = 0usize;
    let mut hit_chain_verified_ok = 0usize;
    let mut hit_superior_rev_ok = 0usize;
    let mut hit_self_rev_ok = 0usize;

    for data in &corpus {
        let text = String::from_utf8_lossy(data);

        // 1. Envelope parser & network splitter
        let parsed = parse_blocks(&text);
        if !parsed.blocks.is_empty() {
            hit_envelope_blocks += 1;
            let _ = reassemble_blocks(&parsed.blocks);
        }
        let _ = split_message_for_network(data, net_limits, Some(1200), Some("SMOKE001"));

        // 2. PigeonFile v1 & PGA2 local crypto
        let _ = stream_parse_offline_cipher_file(
            Cursor::new(data.as_slice()),
            |_| {
                hit_pf1_header += 1;
                Ok(())
            },
            |_| {
                hit_pf1_chunk += 1;
                Ok(())
            },
        );
        if data.len() >= 24
            && decrypt_file_chunk_raw(
                &dummy_key,
                "seedfile01",
                0,
                1,
                &dummy_sha,
                &data[..24],
                &data[24..],
            )
            .is_ok()
        {
            hit_raw_chunk_decrypt_ok += 1;
        }
        if decrypt_local_string(Some(&dummy_key), &text, "smoke-scope", false).is_ok() {
            hit_local_str_ok += 1;
        }
        if decrypt_local_attachment_bytes("smoke-storage", Some(&dummy_key), data, &stream_opts)
            .is_ok()
        {
            hit_local_att_ok += 1;
        }

        // 3. PigeonSeal v2 wire parser + sender bundle + decrypt
        let _ = is_seal_v2(data);
        if let Ok(seal) = parse_seal(data) {
            hit_seal_parse += 1;
            let _ = extract_sender_bundle(&seal);
            if open_seal_v2(
                &seal,
                STATIC_PGP_FPR,
                &kr,
                &kr.ed_pk,
                &kr.mldsa_pk,
                &seal_opts,
            )
            .is_ok()
            {
                hit_seal_open_ok += 1;
            }
        }

        // 4. BundleV2, multi-hop cert chains, superior/self revocations, canonical JSON, keyring wrapper & KDF verifier
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(data) {
            let _ = canonical_json_value(&val);
            let _ = bundle_canonical_hash_value(&val);
            if verify_bundle_self_sig_value(&val) {
                hit_bundle_self_sig += 1;
            }
            if let Ok(certs) = serde_json::from_value::<Vec<Cert>>(val.clone()) {
                let res = verify_chain(
                    &certs,
                    MEMBER_FPR,
                    lookup,
                    1_700_000_001_000,
                    Some(&chain_opts),
                );
                if res.ok && res.role == Some(CertRole::Member) {
                    hit_chain_verified_ok += 1;
                }
            }
            if let Ok(revs) = serde_json::from_value::<Vec<Revocation>>(val) {
                if find_active_revocation(&revs, MEMBER_FPR, lookup, Some(&rev_opts)).is_some() {
                    hit_superior_rev_ok += 1;
                }
                if find_active_revocation(&revs, STATIC_PGP_FPR, lookup, None).is_some() {
                    hit_self_rev_ok += 1;
                }
            }
        }
        let _ = inspect_key_material_structural(Some(&text));
        match inspect_wipe_verifier(Some(&text)) {
            WipeVerifierInspection::Valid { .. } => hit_wipe_valid += 1,
            WipeVerifierInspection::Corrupted { .. } => hit_wipe_corrupted += 1,
            _ => {}
        }
        match unprotect_keyring_detailed(&text, "") {
            Ok(UnprotectKeyringOutcome::PassphraseMismatch { .. }) => hit_kr_pass_mismatch += 1,
            Ok(UnprotectKeyringOutcome::Corrupted { .. }) => hit_kr_corrupted += 1,
            _ => {}
        }

        // 5. OpenPGP packet walkers, active key validation, binary decrypt, detached sig & context decode
        let _ = binary_public_key_to_armored(data);
        let _ = binary_private_key_to_armored(data);
        let _ = peek_signer_key_id(data);
        let _ = inspect_public_key(&text);
        let _ = decrypt_private_key_local(&text, "");
        let _ = import_identity(&text, "");
        let _ = verify_detached_b64(b"smoke-payload", &text, STATIC_PGP_PUB);
        if validate_public_key_active_at(&text, 1_700_000_000).is_ok() {
            hit_pgp_pub_valid += 1;
        }
        if decrypt_from_with_key(data, &unlocked_sk, Some(STATIC_PGP_PUB)).is_ok() {
            hit_pgp_decrypt_ok += 1;
        }
        if verify_detached_bytes_at(b"smoke-payload", data, STATIC_PGP_PUB, Some(1_700_000_000)) {
            hit_pgp_sig_ok += 1;
        }
        if decode_pgp_context(&text).ctx.is_some() {
            hit_pgp_ctx += 1;
        }
        let _ = decode_strict_b64_bounded(&text, "smoke", 64 * 1024);
    }

    // Assert every core parser & cryptographic verification branch was genuinely reached
    assert!(hit_envelope_blocks > 0, "envelope::parse_blocks never hit");
    assert!(hit_pf1_header > 0 && hit_pf1_chunk > 0, "file_v1 PF1 stream never hit");
    assert!(hit_raw_chunk_decrypt_ok > 0, "file_v1::decrypt_file_chunk_raw never hit");
    assert!(hit_local_str_ok > 0, "local_crypto::decrypt_local_string never hit");
    assert!(hit_local_att_ok > 0, "local_crypto::decrypt_local_attachment_bytes never hit");
    assert!(hit_seal_parse > 0 && hit_seal_open_ok > 0, "seal::open_seal_v2 never hit");
    assert!(hit_bundle_self_sig > 0, "bundle::verify_bundle_self_sig_value never hit");
    assert!(hit_chain_verified_ok > 0, "bundle::verify_chain multi-hop verification never hit");
    assert!(hit_superior_rev_ok > 0 && hit_self_rev_ok > 0, "bundle::find_active_revocation never hit");
    assert!(hit_wipe_valid > 0 && hit_wipe_corrupted > 0, "kdf::inspect_wipe_verifier branches never hit");
    assert!(
        hit_kr_pass_mismatch > 0 && hit_kr_corrupted > 0,
        "bundle::unprotect_keyring_detailed outcomes never hit"
    );
    assert!(hit_pgp_ctx > 0, "pgp::decode_pgp_context never hit");
    assert!(hit_pgp_pub_valid > 0, "pgp::validate_public_key_active_at never hit");
    assert!(hit_pgp_decrypt_ok > 0, "pgp::decrypt_from_with_key never hit");
    assert!(hit_pgp_sig_ok > 0, "pgp::verify_detached_bytes_at never hit");
}
