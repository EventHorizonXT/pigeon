//! Bidirectional TS <-> Rust golden-vector interoperability test suite for `pigeon-core`.
//!
//! - Verifies all TypeScript-generated vectors in `fixtures/ts_golden_vectors.json` using Rust.
//! - Verifies all Rust-generated vectors in `fixtures/rust_golden_vectors.json` stay in sync
//!   with `pigeon-core` (and regenerates `rust_golden_vectors.json` when `REGENERATE_RUST_VECTORS=1`).

use std::io::BufReader;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use pigeon_core::crc32::{crc32, crc32_hex};
use pigeon_core::envelope::{
    parse_blocks, reassemble_blocks, split_message, split_message_for_network, BlockParseError,
    NetworkBlockLimits,
};
use pigeon_core::file_v1::{
    build_offline_cipher_file, decrypt_file_chunk, derive_local_storage_id, encrypt_file_chunk,
    format_offline_stream_chunk, parse_offline_cipher_file, stream_parse_offline_cipher_file,
    OfflineEncryptedChunk, FILE_CHUNK_SIZE, MAX_LEGACY_OFFLINE_JSON_BYTES,
    MAX_OFFLINE_STREAM_LINE_BYTES,
};
use pigeon_core::kdf::{
    create_primary_passphrase_verifier, create_wipe_verifier, inspect_wipe_verifier,
    verify_primary_passphrase, verify_primary_passphrase_detailed, verify_wipe_passphrase,
    verify_wipe_passphrase_detailed, PassphraseVerifyOutcome, WipeVerifierInspection,
};
use pigeon_core::local_crypto::{
    decrypt_local_attachment_bytes, decrypt_local_attachment_chunk_detailed, decrypt_local_string,
    derive_local_dek, encrypt_local_attachment_chunk, encrypt_local_attachment_frames,
    encrypt_local_string, DecryptChunkOptions, LocalAttachmentFormat, StreamDecryptOptions,
    ATT_MAGIC_V1, LOCAL_ENC_PREFIX,
};
use pigeon_core::pq::{
    aead_decrypt, aead_encrypt, derive_key, dsa_keygen_from_seed, dsa_sign, dsa_verify,
    ed25519_keygen_from_seed, ed25519_sign, ed25519_verify, hybrid_combine, kem_decapsulate,
    kem_encapsulate, kem_keygen_from_seed, sha256, x25519_keygen_from_seed, x25519_shared,
    HKDF_MAX_OUTPUT_LEN,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoldenVectors {
    schema_version: u32,
    producer: String,
    mlkem768: MlKem768Vectors,
    x25519_and_hybrid: X25519AndHybridVectors,
    signatures: SignatureVectors,
    hkdf_and_aead: HkdfAndAeadVectors,
    kdf_wipe: KdfWipeVectors,
    crc32_and_envelope: Crc32AndEnvelopeVectors,
    local_crypto: LocalCryptoVectors,
    file_v1: FileV1Vectors,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MlKem768Vectors {
    seed_hex: String,
    public_key_b64: String,
    secret_key_b64: String,
    ciphertext_b64: String,
    shared_secret_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct X25519AndHybridVectors {
    alice_seed_hex: String,
    alice_pk_hex: String,
    bob_seed_hex: String,
    bob_pk_hex: String,
    shared_secret_hex: String,
    hybrid_combined_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignatureVectors {
    message_hex: String,
    mldsa65_seed_hex: String,
    mldsa65_pk_b64: String,
    mldsa65_sk_b64: String,
    mldsa65_sig_b64: String,
    ed25519_seed_hex: String,
    ed25519_pk_hex: String,
    ed25519_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HkdfAndAeadVectors {
    ikm_hex: String,
    salt_hex: String,
    info: String,
    derived_key_hex: String,
    derived_key64_hex: String,
    nonce_hex: String,
    aad_hex: String,
    plaintext_hex: String,
    ct_with_aad_hex: String,
    ct_no_aad_hex: String,
    ct_empty_with_aad_hex: String,
    ct_empty_no_aad_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KdfWipeVectors {
    wipe_passphrase: String,
    wrong_passphrase: String,
    wipe_iters: u32,
    wipe_verifier_json: String,
    primary_passphrase: String,
    primary_iters: u32,
    primary_verifier_json: String,
    corrupted_verifiers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CrcCase {
    input_hex: String,
    crc32: u32,
    hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Crc32AndEnvelopeVectors {
    crc_cases: Vec<CrcCase>,
    msg_id: String,
    payload_hex: String,
    chunk_size: usize,
    blocks: Vec<String>,
    tampered_block2: String,
    empty_block: String,
    net_payload_hex: String,
    net_limits: NetworkBlockLimits,
    net_preferred_chunk_size: usize,
    net_msg_id: String,
    net_blocks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocalCryptoVectors {
    dek_hex: String,
    aad_scope: String,
    plain_string: String,
    encrypted_string: String,
    storage_id: String,
    attachment_chunk_size: usize,
    attachment_plain_hex: String,
    attachment_sha256: String,
    pga2_frames_b64: String,
    pga2_total_chunks: u32,
    pga2_empty_frame_b64: String,
    pga1_single_frame_b64: String,
    pga1_plain_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileV1Vectors {
    sender_fpr: String,
    conversation_key: String,
    file_id: String,
    storage_id_v1: String,
    storage_id_v2: String,
    file_key_hex: String,
    plain_hex: String,
    file_sha256: String,
    chunk_size: usize,
    total_chunks: u32,
    manifest_blocks: Vec<String>,
    chunks: Vec<OfflineEncryptedChunk>,
    pf1_text: String,
    legacy_json_text: String,
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn verify_golden_vectors(v: &GoldenVectors) {
    assert_eq!(v.schema_version, 1);

    // 1. ML-KEM-768 deterministic seed keygen + decapsulation
    let kem_seed = hex::decode(&v.mlkem768.seed_hex).unwrap();
    let kem_kp = kem_keygen_from_seed(&kem_seed).unwrap();
    let expected_kem_pk = STANDARD.decode(&v.mlkem768.public_key_b64).unwrap();
    let expected_kem_sk = STANDARD.decode(&v.mlkem768.secret_key_b64).unwrap();
    assert_eq!(kem_kp.public_key, expected_kem_pk, "ML-KEM-768 pk mismatch ({})", v.producer);
    assert_eq!(kem_kp.secret_key.as_slice(), expected_kem_sk.as_slice(), "ML-KEM-768 sk mismatch ({})", v.producer);

    let kem_ct = STANDARD.decode(&v.mlkem768.ciphertext_b64).unwrap();
    let kem_ss = kem_decapsulate(&kem_ct, &kem_kp.secret_key).unwrap();
    assert_eq!(hex::encode(kem_ss.as_slice()), v.mlkem768.shared_secret_hex, "ML-KEM-768 decap ss mismatch ({})", v.producer);

    // 2. X25519 + hybrid_combine exact SHA3-256 bytes
    let alice_seed = hex::decode(&v.x25519_and_hybrid.alice_seed_hex).unwrap();
    let bob_seed = hex::decode(&v.x25519_and_hybrid.bob_seed_hex).unwrap();
    let alice = x25519_keygen_from_seed(&alice_seed).unwrap();
    let bob = x25519_keygen_from_seed(&bob_seed).unwrap();
    assert_eq!(hex::encode(alice.public_key), v.x25519_and_hybrid.alice_pk_hex);
    assert_eq!(hex::encode(bob.public_key), v.x25519_and_hybrid.bob_pk_hex);

    let ss_ab = x25519_shared(alice.secret_key.as_slice(), &bob.public_key).unwrap();
    let ss_ba = x25519_shared(bob.secret_key.as_slice(), &alice.public_key).unwrap();
    assert_eq!(ss_ab.as_ref(), ss_ba.as_ref());
    assert_eq!(hex::encode(ss_ab.as_slice()), v.x25519_and_hybrid.shared_secret_hex);

    let combined = hybrid_combine(kem_ss.as_slice(), ss_ab.as_slice(), &kem_ct, &kem_kp.public_key).unwrap();
    assert_eq!(
        hex::encode(combined.as_slice()),
        v.x25519_and_hybrid.hybrid_combined_hex,
        "hybrid_combine mismatch ({})",
        v.producer
    );

    // 3. ML-DSA-65 deterministic seed keygen + sign/verify + Ed25519
    let msg = hex::decode(&v.signatures.message_hex).unwrap();
    let dsa_seed = hex::decode(&v.signatures.mldsa65_seed_hex).unwrap();
    let dsa_kp = dsa_keygen_from_seed(&dsa_seed).unwrap();
    let expected_dsa_pk = STANDARD.decode(&v.signatures.mldsa65_pk_b64).unwrap();
    let expected_dsa_sk = STANDARD.decode(&v.signatures.mldsa65_sk_b64).unwrap();
    assert_eq!(dsa_kp.public_key, expected_dsa_pk, "ML-DSA-65 pk mismatch ({})", v.producer);
    assert_eq!(dsa_kp.secret_key.as_slice(), expected_dsa_sk.as_slice(), "ML-DSA-65 sk mismatch ({})", v.producer);

    let dsa_sig = STANDARD.decode(&v.signatures.mldsa65_sig_b64).unwrap();
    assert!(dsa_verify(&dsa_kp.public_key, &msg, &dsa_sig), "ML-DSA-65 verify failed ({})", v.producer);
    let mut tampered_msg = msg.clone();
    tampered_msg.push(0x21);
    assert!(!dsa_verify(&dsa_kp.public_key, &tampered_msg, &dsa_sig));
    let mut tampered_sig = dsa_sig.clone();
    tampered_sig[0] ^= 0x01;
    assert!(!dsa_verify(&dsa_kp.public_key, &msg, &tampered_sig));

    let ed_seed = hex::decode(&v.signatures.ed25519_seed_hex).unwrap();
    let ed_kp = ed25519_keygen_from_seed(&ed_seed).unwrap();
    assert_eq!(hex::encode(ed_kp.public_key), v.signatures.ed25519_pk_hex);
    let ed_sig = hex::decode(&v.signatures.ed25519_sig_hex).unwrap();
    // Ed25519 is deterministic RFC 8032 so signatures match byte-for-byte too
    let rust_ed_sig = ed25519_sign(ed_kp.secret_key.as_slice(), &msg).unwrap();
    assert_eq!(rust_ed_sig.as_slice(), ed_sig.as_slice());
    assert!(ed25519_verify(&ed_kp.public_key, &msg, &ed_sig));
    assert!(!ed25519_verify(&ed_kp.public_key, &tampered_msg, &ed_sig));

    // 4. HKDF-SHA256 + XChaCha20-Poly1305 AEAD (empty/non-empty, with/without AAD, tamper failure)
    let ikm = hex::decode(&v.hkdf_and_aead.ikm_hex).unwrap();
    let salt = hex::decode(&v.hkdf_and_aead.salt_hex).unwrap();
    let dk32 = derive_key(&ikm, &salt, &v.hkdf_and_aead.info, 32).unwrap();
    let dk64 = derive_key(&ikm, &salt, &v.hkdf_and_aead.info, 64).unwrap();
    assert_eq!(hex::encode(dk32.as_slice()), v.hkdf_and_aead.derived_key_hex);
    assert_eq!(hex::encode(dk64.as_slice()), v.hkdf_and_aead.derived_key64_hex);

    let nonce = hex::decode(&v.hkdf_and_aead.nonce_hex).unwrap();
    let aad = hex::decode(&v.hkdf_and_aead.aad_hex).unwrap();
    let pt = hex::decode(&v.hkdf_and_aead.plaintext_hex).unwrap();
    let ct_with_aad = hex::decode(&v.hkdf_and_aead.ct_with_aad_hex).unwrap();
    let ct_no_aad = hex::decode(&v.hkdf_and_aead.ct_no_aad_hex).unwrap();
    let ct_empty_aad = hex::decode(&v.hkdf_and_aead.ct_empty_with_aad_hex).unwrap();
    let ct_empty_no_aad = hex::decode(&v.hkdf_and_aead.ct_empty_no_aad_hex).unwrap();

    // Deterministic XChaCha20-Poly1305 output matches byte-for-byte
    assert_eq!(aead_encrypt(&dk32, &nonce, &pt, Some(&aad)).unwrap(), ct_with_aad);
    assert_eq!(aead_encrypt(&dk32, &nonce, &pt, None).unwrap(), ct_no_aad);
    assert_eq!(aead_encrypt(&dk32, &nonce, b"", Some(&aad)).unwrap(), ct_empty_aad);
    assert_eq!(aead_encrypt(&dk32, &nonce, b"", None).unwrap(), ct_empty_no_aad);

    assert_eq!(aead_decrypt(&dk32, &nonce, &ct_with_aad, Some(&aad)).unwrap(), pt);
    assert_eq!(aead_decrypt(&dk32, &nonce, &ct_no_aad, None).unwrap(), pt);
    assert_eq!(aead_decrypt(&dk32, &nonce, &ct_empty_aad, Some(&aad)).unwrap(), b"");
    assert_eq!(aead_decrypt(&dk32, &nonce, &ct_empty_no_aad, None).unwrap(), b"");

    // Tamper failures
    assert!(aead_decrypt(&dk32, &nonce, &ct_with_aad, Some(b"wrong-aad")).is_err());
    assert!(aead_decrypt(&dk32, &nonce, &ct_with_aad, None).is_err());
    let mut bad_ct = ct_with_aad.clone();
    let last_idx = bad_ct.len() - 1;
    bad_ct[last_idx] ^= 0x80;
    assert!(aead_decrypt(&dk32, &nonce, &bad_ct, Some(&aad)).is_err());

    // 5. PBKDF2-SHA256 wipe verifier & primary verifier + structured outcomes + corrupted rejections
    assert!(matches!(
        inspect_wipe_verifier(Some(&v.kdf_wipe.wipe_verifier_json)),
        WipeVerifierInspection::Valid { .. }
    ));
    assert_eq!(
        verify_wipe_passphrase_detailed(
            &v.kdf_wipe.wipe_passphrase,
            Some(&v.kdf_wipe.wipe_verifier_json)
        )
        .unwrap(),
        PassphraseVerifyOutcome::Match
    );
    assert_eq!(
        verify_wipe_passphrase_detailed(
            &v.kdf_wipe.wrong_passphrase,
            Some(&v.kdf_wipe.wipe_verifier_json)
        )
        .unwrap(),
        PassphraseVerifyOutcome::Mismatch
    );
    assert!(verify_wipe_passphrase(
        &v.kdf_wipe.wipe_passphrase,
        Some(&v.kdf_wipe.wipe_verifier_json)
    ));
    assert!(!verify_wipe_passphrase(
        &v.kdf_wipe.wrong_passphrase,
        Some(&v.kdf_wipe.wipe_verifier_json)
    ));
    assert!(!verify_primary_passphrase(
        &v.kdf_wipe.wipe_passphrase,
        Some(&v.kdf_wipe.wipe_verifier_json)
    ));

    assert_eq!(
        verify_primary_passphrase_detailed(
            &v.kdf_wipe.primary_passphrase,
            Some(&v.kdf_wipe.primary_verifier_json)
        )
        .unwrap(),
        PassphraseVerifyOutcome::Match
    );
    assert_eq!(
        verify_primary_passphrase_detailed(
            &v.kdf_wipe.wrong_passphrase,
            Some(&v.kdf_wipe.primary_verifier_json)
        )
        .unwrap(),
        PassphraseVerifyOutcome::Mismatch
    );
    assert!(!verify_wipe_passphrase(
        &v.kdf_wipe.primary_passphrase,
        Some(&v.kdf_wipe.primary_verifier_json)
    ));

    assert!(!v.kdf_wipe.corrupted_verifiers.is_empty());
    for bad in &v.kdf_wipe.corrupted_verifiers {
        assert!(
            matches!(inspect_wipe_verifier(Some(bad)), WipeVerifierInspection::Corrupted { .. }),
            "expected corrupted inspection for: {bad}"
        );
        assert!(matches!(
            verify_wipe_passphrase_detailed(&v.kdf_wipe.wipe_passphrase, Some(bad)).unwrap(),
            PassphraseVerifyOutcome::Corrupted { .. }
        ));
    }

    // 6. CRC32 + BEGIN PIGEON MESSAGE split / parse / reassemble / network / corrupt block
    for c in &v.crc32_and_envelope.crc_cases {
        let data = hex::decode(&c.input_hex).unwrap();
        assert_eq!(crc32(&data), c.crc32);
        assert_eq!(crc32_hex(&data), c.hex);
    }

    let env_payload = hex::decode(&v.crc32_and_envelope.payload_hex).unwrap();
    let rust_blocks: Vec<String> = split_message(
        &env_payload,
        Some(v.crc32_and_envelope.chunk_size),
        Some(&v.crc32_and_envelope.msg_id),
    )
    .unwrap()
    .into_iter()
    .map(|d| d.text)
    .collect();
    assert_eq!(rust_blocks, v.crc32_and_envelope.blocks, "envelope blocks mismatch ({})", v.producer);

    let joined = v.crc32_and_envelope.blocks.join("\n---noise---\n");
    let parsed = parse_blocks(&joined);
    assert_eq!(parsed.blocks.len(), v.crc32_and_envelope.blocks.len());
    let asm = reassemble_blocks(&parsed.blocks);
    assert!(asm.complete);
    assert_eq!(asm.binary.as_deref(), Some(env_payload.as_slice()));

    // Corrupt block detection
    let corrupt_input = format!(
        "{}\n{}\n{}",
        v.crc32_and_envelope.blocks[0],
        v.crc32_and_envelope.tampered_block2,
        v.crc32_and_envelope.blocks[2]
    );
    let corrupt_parsed = parse_blocks(&corrupt_input);
    assert!(!corrupt_parsed.blocks[1].ok);
    assert_eq!(corrupt_parsed.blocks[1].error, Some(BlockParseError::CrcMismatch));
    let corrupt_asm = reassemble_blocks(&corrupt_parsed.blocks);
    assert!(!corrupt_asm.complete);
    assert_eq!(corrupt_asm.corrupt, vec![2]);

    // Empty envelope parity
    let rust_empty = split_message(b"", None, Some(&v.crc32_and_envelope.msg_id)).unwrap();
    assert_eq!(rust_empty[0].text, v.crc32_and_envelope.empty_block);
    let empty_asm = reassemble_blocks(&parse_blocks(&v.crc32_and_envelope.empty_block).blocks);
    assert!(empty_asm.complete);
    assert_eq!(empty_asm.binary.as_deref(), Some(&[][..]));

    // Network auto-chunking parity
    let net_payload = hex::decode(&v.crc32_and_envelope.net_payload_hex).unwrap();
    let rust_net_blocks: Vec<String> = split_message_for_network(
        &net_payload,
        v.crc32_and_envelope.net_limits,
        Some(v.crc32_and_envelope.net_preferred_chunk_size),
        Some(&v.crc32_and_envelope.net_msg_id),
    )
    .unwrap()
    .into_iter()
    .map(|d| d.text)
    .collect();
    assert_eq!(rust_net_blocks, v.crc32_and_envelope.net_blocks, "network split mismatch ({})", v.producer);

    // 7. localCrypto: derive_local_dek, __PIGEON_LOCAL_V1__:, PGA2 multi-chunk & 0-byte, PGA1, tamper/truncation
    let dek = derive_local_dek(ed_kp.secret_key.as_slice(), &dsa_kp.secret_key).unwrap();
    assert_eq!(hex::encode(dek.as_slice()), v.local_crypto.dek_hex, "local DEK mismatch ({})", v.producer);

    let dec_str = decrypt_local_string(
        Some(dek.as_slice()),
        &v.local_crypto.encrypted_string,
        &v.local_crypto.aad_scope,
        false,
    )
    .unwrap();
    assert_eq!(dec_str, v.local_crypto.plain_string);
    assert!(decrypt_local_string(
        Some(dek.as_slice()),
        &v.local_crypto.encrypted_string,
        "wrong:scope",
        false
    )
    .is_err());

    let att_plain = hex::decode(&v.local_crypto.attachment_plain_hex).unwrap();
    let pga2_frames = STANDARD.decode(&v.local_crypto.pga2_frames_b64).unwrap();
    let dec_att = decrypt_local_attachment_bytes(
        &v.local_crypto.storage_id,
        Some(dek.as_slice()),
        &pga2_frames,
        &StreamDecryptOptions {
            format: Some(LocalAttachmentFormat::Pga2),
            require_encrypted: true,
            expected_plain_size: Some(att_plain.len() as u64),
            expected_sha256: Some(v.local_crypto.attachment_sha256.clone()),
            expected_total_chunks: Some(v.local_crypto.pga2_total_chunks),
        },
    )
    .unwrap();
    assert_eq!(dec_att, att_plain);

    // Tamper & truncation on PGA2 frames
    let mut pga2_truncated = pga2_frames[..pga2_frames.len() - 10].to_vec();
    assert!(decrypt_local_attachment_bytes(
        &v.local_crypto.storage_id,
        Some(dek.as_slice()),
        &pga2_truncated,
        &StreamDecryptOptions {
            format: Some(LocalAttachmentFormat::Pga2),
            require_encrypted: true,
            ..Default::default()
        }
    )
    .is_err());
    pga2_truncated.clear();
    let mut pga2_trailing = pga2_frames.clone();
    pga2_trailing.extend_from_slice(b"EXTRA");
    assert!(decrypt_local_attachment_bytes(
        &v.local_crypto.storage_id,
        Some(dek.as_slice()),
        &pga2_trailing,
        &StreamDecryptOptions {
            format: Some(LocalAttachmentFormat::Pga2),
            require_encrypted: true,
            ..Default::default()
        }
    )
    .is_err());
    let mut pga2_flipped = pga2_frames.clone();
    pga2_flipped[25] ^= 0x01;
    assert!(decrypt_local_attachment_bytes(
        &v.local_crypto.storage_id,
        Some(dek.as_slice()),
        &pga2_flipped,
        &StreamDecryptOptions {
            format: Some(LocalAttachmentFormat::Pga2),
            require_encrypted: true,
            ..Default::default()
        }
    )
    .is_err());

    // 0-byte PGA2 final frame (57 bytes)
    let pga2_empty = STANDARD.decode(&v.local_crypto.pga2_empty_frame_b64).unwrap();
    assert_eq!(pga2_empty.len(), 57);
    let meta = decrypt_local_attachment_chunk_detailed(
        Some(dek.as_slice()),
        &v.local_crypto.storage_id,
        0,
        &pga2_empty,
        DecryptChunkOptions {
            require_encrypted: true,
            expected_total_chunks: Some(1),
        },
    )
    .unwrap();
    assert_eq!(meta.format, LocalAttachmentFormat::Pga2);
    assert!(meta.is_final);
    assert_eq!(meta.total_chunks, 1);
    assert!(meta.plain.is_empty());

    // PGA1 compatibility frame
    let pga1_frame = STANDARD.decode(&v.local_crypto.pga1_single_frame_b64).unwrap();
    let pga1_expected = hex::decode(&v.local_crypto.pga1_plain_hex).unwrap();
    let pga1_dec = decrypt_local_attachment_bytes(
        &v.local_crypto.storage_id,
        Some(dek.as_slice()),
        &pga1_frame,
        &StreamDecryptOptions {
            format: Some(LocalAttachmentFormat::Pga1),
            require_encrypted: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(pga1_dec, pga1_expected);

    // 8. PigeonFile v1 chunk AEAD + storageId + PF1 streaming & legacy container
    assert_eq!(
        derive_local_storage_id(&v.file_v1.sender_fpr, &v.file_v1.file_id, None, None),
        v.file_v1.storage_id_v1
    );
    assert_eq!(
        derive_local_storage_id(
            &v.file_v1.sender_fpr,
            &v.file_v1.file_id,
            Some(&v.file_v1.conversation_key),
            Some(&v.file_v1.file_sha256)
        ),
        v.file_v1.storage_id_v2
    );

    let file_key = hex::decode(&v.file_v1.file_key_hex).unwrap();
    let file_plain = hex::decode(&v.file_v1.plain_hex).unwrap();
    assert_eq!(hex::encode(sha256(&file_plain)), v.file_v1.file_sha256);

    let rebuilt_pf1 = build_offline_cipher_file(&v.file_v1.manifest_blocks, &v.file_v1.chunks).unwrap();
    assert_eq!(rebuilt_pf1, v.file_v1.pf1_text, "PF1 wire text mismatch ({})", v.producer);

    let parsed_pf1 = parse_offline_cipher_file(&v.file_v1.pf1_text).unwrap();
    assert_eq!(parsed_pf1.manifest_blocks, v.file_v1.manifest_blocks);
    assert_eq!(parsed_pf1.chunks, v.file_v1.chunks);

    let parsed_legacy = parse_offline_cipher_file(&v.file_v1.legacy_json_text).unwrap();
    assert_eq!(parsed_legacy.manifest_blocks, v.file_v1.manifest_blocks);
    assert_eq!(parsed_legacy.chunks, v.file_v1.chunks);

    // Streaming PF1 parse + full file chunk decryption + SHA-256 verification
    let mut streamed_manifest = Vec::new();
    let mut reconstructed = Vec::new();
    let count = stream_parse_offline_cipher_file(
        BufReader::new(v.file_v1.pf1_text.as_bytes()),
        |mb| {
            streamed_manifest = mb;
            Ok(())
        },
        |chunk| {
            let plain_part = decrypt_file_chunk(
                &file_key,
                &v.file_v1.file_id,
                chunk.idx,
                v.file_v1.total_chunks,
                &v.file_v1.file_sha256,
                &chunk.nonce_b64,
                &chunk.ct_b64,
            )?;
            reconstructed.extend_from_slice(&plain_part);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(count, v.file_v1.total_chunks as usize);
    assert_eq!(streamed_manifest, v.file_v1.manifest_blocks);
    assert_eq!(reconstructed, file_plain);

    // Tamper rejection: swapped chunk idx & corrupted PF1 line
    let c0 = &v.file_v1.chunks[0];
    assert!(decrypt_file_chunk(
        &file_key,
        &v.file_v1.file_id,
        1,
        v.file_v1.total_chunks,
        &v.file_v1.file_sha256,
        &c0.nonce_b64,
        &c0.ct_b64,
    )
    .is_err());
    let truncated_pf1 = &v.file_v1.pf1_text[..v.file_v1.pf1_text.len() - 15];
    assert!(parse_offline_cipher_file(truncated_pf1).is_err());
}

fn generate_rust_vectors() -> GoldenVectors {
    let kem_seed: Vec<u8> = (0u8..64).map(|i| i.wrapping_mul(3).wrapping_add(11)).collect();
    let kem_kp = kem_keygen_from_seed(&kem_seed).unwrap();
    let kem_enc = kem_encapsulate(&kem_kp.public_key).unwrap();

    let alice_seed: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(5).wrapping_add(1)).collect();
    let bob_seed: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(7).wrapping_add(2)).collect();
    let alice = x25519_keygen_from_seed(&alice_seed).unwrap();
    let bob = x25519_keygen_from_seed(&bob_seed).unwrap();
    let ss_x = x25519_shared(alice.secret_key.as_slice(), &bob.public_key).unwrap();
    let combined = hybrid_combine(
        kem_enc.shared_secret.as_slice(),
        ss_x.as_slice(),
        &kem_enc.ciphertext,
        &kem_kp.public_key,
    )
    .unwrap();

    let message = "Rust pigeon-core -> TypeScript 双向抗量子互通测试 🕊️".as_bytes();
    let dsa_seed: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(11).wrapping_add(7)).collect();
    let dsa_kp = dsa_keygen_from_seed(&dsa_seed).unwrap();
    let dsa_sig = dsa_sign(&dsa_kp.secret_key, message).unwrap();

    let ed_seed: Vec<u8> = (0u8..32).map(|i| i.wrapping_mul(13).wrapping_add(3)).collect();
    let ed_kp = ed25519_keygen_from_seed(&ed_seed).unwrap();
    let ed_sig = ed25519_sign(ed_kp.secret_key.as_slice(), message).unwrap();

    let ikm: Vec<u8> = (0u8..32).map(|i| 0xA0u8.wrapping_add(i)).collect();
    let salt: Vec<u8> = (0u8..16).map(|i| 0x10u8.wrapping_add(i)).collect();
    let info = "pigeon/interop/hkdf/v1".to_string();
    let dk32 = derive_key(&ikm, &salt, &info, 32).unwrap();
    let dk64 = derive_key(&ikm, &salt, &info, 64).unwrap();
    let nonce: Vec<u8> = (0u8..24).map(|i| 0x50u8.wrapping_add(i)).collect();
    let aad = b"pigeon-aead-aad-v1";
    let plaintext = "密鸽 AEAD 载荷 — XChaCha20-Poly1305".as_bytes();
    let ct_with_aad = aead_encrypt(&dk32, &nonce, plaintext, Some(aad)).unwrap();
    let ct_no_aad = aead_encrypt(&dk32, &nonce, plaintext, None).unwrap();
    let ct_empty_with_aad = aead_encrypt(&dk32, &nonce, b"", Some(aad)).unwrap();
    let ct_empty_no_aad = aead_encrypt(&dk32, &nonce, b"", None).unwrap();

    let wipe_passphrase = "RustWipe#2026-密鸽".to_string();
    let wrong_passphrase = "RustWipe#2026-错".to_string();
    let wipe_iters = 12_000;
    let wipe_verifier_json = create_wipe_verifier(&wipe_passphrase, wipe_iters).unwrap();
    let primary_passphrase = "RustPrimary#2026-密鸽".to_string();
    let primary_iters = 12_000;
    let primary_verifier_json = create_primary_passphrase_verifier(&primary_passphrase, primary_iters).unwrap();

    let salt16 = STANDARD.encode([0x42u8; 16]);
    let hash32 = STANDARD.encode([0x24u8; 32]);
    let corrupted_verifiers = vec![
        "x".repeat(4097),
        "{broken".into(),
        format!(r#"{{"v":2,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
        format!(r#"{{"v":1,"alg":"PBKDF2-SHA512","iters":12000,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
        format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":9999,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
        format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":1000001,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#),
        format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"***bad***","hashB64":"{hash32}"}}"#),
        format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"{}","hashB64":"{hash32}"}}"#, STANDARD.encode([1u8; 7])),
        format!(r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"{salt16}","hashB64":"{}"}}"#, STANDARD.encode([2u8; 31])),
    ];

    let crc_cases = vec![
        CrcCase {
            input_hex: String::new(),
            crc32: crc32(b""),
            hex: crc32_hex(b""),
        },
        CrcCase {
            input_hex: hex::encode(b"123456789"),
            crc32: crc32(b"123456789"),
            hex: crc32_hex(b"123456789"),
        },
        CrcCase {
            input_hex: hex::encode(b"The quick brown fox jumps over the lazy dog"),
            crc32: crc32(b"The quick brown fox jumps over the lazy dog"),
            hex: crc32_hex(b"The quick brown fox jumps over the lazy dog"),
        },
    ];
    let env_payload: Vec<u8> = (0..2500).map(|i| ((i * 19 + 5) % 256) as u8).collect();
    let msg_id = "RST1D001".to_string();
    let drafts = split_message(&env_payload, Some(1000), Some(&msg_id)).unwrap();
    let blocks: Vec<String> = drafts.into_iter().map(|d| d.text).collect();
    let body_pos = blocks[1].find("\n\n").unwrap() + 2;
    let first_ch = blocks[1].as_bytes()[body_pos] as char;
    let repl = if first_ch == 'A' { 'B' } else { 'A' };
    let mut tampered_block2 = blocks[1].clone();
    tampered_block2.replace_range(body_pos..body_pos + 1, &repl.to_string());
    let empty_block = split_message(b"", None, Some(&msg_id)).unwrap()[0].text.clone();

    let net_payload: Vec<u8> = (0..16_000).map(|i| ((i * 29 + 3) % 256) as u8).collect();
    let net_limits = NetworkBlockLimits {
        max_blocks: 8,
        max_block_bytes: 4000,
        max_body_bytes: Some(65_536),
    };
    let net_msg_id = "RSTNET01".to_string();
    let net_blocks: Vec<String> =
        split_message_for_network(&net_payload, net_limits, Some(1200), Some(&net_msg_id))
            .unwrap()
            .into_iter()
            .map(|d| d.text)
            .collect();

    // localCrypto
    let dek = derive_local_dek(ed_kp.secret_key.as_slice(), &dsa_kp.secret_key).unwrap();
    let aad_scope = "msg:rust-to-ts:7".to_string();
    let plain_string = "Rust 本地加密 -> TypeScript 解密验证 🔐".to_string();
    let encrypted_string = encrypt_local_string(dek.as_slice(), &plain_string, &aad_scope).unwrap();

    let storage_id = "102030405060708090a0b0c0d0e0f001".to_string();
    let attachment_plain: Vec<u8> = (0..2600).map(|i| ((i * 37 + 9) % 256) as u8).collect();
    let attachment_sha256 = hex::encode(sha256(&attachment_plain));
    let pga2_frames = encrypt_local_attachment_frames(dek.as_slice(), &storage_id, &attachment_plain, 1024).unwrap();
    let pga2_empty = encrypt_local_attachment_chunk(dek.as_slice(), &storage_id, 0, b"", 1).unwrap();

    // PGA1 single frame for legacy decrypt compatibility test
    let pga1_plain = b"legacy PGA1 frame produced by Rust for TS decrypt test";
    let pga1_nonce = [0x3Cu8; 24];
    let pga1_aad = format!("pigeon-local-att-v1:{storage_id}:0");
    let pga1_ct = aead_encrypt(dek.as_slice(), &pga1_nonce, pga1_plain, Some(pga1_aad.as_bytes())).unwrap();
    let mut pga1_frame = Vec::new();
    pga1_frame.extend_from_slice(&ATT_MAGIC_V1);
    pga1_frame.extend_from_slice(&((24 + pga1_ct.len()) as u32).to_be_bytes());
    pga1_frame.extend_from_slice(&pga1_nonce);
    pga1_frame.extend_from_slice(&pga1_ct);

    // PigeonFile v1 + PF1 container
    let sender_fpr = "AA11 BB22 CC33 DD44 EE55 FF66 7788 9900 AABB CCDD".to_string();
    let conversation_key = "dm:rust-to-ts".to_string();
    let file_id = "fedcba9876543210fedcba9876543210".to_string();
    let file_key: Vec<u8> = (0u8..32).map(|i| 0x70u8.wrapping_add(i)).collect();
    let file_plain: Vec<u8> = (0..5000).map(|i| ((i * 41 + 17) % 256) as u8).collect();
    let file_sha256 = hex::encode(sha256(&file_plain));
    let storage_id_v1 = derive_local_storage_id(&sender_fpr, &file_id, None, None);
    let storage_id_v2 = derive_local_storage_id(
        &sender_fpr,
        &file_id,
        Some(&conversation_key),
        Some(&file_sha256),
    );
    let chunk_size = 2048usize;
    let total_chunks = 3u32;
    let mut file_chunks = Vec::new();
    for idx in 0..total_chunks {
        let start = (idx as usize) * chunk_size;
        let end = (start + chunk_size).min(file_plain.len());
        let enc = encrypt_file_chunk(
            &file_key,
            &file_id,
            idx,
            total_chunks,
            &file_sha256,
            &file_plain[start..end],
        )
        .unwrap();
        file_chunks.push(OfflineEncryptedChunk {
            idx,
            nonce_b64: enc.nonce_b64,
            ct_b64: enc.ct_b64,
        });
    }
    let manifest_blocks = vec![blocks[0].clone()];
    let pf1_text = build_offline_cipher_file(&manifest_blocks, &file_chunks).unwrap();
    let legacy_json_text = serde_json::json!({
        "kind": "pigeon-offline-file",
        "v": 1,
        "manifestBlocks": manifest_blocks,
        "chunks": file_chunks,
    })
    .to_string();

    GoldenVectors {
        schema_version: 1,
        producer: "rust".to_string(),
        mlkem768: MlKem768Vectors {
            seed_hex: hex::encode(&kem_seed),
            public_key_b64: STANDARD.encode(&kem_kp.public_key),
            secret_key_b64: STANDARD.encode(kem_kp.secret_key.as_slice()),
            ciphertext_b64: STANDARD.encode(&kem_enc.ciphertext),
            shared_secret_hex: hex::encode(kem_enc.shared_secret.as_slice()),
        },
        x25519_and_hybrid: X25519AndHybridVectors {
            alice_seed_hex: hex::encode(&alice_seed),
            alice_pk_hex: hex::encode(alice.public_key),
            bob_seed_hex: hex::encode(&bob_seed),
            bob_pk_hex: hex::encode(bob.public_key),
            shared_secret_hex: hex::encode(ss_x.as_slice()),
            hybrid_combined_hex: hex::encode(combined.as_slice()),
        },
        signatures: SignatureVectors {
            message_hex: hex::encode(message),
            mldsa65_seed_hex: hex::encode(&dsa_seed),
            mldsa65_pk_b64: STANDARD.encode(&dsa_kp.public_key),
            mldsa65_sk_b64: STANDARD.encode(dsa_kp.secret_key.as_slice()),
            mldsa65_sig_b64: STANDARD.encode(&dsa_sig),
            ed25519_seed_hex: hex::encode(&ed_seed),
            ed25519_pk_hex: hex::encode(ed_kp.public_key),
            ed25519_sig_hex: hex::encode(ed_sig),
        },
        hkdf_and_aead: HkdfAndAeadVectors {
            ikm_hex: hex::encode(&ikm),
            salt_hex: hex::encode(&salt),
            info,
            derived_key_hex: hex::encode(dk32.as_slice()),
            derived_key64_hex: hex::encode(dk64.as_slice()),
            nonce_hex: hex::encode(&nonce),
            aad_hex: hex::encode(aad),
            plaintext_hex: hex::encode(plaintext),
            ct_with_aad_hex: hex::encode(&ct_with_aad),
            ct_no_aad_hex: hex::encode(&ct_no_aad),
            ct_empty_with_aad_hex: hex::encode(&ct_empty_with_aad),
            ct_empty_no_aad_hex: hex::encode(&ct_empty_no_aad),
        },
        kdf_wipe: KdfWipeVectors {
            wipe_passphrase,
            wrong_passphrase,
            wipe_iters,
            wipe_verifier_json,
            primary_passphrase,
            primary_iters,
            primary_verifier_json,
            corrupted_verifiers,
        },
        crc32_and_envelope: Crc32AndEnvelopeVectors {
            crc_cases,
            msg_id,
            payload_hex: hex::encode(&env_payload),
            chunk_size: 1000,
            blocks,
            tampered_block2,
            empty_block,
            net_payload_hex: hex::encode(&net_payload),
            net_limits,
            net_preferred_chunk_size: 1200,
            net_msg_id,
            net_blocks,
        },
        local_crypto: LocalCryptoVectors {
            dek_hex: hex::encode(dek.as_slice()),
            aad_scope,
            plain_string,
            encrypted_string,
            storage_id,
            attachment_chunk_size: 1024,
            attachment_plain_hex: hex::encode(&attachment_plain),
            attachment_sha256,
            pga2_frames_b64: STANDARD.encode(&pga2_frames),
            pga2_total_chunks: 3,
            pga2_empty_frame_b64: STANDARD.encode(&pga2_empty),
            pga1_single_frame_b64: STANDARD.encode(&pga1_frame),
            pga1_plain_hex: hex::encode(pga1_plain),
        },
        file_v1: FileV1Vectors {
            sender_fpr,
            conversation_key,
            file_id,
            storage_id_v1,
            storage_id_v2,
            file_key_hex: hex::encode(&file_key),
            plain_hex: hex::encode(&file_plain),
            file_sha256,
            chunk_size,
            total_chunks,
            manifest_blocks,
            chunks: file_chunks,
            pf1_text,
            legacy_json_text,
        },
    }
}

#[test]
fn verify_typescript_golden_vectors_in_rust() {
    let path = fixtures_dir().join("ts_golden_vectors.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let vectors: GoldenVectors = serde_json::from_str(&raw).unwrap();
    assert_eq!(vectors.producer, "typescript");
    verify_golden_vectors(&vectors);
}

#[test]
fn verify_and_optionally_regenerate_rust_golden_vectors() {
    let path = fixtures_dir().join("rust_golden_vectors.json");
    if std::env::var("REGENERATE_RUST_VECTORS").as_deref() == Ok("1") {
        std::fs::create_dir_all(fixtures_dir()).unwrap();
        let generated = generate_rust_vectors();
        verify_golden_vectors(&generated);
        let json = serde_json::to_string_pretty(&generated).unwrap() + "\n";
        std::fs::write(&path, json).unwrap();
    }
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let vectors: GoldenVectors = serde_json::from_str(&raw).unwrap();
    assert_eq!(vectors.producer, "rust");
    verify_golden_vectors(&vectors);
}

#[test]
fn shared_cross_language_conformance_p1_and_p2_boundaries() {
    // P1-03: Unified Pigeon Ed25519 Strict Profile adversarial conformance vectors
    // (exact same vectors verified in src/__tests__/coreInterop.test.ts)
    let msg = hex::decode("656432353531392d636f6e666f726d616e63652d766563746f722d7631").unwrap();
    let pk = hex::decode("2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12").unwrap();
    let valid_sig = hex::decode("68ec4f492d5e8456455098dd6f5380d1f8366f8f81928c80d2b8ab5a0a45dda135283f6112dcd1b3505ecd5deb7862f0a870f5e4515d22adae7abb78aa0c810c").unwrap();
    let small_a_pk = hex::decode("0100000000000000000000000000000000000000000000000000000000000000").unwrap();
    let small_a_sig = hex::decode("01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000").unwrap();
    let small_r_sig = hex::decode("0100000000000000000000000000000000000000000000000000000000000000c77d3904ee8ef4891fd15ae29c30aa2d16aab57f05b6469c88b40b5d068eae0c").unwrap();
    let torsion_r_sig = hex::decode("d63c01223147541df4e170763e9e2788a8bf5971f52a93c5829dbe6f5ff6bba94f0197ba7711adb55734e20295af5d052ab6b0e24d850a47b5ee47ed27469d08").unwrap();
    let non_canon_pk = hex::decode("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f").unwrap();
    let non_canon_s_sig = hex::decode("68ec4f492d5e8456455098dd6f5380d1f8366f8f81928c80d2b8ab5a0a45dda122fc34be2c3fe40b27fbc400ca724105a970f5e4515d22adae7abb78aa0c811c").unwrap();

    assert!(ed25519_verify(&pk, &msg, &valid_sig));
    assert!(!ed25519_verify(&small_a_pk, &msg, &small_a_sig));
    assert!(!ed25519_verify(&pk, &msg, &small_r_sig));
    assert!(!ed25519_verify(&pk, &msg, &torsion_r_sig));
    assert!(!ed25519_verify(&non_canon_pk, &msg, &valid_sig));
    assert!(!ed25519_verify(&pk, &msg, &non_canon_s_sig));
    assert!(!ed25519_verify(&pk[..31], &msg, &valid_sig));
    assert!(!ed25519_verify(&pk, &msg, &valid_sig[..63]));

    // P1-01: Unified serialized-record boundary policy
    let salt16 = STANDARD.encode([0x11u8; 16]);
    let hash32 = STANDARD.encode([0x22u8; 32]);
    let float_int = format!(
        r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":310000.0,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#
    );
    assert!(matches!(
        inspect_wipe_verifier(Some(&float_int)),
        WipeVerifierInspection::Valid { .. }
    ));
    let unpadded = format!(
        r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"{}","hashB64":"{hash32}"}}"#,
        salt16.trim_end_matches('=')
    );
    assert!(matches!(
        inspect_wipe_verifier(Some(&unpadded)),
        WipeVerifierInspection::Corrupted { .. }
    ));
    let newline_b64 = format!(
        r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"{}\\n{}","hashB64":"{hash32}"}}"#,
        &salt16[..8],
        &salt16[8..]
    );
    assert!(matches!(
        inspect_wipe_verifier(Some(&newline_b64)),
        WipeVerifierInspection::Corrupted { .. }
    ));
    let multibyte = format!(
        r#"{{"v":1,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"{salt16}","hashB64":"{hash32}","pad":"{}"}}"#,
        "密".repeat(1500)
    );
    assert!(matches!(
        inspect_wipe_verifier(Some(&multibyte)),
        WipeVerifierInspection::Corrupted { .. }
    ));

    // P2-01: Tight 160-byte per-block envelope limit rejected
    let tight = NetworkBlockLimits {
        max_blocks: 8,
        max_block_bytes: 160,
        max_body_bytes: None,
    };
    assert!(split_message_for_network(&[0x55u8; 64], tight, Some(64), Some("TIGHT001")).is_err());
    assert!(split_message_for_network(&[0x55u8; 128], tight, Some(64), Some("TIGHT001")).is_err());

    // P2-02: HKDF output length boundaries (0, 1, 8160, 8161)
    assert!(derive_key(b"ikm", b"", "info", 0).is_err());
    assert_eq!(derive_key(b"ikm", b"", "info", 1).unwrap().len(), 1);
    assert_eq!(
        derive_key(b"ikm", b"", "info", HKDF_MAX_OUTPUT_LEN)
            .unwrap()
            .len(),
        HKDF_MAX_OUTPUT_LEN
    );
    assert!(derive_key(b"ikm", b"", "info", HKDF_MAX_OUTPUT_LEN + 1).is_err());

    // P2-03: Leading UTF-8 BOM preserved verbatim & invalid UTF-8 rejected
    let dek = derive_local_dek(&[0x77u8; 32], &[0x88u8; 4032]).unwrap();
    let bom_plain = "\u{FEFF}hello 密鸽";
    let bom_ct = encrypt_local_string(dek.as_slice(), bom_plain, "bom:test").unwrap();
    assert_eq!(
        decrypt_local_string(Some(dek.as_slice()), &bom_ct, "bom:test", false).unwrap(),
        bom_plain
    );
    let nonce = [0x33u8; 24];
    let bad_ct = aead_encrypt(
        dek.as_slice(),
        &nonce,
        &[0xff, 0xfe, 0xfd],
        Some(b"pigeon-local-str-v1:bom:bad"),
    )
    .unwrap();
    let mut packed = Vec::with_capacity(24 + bad_ct.len());
    packed.extend_from_slice(&nonce);
    packed.extend_from_slice(&bad_ct);
    let bad_stored = format!("{LOCAL_ENC_PREFIX}{}", STANDARD.encode(&packed));
    assert!(decrypt_local_string(Some(dek.as_slice()), &bad_stored, "bom:bad", false).is_err());

    // NEW-P1-01 & NEW-P2-02: Unified PF1 vs Legacy classification & byte-based line limits
    // (mirrors the exact same matrix in src/__tests__/coreInterop.test.ts)
    let check_container = |raw: &str,
                           exp_mb: Option<&[&str]>,
                           exp_chunks: Option<&[OfflineEncryptedChunk]>| {
        let mem = parse_offline_cipher_file(raw);
        let mut s_mb = Vec::new();
        let mut s_chunks = Vec::new();
        let st = stream_parse_offline_cipher_file(
            BufReader::with_capacity(4099, raw.as_bytes()),
            |mb| {
                s_mb = mb;
                Ok(())
            },
            |c| {
                s_chunks.push(c);
                Ok(())
            },
        );
        match (exp_mb, exp_chunks) {
            (Some(mb), Some(ch)) => {
                let env = mem.expect("Rust in-memory should accept");
                let cnt = st.expect("Rust streaming should accept");
                let exp_mb_vec: Vec<String> = mb.iter().map(|s| (*s).to_string()).collect();
                assert_eq!(env.manifest_blocks, exp_mb_vec);
                assert_eq!(s_mb, exp_mb_vec);
                assert_eq!(env.chunks, ch);
                assert_eq!(s_chunks, ch);
                assert_eq!(cnt, ch.len());
            }
            _ => {
                assert!(mem.is_err(), "Rust in-memory should reject");
                assert!(st.is_err(), "Rust streaming should reject");
            }
        }
    };

    let c_file_id = "0123456789abcdef0123456789abcdef";
    let c_key = [0x42u8; 32];
    let c_sha = "a".repeat(64);
    let c_raw = vec![0x5Au8; FILE_CHUNK_SIZE];
    let mut legacy17 = Vec::with_capacity(17);
    for idx in 0..17u32 {
        let enc = encrypt_file_chunk(&c_key, c_file_id, idx, 17, &c_sha, &c_raw).unwrap();
        legacy17.push(OfflineEncryptedChunk {
            idx,
            nonce_b64: enc.nonce_b64,
            ct_b64: enc.ct_b64,
        });
    }
    let legacy15 = legacy17[..15].to_vec();
    let legacy15_json = serde_json::to_string(&legacy15).unwrap();
    let legacy17_json = serde_json::to_string(&legacy17).unwrap();

    // Compact legacy 15 & 17 chunks, normal + late "kind" + extra marker field
    check_container(
        &format!(r#"{{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["L15"],"chunks":{legacy15_json}}}"#),
        Some(&["L15"]),
        Some(&legacy15),
    );
    check_container(
        &format!(r#"{{"manifestBlocks":["L15-LATE"],"chunks":{legacy15_json},"v":1,"kind":"pigeon-offline-file"}}"#),
        Some(&["L15-LATE"]),
        Some(&legacy15),
    );
    check_container(
        &format!(r#"{{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["L17"],"chunks":{legacy17_json}}}"#),
        Some(&["L17"]),
        Some(&legacy17),
    );
    check_container(
        &format!(r#"{{"manifestBlocks":["L17-LATE"],"chunks":{legacy17_json},"v":1,"kind":"pigeon-offline-file"}}"#),
        Some(&["L17-LATE"]),
        Some(&legacy17),
    );
    check_container(
        &format!(r#"{{"note":"\"pigeon-offline-stream\"","kind":"pigeon-offline-file","v":1,"manifestBlocks":["L17-EXTRA"],"chunks":{legacy17_json}}}"#),
        Some(&["L17-EXTRA"]),
        Some(&legacy17),
    );

    // Legacy 32 MiB exact vs 32 MiB + 1
    let one_chunk = [OfflineEncryptedChunk {
        idx: 0,
        nonce_b64: "AA==".into(),
        ct_b64: "BB==".into(),
    }];
    let base32 = r#"{"kind":"pigeon-offline-file","v":1,"manifestBlocks":["L32M"],"chunks":[{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}]"#;
    check_container(
        &format!("{base32}{}}}", " ".repeat(MAX_LEGACY_OFFLINE_JSON_BYTES - base32.len() - 1)),
        Some(&["L32M"]),
        Some(&one_chunk),
    );
    check_container(
        &format!("{base32}{}}}", " ".repeat(MAX_LEGACY_OFFLINE_JSON_BYTES - base32.len())),
        None,
        None,
    );

    // PF1 late "kind" (>4096), Unicode-escaped "kind", and 5000 leading spaces on small AND >32 MiB files
    let big_block = "Z".repeat(7400);
    check_container(
        &format!("{{\"manifestBlocks\":[\"{big_block}\"],\"v\":1,\"kind\":\"pigeon-offline-stream\"}}\n{{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}}\n"),
        Some(&[big_block.as_str()]),
        Some(&one_chunk),
    );
    check_container(
        "{\"kind\":\"\\u0070igeon-offline-stream\",\"v\":1,\"manifestBlocks\":[\"ESC\"]}\n{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}\n",
        Some(&["ESC"]),
        Some(&one_chunk),
    );
    check_container(
        &format!("{}{{\"kind\":\"pigeon-offline-stream\",\"v\":1,\"manifestBlocks\":[\"SP-S\"]}}\n{{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}}\n", " ".repeat(5000)),
        Some(&["SP-S"]),
        Some(&one_chunk),
    );

    let mut chunks129 = Vec::with_capacity(129);
    let mut body129 = String::with_capacity(34 * 1024 * 1024);
    for idx in 0..129u32 {
        let c = OfflineEncryptedChunk {
            idx,
            nonce_b64: legacy17[0].nonce_b64.clone(),
            ct_b64: legacy17[0].ct_b64.clone(),
        };
        body129.push_str(&format_offline_stream_chunk(&c).unwrap());
        chunks129.push(c);
    }
    assert!(body129.len() > MAX_LEGACY_OFFLINE_JSON_BYTES);
    check_container(
        &format!("{{\"manifestBlocks\":[\"{big_block}\"],\"v\":1,\"kind\":\"pigeon-offline-stream\"}}\n{body129}"),
        Some(&[big_block.as_str()]),
        Some(&chunks129),
    );
    check_container(
        &format!("{}{{\"kind\":\"pigeon-offline-stream\",\"v\":1,\"manifestBlocks\":[\"SP-L\"]}}\n{body129}", " ".repeat(5000)),
        Some(&["SP-L"]),
        Some(&chunks129),
    );

    // Exact M = 4,194,304 vs M+1 on header, middle, and final lines (LF, CRLF, EOF, trailing space)
    let m = MAX_OFFLINE_STREAM_LINE_BYTES;
    let mk_hdr = |n: usize| {
        let p = r#"{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["B1"]"#;
        format!("{p}{}}}", " ".repeat(n - p.len() - 1))
    };
    let mk_chk = |idx: u32, n: usize| {
        let p = format!(r#"{{"idx":{idx},"nonceB64":"AA==","ctB64":"BB==""#);
        format!("{p}{}}}", " ".repeat(n - p.len() - 1))
    };
    let hdr_s = r#"{"kind":"pigeon-offline-stream","v":1,"manifestBlocks":["B1"]}"#;
    let c0_s = r#"{"idx":0,"nonceB64":"AA==","ctB64":"BB=="}"#;
    let c1_s = r#"{"idx":1,"nonceB64":"AA==","ctB64":"BB=="}"#;
    let two_chunks = [
        OfflineEncryptedChunk { idx: 0, nonce_b64: "AA==".into(), ct_b64: "BB==".into() },
        OfflineEncryptedChunk { idx: 1, nonce_b64: "AA==".into(), ct_b64: "BB==".into() },
    ];
    for eol in ["\n", "\r\n"] {
        check_container(&format!("{}{eol}{c0_s}{eol}", mk_hdr(m)), Some(&["B1"]), Some(&one_chunk));
        check_container(&format!("{}{eol}{c0_s}{eol}", mk_hdr(m + 1)), None, None);
        check_container(&format!("{hdr_s}{eol}{}{eol}{c1_s}{eol}", mk_chk(0, m)), Some(&["B1"]), Some(&two_chunks));
        check_container(&format!("{hdr_s}{eol}{}{eol}{c1_s}{eol}", mk_chk(0, m + 1)), None, None);
        check_container(&format!("{hdr_s}{eol}{c0_s}{eol}{}{eol}", mk_chk(1, m)), Some(&["B1"]), Some(&two_chunks));
        check_container(&format!("{hdr_s}{eol}{c0_s}{eol}{}{eol}", mk_chk(1, m + 1)), None, None);
        check_container(&format!("{hdr_s}{eol}{c0_s}{eol}{} {eol}", mk_chk(1, m)), None, None);
    }
    check_container(&format!("{hdr_s}\n{c0_s}\n{}", mk_chk(1, m)), Some(&["B1"]), Some(&two_chunks));
    check_container(&format!("{hdr_s}\n{c0_s}\n{}", mk_chk(1, m + 1)), None, None);
    check_container(&format!("{hdr_s}\n{c0_s}\n{} ", mk_chk(1, m)), None, None);
    check_container(&format!("{hdr_s}\n{c0_s}\n{}\r", mk_chk(1, m)), None, None);

    // R3-P2-02: Unified integral JSON spellings ("v":1.0, "v":1e0, "idx":0.0 vs fractional/negative)
    //           and single file-initial UTF-8 BOM policy (without altering raw byte limits)
    // Integral positive variants (PF1 & Legacy)
    for pf1_ok in [
        "{\"kind\":\"pigeon-offline-stream\",\"v\":1.0,\"manifestBlocks\":[\"B1\"]}\n{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}\n",
        "{\"kind\":\"pigeon-offline-stream\",\"v\":1e0,\"manifestBlocks\":[\"B1\"]}\n{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}\n",
        "{\"kind\":\"pigeon-offline-stream\",\"v\":1,\"manifestBlocks\":[\"B1\"]}\n{\"idx\":0.0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}\n",
    ] {
        check_container(pf1_ok, Some(&["B1"]), Some(&one_chunk));
    }
    for legacy_ok in [
        "{\"kind\":\"pigeon-offline-file\",\"v\":1.0,\"manifestBlocks\":[\"B1\"],\"chunks\":[{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}]}",
        "{\"kind\":\"pigeon-offline-file\",\"v\":1e0,\"manifestBlocks\":[\"B1\"],\"chunks\":[{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}]}",
        "{\"kind\":\"pigeon-offline-file\",\"v\":1,\"manifestBlocks\":[\"B1\"],\"chunks\":[{\"idx\":0.0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}]}",
    ] {
        check_container(legacy_ok, Some(&["B1"]), Some(&one_chunk));
    }

    // Fractional & negative numeric variants rejected (PF1 & Legacy)
    for bad_num in [
        "{\"kind\":\"pigeon-offline-stream\",\"v\":1.5,\"manifestBlocks\":[\"B1\"]}\n{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}\n",
        "{\"kind\":\"pigeon-offline-stream\",\"v\":1,\"manifestBlocks\":[\"B1\"]}\n{\"idx\":0.5,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}\n",
        "{\"kind\":\"pigeon-offline-stream\",\"v\":1,\"manifestBlocks\":[\"B1\"]}\n{\"idx\":-1,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}\n",
        "{\"kind\":\"pigeon-offline-file\",\"v\":1.5,\"manifestBlocks\":[\"B1\"],\"chunks\":[{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}]}",
        "{\"kind\":\"pigeon-offline-file\",\"v\":1,\"manifestBlocks\":[\"B1\"],\"chunks\":[{\"idx\":0.5,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}]}",
        "{\"kind\":\"pigeon-offline-file\",\"v\":1,\"manifestBlocks\":[\"B1\"],\"chunks\":[{\"idx\":-1,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}]}",
    ] {
        check_container(bad_num, None, None);
    }

    // Single file-initial UTF-8 BOM tolerated on both PF1 and legacy, counting its 3 bytes toward caps
    check_container(&format!("\u{FEFF}{hdr_s}\n{c0_s}\n"), Some(&["B1"]), Some(&one_chunk));
    check_container(
        "\u{FEFF}{\"kind\":\"pigeon-offline-file\",\"v\":1,\"manifestBlocks\":[\"B1\"],\"chunks\":[{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}]}",
        Some(&["B1"]),
        Some(&one_chunk),
    );
    // Single BOM + header hitting exact 4 MiB (3 + (M - 3) = M -> accept) vs M + 1 (reject)
    check_container(&format!("\u{FEFF}{}\n{c0_s}\n", mk_hdr(m - 3)), Some(&["B1"]), Some(&one_chunk));
    check_container(&format!("\u{FEFF}{}\n{c0_s}\n", mk_hdr(m - 2)), None, None);
    // Single BOM + legacy hitting exact 32 MiB (3 + (32M - 3) = 32M -> accept) vs 32M + 1 (reject)
    check_container(
        &format!("\u{FEFF}{base32}{}}}", " ".repeat(MAX_LEGACY_OFFLINE_JSON_BYTES - base32.len() - 4)),
        Some(&["L32M"]),
        Some(&one_chunk),
    );
    check_container(
        &format!("\u{FEFF}{base32}{}}}", " ".repeat(MAX_LEGACY_OFFLINE_JSON_BYTES - base32.len() - 3)),
        None,
        None,
    );
    // Double leading BOM, mid-file chunk BOM, and BOM after leading space/blank line all rejected
    for bad_bom in [
        format!("\u{FEFF}\u{FEFF}{hdr_s}\n{c0_s}\n"),
        "\u{FEFF}\u{FEFF}{\"kind\":\"pigeon-offline-file\",\"v\":1,\"manifestBlocks\":[\"B1\"],\"chunks\":[{\"idx\":0,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}]}".to_string(),
        format!("{hdr_s}\n\u{FEFF}{c0_s}\n"),
        format!(" \u{FEFF}{hdr_s}\n{c0_s}\n"),
        format!("\n\u{FEFF}{hdr_s}\n{c0_s}\n"),
    ] {
        check_container(&bad_bom, None, None);
    }

    // R4-P2-01: Binary64 adjacent-fraction parity (serde_json `float_roundtrip` vs JS JSON.parse)
    // Reject 0.9999999999999999 (1 - EPSILON/2), 0.9999999999999998, 1.0000000000000002;
    // accept exact 1.0000000000000000 on both PF1 & legacy ("v" and "idx") and kdf ("v").
    for adj_bad in ["0.9999999999999999", "0.9999999999999998", "1.0000000000000002"] {
        check_container(
            &format!("{{\"kind\":\"pigeon-offline-stream\",\"v\":{adj_bad},\"manifestBlocks\":[\"B1\"]}}\n{c0_s}\n"),
            None,
            None,
        );
        check_container(
            &format!("{hdr_s}\n{c0_s}\n{{\"idx\":{adj_bad},\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}}\n"),
            None,
            None,
        );
        check_container(
            &format!("{{\"kind\":\"pigeon-offline-file\",\"v\":{adj_bad},\"manifestBlocks\":[\"B1\"],\"chunks\":[{c0_s}]}}"),
            None,
            None,
        );
        check_container(
            &format!("{{\"kind\":\"pigeon-offline-file\",\"v\":1,\"manifestBlocks\":[\"B1\"],\"chunks\":[{c0_s},{{\"idx\":{adj_bad},\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}}]}}"),
            None,
            None,
        );
        let kdf_bad = format!(
            r#"{{"v":{adj_bad},"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#
        );
        assert!(matches!(
            inspect_wipe_verifier(Some(&kdf_bad)),
            WipeVerifierInspection::Corrupted { .. }
        ));
    }
    check_container(
        &format!("{{\"kind\":\"pigeon-offline-stream\",\"v\":1.0000000000000000,\"manifestBlocks\":[\"B1\"]}}\n{c0_s}\n"),
        Some(&["B1"]),
        Some(&one_chunk),
    );
    check_container(
        &format!("{hdr_s}\n{c0_s}\n{{\"idx\":1.0000000000000000,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}}\n"),
        Some(&["B1"]),
        Some(&two_chunks),
    );
    check_container(
        &format!("{{\"kind\":\"pigeon-offline-file\",\"v\":1.0000000000000000,\"manifestBlocks\":[\"B1\"],\"chunks\":[{c0_s}]}}"),
        Some(&["B1"]),
        Some(&one_chunk),
    );
    check_container(
        &format!("{{\"kind\":\"pigeon-offline-file\",\"v\":1,\"manifestBlocks\":[\"B1\"],\"chunks\":[{c0_s},{{\"idx\":1.0000000000000000,\"nonceB64\":\"AA==\",\"ctB64\":\"BB==\"}}]}}"),
        Some(&["B1"]),
        Some(&two_chunks),
    );
    let kdf_exact_one = format!(
        r#"{{"v":1.0000000000000000,"alg":"PBKDF2-SHA256","iters":12000,"saltB64":"{salt16}","hashB64":"{hash32}"}}"#
    );
    assert!(matches!(
        inspect_wipe_verifier(Some(&kdf_exact_one)),
        WipeVerifierInspection::Valid { .. }
    ));
}
