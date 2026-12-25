//! Deterministic stable-Rust adversarial fuzz smoke suite mirroring all 5 `pigeon-core/fuzz/`
//! LibFuzzer targets so every CI and MSRV 1.85 run verifies panic-freedom on hostile inputs.

use pigeon_core::bundle::{
    bundle_canonical_hash_value, create_keyring, inspect_key_material_structural,
    unprotect_keyring_detailed, verify_bundle_self_sig_value,
};
use pigeon_core::canonical_json::canonical_json_value;
use pigeon_core::envelope::{
    parse_blocks, reassemble_blocks, split_message_for_network, NetworkBlockLimits,
};
use pigeon_core::file_v1::{decrypt_file_chunk_raw, stream_parse_offline_cipher_file};
use pigeon_core::kdf::inspect_wipe_verifier;
use pigeon_core::local_crypto::{
    decrypt_local_attachment_bytes, decrypt_local_string, StreamDecryptOptions,
};
use pigeon_core::pgp::{
    binary_private_key_to_armored, binary_public_key_to_armored, decode_pgp_context,
    decode_strict_b64_bounded, inspect_public_key, peek_signer_key_id,
};
use pigeon_core::seal::{open_seal_v2, parse_seal, OpenSealOptions};
use std::io::Cursor;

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

fn adversarial_seeds() -> Vec<Vec<u8>> {
    vec![
        vec![],
        vec![0u8],
        vec![0xffu8; 64],
        b"{}".to_vec(),
        b"[]".to_vec(),
        b"null".to_vec(),
        b"{\"v\":2,\"fmt\":\"pigeon-seal-v2\"}".to_vec(),
        b"{\"kind\":\"pigeon-offline-file\",\"v\":1,\"manifestBlocks\":[],\"chunks\":[]}".to_vec(),
        b"PF1\n{\"kind\":\"pigeon-offline-file-header\",\"v\":1,\"manifestBlocks\":[\"bad\"]}\n".to_vec(),
        b"PGA2\x00\x00\x00\x01\xff\xff\xff\xff".to_vec(),
        b"PGA1\x00\x00\x00\x00".to_vec(),
        b"PIGEON_CTX_V1\nfrom=abc\nroom=r1\nmsg=m1\n\nbody".to_vec(),
        b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----".to_vec(),
        b"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n\x00\n-----END PGP PRIVATE KEY BLOCK-----".to_vec(),
        b"--- PIGEON BLOCK 1/2 ID=ABCD1234 CRC=00000000 ---\nAAAA\n--- END PIGEON BLOCK ---".to_vec(),
        b"{\"kdf\":\"argon2id\",\"mKiB\":999999999,\"t\":9999,\"p\":99,\"salt\":\"AA==\",\"hash\":\"AA==\"}".to_vec(),
        vec![0x80, 0x00, 0x00], // Reserved OpenPGP Tag-0 old format
        vec![0xc0, 0x00],       // Reserved OpenPGP Tag-0 new format
        vec![0x99, 0x00, 0x01, 0x04],
        vec![0x95, 0x00, 0x01, 0x04],
    ]
}

fn build_corpus(seed: u64, count: usize) -> Vec<Vec<u8>> {
    let mut rng = XorShift64(seed);
    let mut items = adversarial_seeds();
    let seed_len = items.len();
    for i in 0..count {
        if i % 3 == 0 {
            let mut mutated = items[i % seed_len].clone();
            if mutated.is_empty() {
                mutated.push((rng.next_u64() & 0xff) as u8);
            } else {
                let idx = (rng.next_u64() as usize) % mutated.len();
                mutated[idx] ^= ((rng.next_u64() & 0xff) as u8).max(1);
                if (rng.next_u64() & 1) == 0 && mutated.len() > 1 {
                    mutated.truncate((rng.next_u64() as usize) % mutated.len());
                } else {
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
    let corpus = build_corpus(0x5049_4745_4f4e_3236, 400);
    let dummy_key = [0x42u8; 32];
    let dummy_sha = "a".repeat(64);
    let kr = create_keyring(1_700_000_000_000).expect("create test keyring");
    let fpr = "a".repeat(40);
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

    for data in &corpus {
        let text = String::from_utf8_lossy(data);

        // 1. Envelope parser & network splitter
        let parsed = parse_blocks(&text);
        if !parsed.blocks.is_empty() {
            let _ = reassemble_blocks(&parsed.blocks);
        }
        let _ = split_message_for_network(data, net_limits, Some(1200), None);

        // 2. PigeonFile v1 & PGA2 local crypto
        let _ = stream_parse_offline_cipher_file(Cursor::new(data.as_slice()), |_| Ok(()), |_| Ok(()));
        if data.len() >= 24 {
            let _ = decrypt_file_chunk_raw(
                &dummy_key,
                "smoke_file",
                0,
                1,
                &dummy_sha,
                &data[..24],
                &data[24..],
            );
        }
        let _ = decrypt_local_string(Some(&dummy_key), &text, "smoke-scope", false);
        let _ = decrypt_local_attachment_bytes("smoke-storage", Some(&dummy_key), data, &stream_opts);

        // 3. PigeonSeal v2 wire parser + decrypt
        if let Ok(seal) = parse_seal(data) {
            let _ = open_seal_v2(&seal, &fpr, &kr, &kr.ed_pk, &kr.mldsa_pk, &seal_opts);
        }

        // 4. BundleV2, canonical JSON, keyring wrapper & KDF verifier inspection
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(data) {
            let _ = canonical_json_value(&val);
            let _ = bundle_canonical_hash_value(&val);
            let _ = verify_bundle_self_sig_value(&val);
        }
        let _ = inspect_key_material_structural(Some(&text));
        let _ = inspect_wipe_verifier(Some(&text));
        let _ = unprotect_keyring_detailed(&text, "smoke-pass");

        // 5. OpenPGP packet walkers, armor inspection, strict base64 & context decode
        let _ = binary_public_key_to_armored(data);
        let _ = binary_private_key_to_armored(data);
        let _ = peek_signer_key_id(data);
        let _ = inspect_public_key(&text);
        let _ = decode_pgp_context(&text);
        let _ = decode_strict_b64_bounded(&text, "smoke", 64 * 1024);
    }
}
