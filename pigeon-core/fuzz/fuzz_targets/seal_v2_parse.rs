#![no_main]

use libfuzzer_sys::fuzz_target;
use pigeon_core::bundle::{KemEpoch, PqKeyring};
use pigeon_core::pgp::encode_b64;
use pigeon_core::pq::{
    dsa_keygen_from_seed, ed25519_keygen_from_seed, kem_keygen_from_seed, x25519_keygen_from_seed,
};
use pigeon_core::seal::{
    extract_sender_bundle, is_seal_v2, open_seal_v2, parse_seal, OpenSealOptions,
};
use std::sync::OnceLock;

static TEST_KEYRING: OnceLock<PqKeyring> = OnceLock::new();

fn deterministic_keyring() -> PqKeyring {
    let ed = ed25519_keygen_from_seed(&[0x11u8; 32]).expect("ed25519");
    let dsa = dsa_keygen_from_seed(&[0x22u8; 32]).expect("dsa");
    let kem1 = kem_keygen_from_seed(&[0x33u8; 64]).expect("kem1");
    let x1 = x25519_keygen_from_seed(&[0x44u8; 32]).expect("x1");
    let kem2 = kem_keygen_from_seed(&[0x55u8; 64]).expect("kem2");
    let x2 = x25519_keygen_from_seed(&[0x66u8; 32]).expect("x2");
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

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    let _ = is_seal_v2(data);
    let Ok(seal) = parse_seal(data) else {
        return;
    };
    let _ = extract_sender_bundle(&seal);
    let kr = TEST_KEYRING.get_or_init(deterministic_keyring);
    let my_fpr = "a".repeat(40);
    let relaxed_opts = OpenSealOptions {
        now_ms: 1_700_000_001_000,
        expected_from: None,
        expected_room_id: None,
        expected_msg_id: None,
        current_sender_bundle_gen: None,
        require_recipients: false,
    };
    let _ = open_seal_v2(&seal, &my_fpr, kr, &kr.ed_pk, &kr.mldsa_pk, &relaxed_opts);
    let strict_opts = OpenSealOptions {
        now_ms: 1_700_000_001_000,
        expected_from: Some(my_fpr.as_str()),
        expected_room_id: Some("fuzz-room"),
        expected_msg_id: Some("FUZZ0001"),
        current_sender_bundle_gen: Some(1),
        require_recipients: true,
    };
    let _ = open_seal_v2(&seal, &my_fpr, kr, &kr.ed_pk, &kr.mldsa_pk, &strict_opts);
});
