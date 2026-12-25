#![no_main]

use libfuzzer_sys::fuzz_target;
use pigeon_core::bundle::{create_keyring, PqKeyring};
use pigeon_core::seal::{open_seal_v2, parse_seal, OpenSealOptions};
use std::sync::OnceLock;

static TEST_KEYRING: OnceLock<PqKeyring> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    let Ok(seal) = parse_seal(data) else {
        return;
    };
    let kr = TEST_KEYRING.get_or_init(|| {
        create_keyring(1_700_000_000_000).expect("keyring generation")
    });
    let opts = OpenSealOptions {
        now_ms: 1_700_000_001_000,
        expected_from: None,
        expected_room_id: None,
        expected_msg_id: None,
        current_sender_bundle_gen: None,
        require_recipients: false,
    };
    let _ = open_seal_v2(
        &seal,
        &"a".repeat(40),
        kr,
        &kr.ed_pk,
        &kr.mldsa_pk,
        &opts,
    );
});
