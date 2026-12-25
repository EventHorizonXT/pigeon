#![no_main]

use libfuzzer_sys::fuzz_target;
use pigeon_core::bundle::{
    bundle_canonical_hash_value, inspect_key_material_structural, unprotect_keyring_detailed,
    verify_bundle_self_sig_value,
};
use pigeon_core::canonical_json::canonical_json_value;
use pigeon_core::kdf::inspect_wipe_verifier;

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = canonical_json_value(&val);
        let _ = bundle_canonical_hash_value(&val);
        let _ = verify_bundle_self_sig_value(&val);
    }
    let text = String::from_utf8_lossy(data);
    let _ = inspect_key_material_structural(Some(&text));
    let _ = inspect_wipe_verifier(Some(&text));
    let _ = unprotect_keyring_detailed(&text, "fuzz-passphrase");
});
