#![no_main]

use libfuzzer_sys::fuzz_target;
use pigeon_core::pgp::{
    binary_private_key_to_armored, binary_public_key_to_armored, decode_pgp_context,
    decode_strict_b64_bounded, inspect_public_key, peek_signer_key_id,
};

fuzz_target!(|data: &[u8]| {
    if data.len() > 128 * 1024 {
        return;
    }
    let _ = binary_public_key_to_armored(data);
    let _ = binary_private_key_to_armored(data);
    let _ = peek_signer_key_id(data);

    let text = String::from_utf8_lossy(data);
    let _ = inspect_public_key(&text);
    let _ = decode_pgp_context(&text);
    let _ = decode_strict_b64_bounded(&text, "fuzz", 64 * 1024);
});
