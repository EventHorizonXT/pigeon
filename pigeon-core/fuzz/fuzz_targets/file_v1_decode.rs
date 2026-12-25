#![no_main]

use libfuzzer_sys::fuzz_target;
use pigeon_core::file_v1::{decrypt_file_chunk_raw, stream_parse_offline_cipher_file};
use pigeon_core::local_crypto::{
    decrypt_local_attachment_bytes, decrypt_local_string, StreamDecryptOptions,
};
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    let _ = stream_parse_offline_cipher_file(Cursor::new(data), |_| Ok(()), |_| Ok(()));

    let dummy_key = [0x42u8; 32];
    if data.len() >= 24 {
        let _ = decrypt_file_chunk_raw(
            &dummy_key,
            "fuzz_file_id",
            0,
            1,
            &"a".repeat(64),
            &data[..24],
            &data[24..],
        );
    }

    let as_str = String::from_utf8_lossy(data);
    let _ = decrypt_local_string(Some(&dummy_key), &as_str, "fuzz-scope", false);

    let opts = StreamDecryptOptions {
        format: None,
        require_encrypted: true,
        expected_plain_size: None,
        expected_sha256: None,
        expected_total_chunks: None,
    };
    let _ = decrypt_local_attachment_bytes("fuzz-storage-id", Some(&dummy_key), data, &opts);
});
