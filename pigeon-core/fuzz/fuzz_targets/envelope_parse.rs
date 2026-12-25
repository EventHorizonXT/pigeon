#![no_main]

use libfuzzer_sys::fuzz_target;
use pigeon_core::envelope::{
    parse_blocks, reassemble_blocks, split_message_for_network, NetworkBlockLimits,
};

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    let text = String::from_utf8_lossy(data);
    let parsed = parse_blocks(&text);
    if !parsed.blocks.is_empty() {
        let _ = reassemble_blocks(&parsed.blocks);
    }
    if data.len() <= 64 * 1024 {
        let limits = NetworkBlockLimits {
            max_blocks: 128,
            max_block_bytes: 8192,
            max_body_bytes: None,
        };
        let _ = split_message_for_network(data, limits, Some(1200), Some("FUZZID01"));
    }
});
