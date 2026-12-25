# `pigeon-core` Fuzzing Targets (`cargo-fuzz`)

Dedicated LibFuzzer targets for core untrusted wire-parsing and verification boundaries in `pigeon-core` (`#![forbid(unsafe_code)]`).

## Targets

| Target | Untrusted Boundary Covered |
| :--- | :--- |
| `envelope_parse` | `envelope::parse_blocks`, `envelope::reassemble_blocks`, `envelope::split_message_for_network` |
| `file_v1_decode` | `file_v1::stream_parse_offline_cipher_file`, `file_v1::decrypt_file_chunk_raw`, `local_crypto::decrypt_local_string`, `local_crypto::decrypt_local_attachment_bytes` |
| `seal_v2_parse` | `seal::parse_seal`, `seal::open_seal_v2` (deterministic keyring with active + retiring KEM epoch) |
| `bundle_v2_verify` | `canonical_json::canonical_json_value`, `bundle::bundle_canonical_hash_value`, `bundle::verify_bundle_self_sig_value`, `bundle::verify_chain`, `bundle::find_active_revocation`, `bundle::inspect_key_material_structural`, `bundle::unprotect_keyring_detailed` (structural/KDF-bound mode), `kdf::inspect_wipe_verifier` |
| `pgp_packets` | `pgp::binary_public_key_to_armored`, `pgp::binary_private_key_to_armored`, `pgp::inspect_public_key`, `pgp::validate_public_key_active_at`, `pgp::decrypt_from_with_key`, `pgp::verify_detached_bytes_at`, `pgp::decode_pgp_context`, `pgp::decode_strict_b64_bounded`, `pgp::peek_signer_key_id` |

## Running Locally

Requires Rust nightly and `cargo-fuzz`:

```bash
cargo install cargo-fuzz
cd pigeon-core
cargo +nightly fuzz run envelope_parse -- -max_total_time=60
cargo +nightly fuzz run file_v1_decode -- -max_total_time=60
cargo +nightly fuzz run seal_v2_parse -- -max_total_time=60
cargo +nightly fuzz run bundle_v2_verify -- -max_total_time=60
cargo +nightly fuzz run pgp_packets -- -max_total_time=60
```

Stable-Rust CI also runs a fixed-seed mutation smoke suite over all five parser boundaries via `cargo test --locked --test fuzz_smoke`, combining static byte-exact fixtures and freshly generated real-wire seeds (with assertions confirming core parser and verification paths are reached).
