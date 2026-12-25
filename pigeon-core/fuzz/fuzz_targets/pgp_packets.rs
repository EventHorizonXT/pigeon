#![no_main]

use libfuzzer_sys::fuzz_target;
use pigeon_core::pgp::{
    binary_private_key_to_armored, binary_public_key_to_armored, decode_pgp_context,
    decode_strict_b64_bounded, decrypt_from_with_key, decrypt_private_key_local, import_identity,
    inspect_public_key, peek_signer_key_id, validate_public_key_active_at, verify_detached_b64,
    verify_detached_bytes_at, PgpUnlockOutcome, UnlockedSecretKey,
};
use std::sync::OnceLock;

/// Static deterministic Curve25519 OpenPGP test fixture created at 2023-11-14T19:26:40Z (1_699_990_000)
/// for `fuzz@example.invalid` so every LibFuzzer crash reproducer and corpus entry is 100% replayable.
const STATIC_FUZZ_PGP_PUB: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n\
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

const STATIC_FUZZ_PGP_PRIV: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n\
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

static TEST_PGP_SK: OnceLock<UnlockedSecretKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    if data.len() > 128 * 1024 {
        return;
    }
    let unlocked_sk = TEST_PGP_SK.get_or_init(|| {
        let PgpUnlockOutcome::Ok { value: sk } = decrypt_private_key_local(STATIC_FUZZ_PGP_PRIV, "")
        else {
            panic!("unlock static fuzz identity");
        };
        sk
    });

    let _ = binary_public_key_to_armored(data);
    let _ = binary_private_key_to_armored(data);
    let _ = peek_signer_key_id(data);
    let _ = decrypt_from_with_key(data, unlocked_sk, Some(STATIC_FUZZ_PGP_PUB));
    let _ = verify_detached_bytes_at(
        b"fuzz-payload",
        data,
        STATIC_FUZZ_PGP_PUB,
        Some(1_700_000_000),
    );

    let text = String::from_utf8_lossy(data);
    let _ = inspect_public_key(&text);
    let _ = validate_public_key_active_at(&text, 1_700_000_000);
    let _ = verify_detached_b64(b"fuzz-payload", &text, STATIC_FUZZ_PGP_PUB);
    // Empty passphrase exercises private-key armor, packet structure, and S2K bounds without slow S2K runs.
    let _ = decrypt_private_key_local(&text, "");
    let _ = import_identity(&text, "");
    let _ = decode_pgp_context(&text);
    let _ = decode_strict_b64_bounded(&text, "fuzz", 64 * 1024);
});
