#![no_main]

use libfuzzer_sys::fuzz_target;
use pigeon_core::bundle::{
    bundle_canonical_hash_value, find_active_revocation, inspect_key_material_structural,
    pq_identity_anchor, unprotect_keyring_detailed, verify_bundle_self_sig_value, verify_chain,
    Cert, ChainLookupKey, FindRevocationOptions, Revocation, VerifyChainOptions,
};
use pigeon_core::canonical_json::canonical_json_value;
use pigeon_core::kdf::inspect_wipe_verifier;
use pigeon_core::pgp::encode_b64;
use pigeon_core::pq::{dsa_keygen_from_seed, ed25519_keygen_from_seed};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const ROOT_FPR: &str = "1111111111111111111111111111111111111111";
const ADMIN_FPR: &str = "2222222222222222222222222222222222222222";
const MEMBER_FPR: &str = "3333333333333333333333333333333333333333";

static LOOKUP_KEYS: OnceLock<HashMap<String, ChainLookupKey>> = OnceLock::new();

fn build_lookup_keys() -> HashMap<String, ChainLookupKey> {
    let mut map = HashMap::new();
    for (fpr, seed_ed, seed_dsa) in [
        (ROOT_FPR, 0x11u8, 0x12u8),
        (ADMIN_FPR, 0x21u8, 0x22u8),
        (MEMBER_FPR, 0x31u8, 0x32u8),
    ] {
        let ed = ed25519_keygen_from_seed(&[seed_ed; 32]).expect("ed");
        let dsa = dsa_keygen_from_seed(&[seed_dsa; 32]).expect("dsa");
        let anchor = pq_identity_anchor(&encode_b64(&ed.public_key), &encode_b64(&dsa.public_key));
        map.insert(
            fpr.to_string(),
            ChainLookupKey {
                ed_pk: ed.public_key.to_vec(),
                pq_pk: dsa.public_key,
                pq_anchor: Some(anchor),
                pq_fpr: None,
            },
        );
    }
    map
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    let keys = LOOKUP_KEYS.get_or_init(build_lookup_keys);
    let lookup = |fpr: &str| keys.get(fpr).cloned();
    let trusted_roots: HashSet<String> = [ROOT_FPR.to_string()].into_iter().collect();
    let chain_opts = VerifyChainOptions {
        trusted_roots: Some(&trusted_roots),
    };

    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = canonical_json_value(&val);
        let _ = bundle_canonical_hash_value(&val);
        let _ = verify_bundle_self_sig_value(&val);
        if let Ok(certs) = serde_json::from_value::<Vec<Cert>>(val.clone()) {
            let _ = verify_chain(&certs, MEMBER_FPR, lookup, 1_700_000_001_000, Some(&chain_opts));
            let _ = verify_chain(&certs, ADMIN_FPR, lookup, 1_700_000_001_000, None);
            let _ = verify_chain(&certs, ROOT_FPR, lookup, 1_700_000_001_000, None);
        }
        if let Ok(revs) = serde_json::from_value::<Vec<Revocation>>(val.clone()) {
            let _ = find_active_revocation(&revs, MEMBER_FPR, lookup, None);
            let _ = find_active_revocation(&revs, ROOT_FPR, lookup, None);
        }
        if let (Some(certs_val), Some(revs_val)) = (val.get("certs"), val.get("revocations")) {
            if let (Ok(certs), Ok(revs)) = (
                serde_json::from_value::<Vec<Cert>>(certs_val.clone()),
                serde_json::from_value::<Vec<Revocation>>(revs_val.clone()),
            ) {
                let rev_opts = FindRevocationOptions {
                    certs: Some(&certs),
                    trusted_roots: Some(&trusted_roots),
                    now_ms: 1_700_000_001_000,
                };
                let _ = find_active_revocation(&revs, MEMBER_FPR, lookup, Some(&rev_opts));
            }
        }
    }
    let text = String::from_utf8_lossy(data);
    let _ = inspect_key_material_structural(Some(&text));
    let _ = inspect_wipe_verifier(Some(&text));
    // Pass empty passphrase so structural/KDF-bound/JSON/base64 checks are fuzzed without
    // triggering up-to-256 MiB Argon2id slow-unit/OOM stalls in LibFuzzer.
    let _ = unprotect_keyring_detailed(&text, "");
});
