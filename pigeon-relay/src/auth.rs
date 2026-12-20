// 认证：委托 pigeon-core 验证客户端的 PGP 公钥与分离签名（强制单块严格帧、防私钥混入、吊销与过期校验，R2-P1-07）
use std::time::{SystemTime, UNIX_EPOCH};

/// 解析 ASCII Armor 公钥，返回 (归一化指纹, 规范化 armor)
pub fn parse_public_key(armored: &str) -> Result<(String, String), String> {
    let info = pigeon_core::pgp::inspect_public_key(armored)
        .map_err(|e| format!("无法解析公钥: {e}"))?;
    Ok((info.fingerprint, armored.trim().to_string()))
}

/// 校验存储公钥在当前时间点仍然有效（严格单块帧、未吊销、未过期且存在可用签名密钥，F-02），返回归一化指纹
pub fn validate_public_key_active(armored_public_key: &str) -> Result<String, String> {
    pigeon_core::pgp::validate_public_key_active(armored_public_key)
        .map(|info| info.fingerprint)
        .map_err(|e| format!("公钥已吊销、过期或无效: {e}"))
}

/// 验证分离签名（sig 为二进制 OpenPGP 签名包的字节），强制证书吊销、过期与签名用途校验
pub fn verify_detached(armored_public_key: &str, sig_bytes: &[u8], data: &[u8]) -> Result<(), String> {
    let now_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    if pigeon_core::pgp::verify_detached_bytes_at(data, sig_bytes, armored_public_key, now_unix_secs)
    {
        Ok(())
    } else {
        Err("签名验证失败或公钥已吊销/过期".to_string())
    }
}

/// 认证挑战的待签名字节
pub fn auth_payload(kind: &str, fpr: &str, nonce: &str) -> Vec<u8> {
    format!("{kind}:{fpr}:{nonce}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use serde::Deserialize;

    // fixtures.json 由 tests/fixtures/gen-fixtures.mjs 用 openpgp.js 生成（真实 v6 Ed25519 密钥）
    #[derive(Deserialize)]
    struct Fixtures {
        fingerprint: String,
        public_key: String,
        nonce: String,
        register_sig_b64: String,
        auth_sig_b64: String,
    }

    fn fixtures() -> Fixtures {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let raw = std::fs::read_to_string(format!("{dir}/fixtures.json"))
            .expect("fixtures.json missing — run tests/fixtures/gen-fixtures.mjs");
        serde_json::from_str(&raw).expect("bad fixtures.json")
    }

    fn sig(fix: &Fixtures, field: &str) -> Vec<u8> {
        let b64 = match field {
            "register" => &fix.register_sig_b64,
            _ => &fix.auth_sig_b64,
        };
        base64::engine::general_purpose::STANDARD.decode(b64.trim()).expect("bad sig b64")
    }

    #[test]
    fn parse_and_fingerprint() {
        let fix = fixtures();
        let (fpr, _) = parse_public_key(&fix.public_key).unwrap();
        assert_eq!(fpr, fix.fingerprint.to_lowercase());
        // openpgp.js 默认生成 v4 密钥（40 hex）；v6 为 64 hex
        assert_eq!(fpr.len(), 40);
    }

    #[test]
    fn verify_register_and_auth_signatures() {
        let fix = fixtures();
        let (fpr, pub_key) = parse_public_key(&fix.public_key).unwrap();

        let data = auth_payload("pigeon-register", &fpr, &fix.nonce);
        verify_detached(&pub_key, &sig(&fix, "register"), &data).unwrap();

        let data = auth_payload("pigeon-auth", &fpr, &fix.nonce);
        verify_detached(&pub_key, &sig(&fix, "auth"), &data).unwrap();
    }

    #[test]
    fn tampered_data_fails() {
        let fix = fixtures();
        let (fpr, pub_key) = parse_public_key(&fix.public_key).unwrap();
        let data = auth_payload("pigeon-auth", &fpr, "wrong-nonce");
        assert!(verify_detached(&pub_key, &sig(&fix, "auth"), &data).is_err());
    }

    #[derive(Deserialize)]
    struct LifecycleFixtures {
        nonce: String,
        v6: V6Fix,
        revoked_primary: RevokedPrimaryFix,
        expired_primary: ExpiredPrimaryFix,
        revoked_signing_subkey: SubkeyFix,
        non_signing_subkey: NonSignSubkeyFix,
    }

    #[derive(Deserialize)]
    struct V6Fix {
        fingerprint: String,
        public_key: String,
        private_key: String,
    }

    #[derive(Deserialize)]
    struct RevokedPrimaryFix {
        fingerprint: String,
        public_key: String,
        unrevoked_public_key: String,
        private_key: String,
    }

    #[derive(Deserialize)]
    struct ExpiredPrimaryFix {
        fingerprint: String,
        public_key: String,
        private_key: String,
        backdated_auth_sig_b64: String,
    }

    #[derive(Deserialize)]
    struct SubkeyFix {
        fingerprint: String,
        unrevoked_public_key: String,
        public_key: String,
        auth_sig_b64: String,
    }

    #[derive(Deserialize)]
    struct NonSignSubkeyFix {
        fingerprint: String,
        valid_signing_public_key: String,
        public_key: String,
        auth_sig_b64: String,
    }

    fn lifecycle_fixtures() -> LifecycleFixtures {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let raw = std::fs::read_to_string(format!("{dir}/pgp_lifecycle_vectors.json"))
            .expect("pgp_lifecycle_vectors.json missing");
        serde_json::from_str(&raw).expect("bad pgp_lifecycle_vectors.json")
    }

    fn decode_b64_bytes(s: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(s.trim())
            .expect("valid base64")
    }

    fn dearmor_raw(armored: &str) -> Vec<u8> {
        let mut in_body = false;
        let mut b64 = String::new();
        for raw_line in armored.lines() {
            let line = raw_line.trim();
            if line.starts_with("-----BEGIN ") {
                continue;
            }
            if line.starts_with("-----END ") {
                break;
            }
            if !in_body {
                if line.is_empty() {
                    in_body = true;
                }
                continue;
            }
            if line.starts_with('=') {
                break;
            }
            b64.push_str(line);
        }
        decode_b64_bytes(&b64)
    }

    fn armor_public_with_crc(bytes: &[u8], corrupt_crc: bool) -> String {
        let mut crc: u32 = 0x00b7_04ce;
        for &b in bytes {
            crc ^= u32::from(b) << 16;
            for _ in 0..8 {
                crc <<= 1;
                if (crc & 0x0100_0000) != 0 {
                    crc ^= 0x0186_4cfb;
                }
            }
        }
        crc &= 0x00ff_ffff;
        let mut crc_b64 = base64::engine::general_purpose::STANDARD.encode([
            ((crc >> 16) & 0xff) as u8,
            ((crc >> 8) & 0xff) as u8,
            (crc & 0xff) as u8,
        ]);
        if corrupt_crc {
            let first = if crc_b64.starts_with('A') { 'B' } else { 'A' };
            crc_b64.replace_range(0..1, &first.to_string());
        }
        let body = base64::engine::general_purpose::STANDARD.encode(bytes);
        format!(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{body}\n={crc_b64}\n-----END PGP PUBLIC KEY BLOCK-----\n"
        )
    }

    #[test]
    fn r2_p1_07_lifecycle_v6_revocation_expiration_flags_and_strict_framing() {
        let lf = lifecycle_fixtures();

        // 1) Valid RFC 9580 v6 key (64-hex) parses and verifies live signature
        let (v6_fpr, v6_pub) = parse_public_key(&lf.v6.public_key).unwrap();
        assert_eq!(v6_fpr, lf.v6.fingerprint);
        assert_eq!(v6_fpr.len(), 64);
        let v6_payload = auth_payload("pigeon-register", &v6_fpr, &lf.nonce);
        let v6_sig_b64 = pigeon_core::pgp::sign_detached_with_private_key_b64(
            &v6_payload,
            &lf.v6.private_key,
            "",
        )
        .unwrap();
        verify_detached(&v6_pub, &decode_b64_bytes(&v6_sig_b64), &v6_payload).unwrap();

        // 2) Revoked primary key: unrevoked passes control, revoked MUST fail
        let rev_payload = auth_payload("pigeon-auth", &lf.revoked_primary.fingerprint, &lf.nonce);
        let rev_sig_b64 = pigeon_core::pgp::sign_detached_with_private_key_b64(
            &rev_payload,
            &lf.revoked_primary.private_key,
            "",
        )
        .unwrap();
        let rev_sig = decode_b64_bytes(&rev_sig_b64);
        verify_detached(
            &lf.revoked_primary.unrevoked_public_key,
            &rev_sig,
            &rev_payload,
        )
        .unwrap();
        assert!(verify_detached(&lf.revoked_primary.public_key, &rev_sig, &rev_payload).is_err());

        // 3) Expired primary key: both live signature and backdated signature MUST fail
        let exp_payload = auth_payload("pigeon-auth", &lf.expired_primary.fingerprint, &lf.nonce);
        let exp_live_sig_b64 = pigeon_core::pgp::sign_detached_with_private_key_b64(
            &exp_payload,
            &lf.expired_primary.private_key,
            "",
        )
        .unwrap();
        assert!(
            verify_detached(
                &lf.expired_primary.public_key,
                &decode_b64_bytes(&exp_live_sig_b64),
                &exp_payload,
            )
            .is_err()
        );
        assert!(
            verify_detached(
                &lf.expired_primary.public_key,
                &decode_b64_bytes(&lf.expired_primary.backdated_auth_sig_b64),
                &exp_payload,
            )
            .is_err()
        );

        // 4) Revoked signing subkey: unrevoked control passes, revoked subkey MUST fail
        let sub_rev_payload =
            auth_payload("pigeon-auth", &lf.revoked_signing_subkey.fingerprint, &lf.nonce);
        let sub_rev_sig = decode_b64_bytes(&lf.revoked_signing_subkey.auth_sig_b64);
        verify_detached(
            &lf.revoked_signing_subkey.unrevoked_public_key,
            &sub_rev_sig,
            &sub_rev_payload,
        )
        .unwrap();
        assert!(
            verify_detached(
                &lf.revoked_signing_subkey.public_key,
                &sub_rev_sig,
                &sub_rev_payload,
            )
            .is_err()
        );

        // 5) Non-signing subkey (KeyFlags = authenticate only): valid signing control passes, non-signing MUST fail
        let non_sign_payload =
            auth_payload("pigeon-auth", &lf.non_signing_subkey.fingerprint, &lf.nonce);
        let non_sign_sig = decode_b64_bytes(&lf.non_signing_subkey.auth_sig_b64);
        verify_detached(
            &lf.non_signing_subkey.valid_signing_public_key,
            &non_sign_sig,
            &non_sign_payload,
        )
        .unwrap();
        assert!(
            verify_detached(
                &lf.non_signing_subkey.public_key,
                &non_sign_sig,
                &non_sign_payload,
            )
            .is_err()
        );

        // 6) Private key, mixed public||private, doubled public||public, bad CRC-24, reserved Tag-0 MUST fail
        let gen = pigeon_core::pgp::generate_identity(
            "Check",
            "c@relay.test",
            None,
            pigeon_core::pgp::CurveId::P256,
        )
        .unwrap();
        let pub_raw = dearmor_raw(&gen.public_key);
        let priv_raw = dearmor_raw(&gen.private_key);
        assert!(parse_public_key(&gen.private_key).is_err());
        let mixed_pub_priv = armor_public_with_crc(&[pub_raw.as_slice(), priv_raw.as_slice()].concat(), false);
        assert!(parse_public_key(&mixed_pub_priv).is_err());
        let doubled_pub = armor_public_with_crc(&[pub_raw.as_slice(), pub_raw.as_slice()].concat(), false);
        assert!(parse_public_key(&doubled_pub).is_err());
        let bad_crc = armor_public_with_crc(&pub_raw, true);
        assert!(parse_public_key(&bad_crc).is_err());
        let with_tag0 = armor_public_with_crc(&[pub_raw.as_slice(), &[0xC0u8, 0x00][..]].concat(), false);
        assert!(parse_public_key(&with_tag0).is_err());

        // 7) F-02: validate_public_key_active enforces revocation, expiration, and active signing capability
        validate_public_key_active(&v6_pub).unwrap();
        validate_public_key_active(&lf.revoked_primary.unrevoked_public_key).unwrap();
        assert!(validate_public_key_active(&lf.revoked_primary.public_key).is_err());
        assert!(validate_public_key_active(&lf.expired_primary.public_key).is_err());
        assert!(validate_public_key_active(&gen.private_key).is_err());
        assert!(validate_public_key_active(&mixed_pub_priv).is_err());
    }
}
