// 认证：用 rPGP 验证客户端的 PGP 分离签名，并从公钥派生指纹（指纹永不信任客户端自报）
use pgp::composed::{Deserializable, SignedPublicKey, StandaloneSignature};
use pgp::types::PublicKeyTrait;
use std::io::Cursor;

/// 解析 ASCII Armor 公钥，返回 (归一化指纹, 规范化 armor)
pub fn parse_public_key(armored: &str) -> Result<(String, String), String> {
    let (key, _headers) =
        SignedPublicKey::from_armor_single(Cursor::new(armored.trim().as_bytes()))
            .map_err(|e| format!("无法解析公钥: {e}"))?;
    // v4 = 40 hex，v6 (RFC 9580) = 64 hex
    let fpr = hex::encode(key.fingerprint().as_bytes()).to_lowercase();
    if fpr.len() != 40 && fpr.len() != 64 {
        return Err(format!("指纹长度异常: {fpr}"));
    }
    Ok((fpr, armored.trim().to_string()))
}

/// 验证分离签名（sig 为二进制 OpenPGP 签名包的字节）
pub fn verify_detached(armored_public_key: &str, sig_bytes: &[u8], data: &[u8]) -> Result<(), String> {
    let (key, _) =
        SignedPublicKey::from_armor_single(Cursor::new(armored_public_key.trim().as_bytes()))
            .map_err(|e| format!("无法解析公钥: {e}"))?;
    let sig = StandaloneSignature::from_bytes(Cursor::new(sig_bytes))
        .map_err(|e| format!("无法解析签名: {e}"))?;
    sig.verify(&key, data).map_err(|e| format!("签名验证失败: {e}"))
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
}
