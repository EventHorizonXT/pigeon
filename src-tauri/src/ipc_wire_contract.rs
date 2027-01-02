//! Shared with ipcWireContract.test.ts. Rebuild intentionally with
//! PIGEON_WRITE_IPC_FIXTURE=1 cargo test --locked ipc_wire_contract
//! Samples exercise the actual serde types with deterministic, non-secret data.
use super::*;
use pigeon_core::{
    bundle::{self, BundleV2, Cert, Revocation},
    kdf::{PassphraseVerifyOutcome, WipeVerifierRecord},
    pgp::{self, PgpUnlockOutcome},
    pq_session::*,
    seal::{SealContext, SealV2},
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, to_value, Value};

fn request<T: DeserializeOwned + Serialize>(input: Value) -> Value {
    let parsed: T = serde_json::from_value(input.clone()).unwrap();
    let output = to_value(parsed).unwrap();
    // Catch ignored/renamed optional fields as well as missing required ones.
    assert_eq!(input, output, "{}", std::any::type_name::<T>());
    output
}

#[test]
fn ipc_wire_contract() {
    let fpr = "a".repeat(40);
    let public = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
    let pending = format!("{}sample", pgp::PENDING_KEY_HANDLE_PREFIX);
    let ed = pgp::encode_b64(&[1; 32]);
    let mldsa = pgp::encode_b64(&[2; 1952]);
    let kem = pgp::encode_b64(&[3; 1184]);
    let x = pgp::encode_b64(&[4; 32]);
    let meta = PqPublicMeta {
        pq_anchor: bundle::pq_identity_anchor(&ed, &mldsa),
        pq_fpr: bundle::pq_fingerprint(&ed, &mldsa, &kem, &x),
        gen: 1, ed_pk: ed, mldsa_pk: mldsa, kem_pk: kem, x_pk: x, created_at: 1,
        kem_created_at: 1, earliest_retiring_expiry_ms: 0, retiring_count: 0,
    };
    let create = PqCreateResult {
        pending_pq_handle: format!("{PENDING_PQ_HANDLE_PREFIX}sample"), meta: meta.clone(),
    };
    let pgp_init = NativeSessionInitResult {
        renderer_id: "renderer".into(), floor: 1, session_rev: 1, pq_session_rev: 1,
    };
    let verifier = serde_json::to_string(&WipeVerifierRecord {
        v: 1, alg: Some("PBKDF2-SHA256".into()), iters: Some(10000),
        m_kib: None, t: None, p: None,
        salt_b64: pgp::encode_b64(&[1; 16]), hash_b64: pgp::encode_b64(&[2; 32]),
    }).unwrap();
    let identity = request::<db::Identity>(json!({
        "name":"Alice", "email":"", "publicKey":public, "privateKey":pgp::STORED_KEY_SENTINEL,
        "fingerprint":fpr, "curve":"curve25519", "hasPassphrase":true, "pqKeys":STORED_PQ_SENTINEL,
        "revokedAt":null, "createdAt":1
    }));
    let sigs = json!({"ed":"AQ==", "pq":"Ag=="});
    let bundle = request::<BundleV2>(json!({
        "v":2, "pgp":public, "pgpFpr":fpr, "pgpSig":"AQ==", "gen":1, "edPk":meta.ed_pk,
        "mldsaPk":meta.mldsa_pk, "kemPk":meta.kem_pk, "xPk":meta.x_pk, "kemPrevPk":null,
        "xPrevPk":null, "pqFpr":meta.pq_fpr, "pqAnchor":meta.pq_anchor, "certs":[], "revocations":[], "sigs":sigs
    }));
    let ctx = request::<SealContext>(json!({"roomId":"room","msgId":"m","recipients":[fpr]}));
    let seal = request::<SealV2>(json!({
        "v":2, "fmt":"PSEAL2", "from":fpr, "rec":[{"fpr":fpr,"ex":"a","ct":"a","wk":"a","wn":"a"}],
        "alg":pigeon_core::seal::SealAlgorithms::default(), "nonce":"AQ==","ct":"AQ==","ctx":ctx,"sigs":sigs
    }));
    let pgp_types = json!({
        "NativeSessionInitResult":pgp_init,
        "NativeLockResult":NativeLockResult { floor:2, session_rev:3, pq_session_rev:3 },
        "GeneratedKey":pgp::GeneratedKey { public_key:public.into(), private_key:pending.clone(), fingerprint:fpr.clone() },
        "KeyInfo":pgp::KeyInfo { fingerprint:fpr.clone(), name:"Alice".into(), email:String::new(), key_id:"A".repeat(16) },
        "PgpUnlockOutcome<ImportedIdentity>":PgpUnlockOutcome::Ok { value:pgp::ImportedIdentity {
            public_key:public.into(), private_key:pending.clone(), fingerprint:fpr.clone(),
            name:"Alice".into(), email:String::new(), has_passphrase:true
        }},
        "PgpUnlockOutcome<StagedKeyInfo>":PgpUnlockOutcome::Ok { value:pgp::StagedKeyInfo {
            handle_id:"stage".into(), lock_gen:1, stage_seq:1, fingerprint:fpr.clone()
        }},
        "PgpUnlockOutcome<()>":PgpUnlockOutcome::Ok { value:() },
        "PgpUnlockOutcome<String>":PgpUnlockOutcome::Ok { value:pending.clone() },
        "CommitResult":pgp::CommitResult { fingerprint:fpr.clone(), session_rev:2 },
        "DecryptResult":pgp::DecryptResult { text:"hello".into(), signature_ok:true, signer_key_id:Some("A".repeat(16)) },
        "PassphraseVerifyOutcome":PassphraseVerifyOutcome::Match,
        "CurveId":pgp::CurveId::Curve25519,
    });
    let pq_types = json!({
        "PqCreateResult":create,
        "PqUnlockOutcome<PqCreateResult>":PqUnlockOutcome::Ok { value:create.clone() },
        "PqUnlockOutcome<()>":PqUnlockOutcome::Ok { value:() },
        "PqUnlockOutcome<PqStageResult>":PqUnlockOutcome::Ok { value:PqStageResult {
            handle_id:"pq_s_one".into(), meta:meta.clone(), lock_gen:1, stage_seq:1, was_legacy_plaintext:false
        }},
        "PqCommitResult":PqCommitResult { meta:meta.clone(), pq_session_rev:2 },
        "PqRotateStageResult":PqRotateStageResult {
            pending_pq_handle:create.pending_pq_handle.clone(), handle_id:"pq_s_two".into(),
            meta:PqPublicMeta { gen:2, ..meta.clone() }, lock_gen:1, stage_seq:2
        },
        "PqSessionStatus":PqSessionStore::new().session_status().unwrap(),
        "SealOpenWireResult":SealOpenWireResult {
            text:"hello".into(), ts:1, sig_ok:true, via_retiring_key:false, bundle_updated:false,
            sb_authentic:false, context_ok:true, ctx:serde_json::from_value(ctx.clone()).unwrap()
        },
        "LocalDecryptChunkWireResult":LocalDecryptChunkWireResult {
            plain_b64:"AQ==".into(), format:"pga2".into(), is_final:true, total_chunks:1
        },
        "LocalEncryptBatchItem":request::<LocalEncryptBatchItem>(json!({"plain":"hello","aadScope":"text"})),
        "LocalDecryptBatchItem":request::<LocalDecryptBatchItem>(json!({"stored":"AQ==","aadScope":"text","allowLegacyPlaintext":false})),
        "SignCertRequest":request::<SignCertRequest>(json!({
            "issuerFpr":fpr,"org":"org","subject":fpr,"subjectPq":meta.pq_anchor,"role":"member","days":1,"nowMs":1
        })),
        "BuildBundleRequest":request::<BuildBundleRequest>(json!({
            "pgpPublic":public,"pgpFpr":fpr,"pgpSig":"AQ==","gen":1,"certs":[],"revocations":[]
        })),
        "OpenSealWireOptions":request::<OpenSealWireOptions>(json!({
            "nowMs":1,"expectedFrom":fpr,"expectedRoomId":"room","expectedMsgId":"m","currentSenderBundleGen":1,"requireRecipients":true
        })),
        "SealContext":ctx, "SealV2":seal, "BundleV2":bundle,
        "SealRecipientWireInput":request::<SealRecipientWireInput>(json!({"fpr":fpr, "bundle":bundle})),
        "Cert":request::<Cert>(json!({
            "v":1, "org":"org", "subject":fpr, "subjectPq":meta.pq_anchor, "role":"member",
            "notBefore":1,"notAfter":2,"issuer":fpr,"sigs":sigs
        })),
        "Revocation":request::<Revocation>(json!({"v":1,"subject":fpr,"by":fpr,"at":1,"reason":"test","sigs":sigs})),
    });
    let db_types = json!({
        "Identity":identity,
        "IdentityGateStatus":IdentityGateStatus { exists:true, has_passphrase:true, workspace_epoch:"epoch".into() },
        "IdentityGuardResult":IdentityGuardResult { identity:serde_json::from_value(identity).unwrap(), workspace_epoch:"epoch".into() },
        "FailedUnlockResult":FailedUnlockResult { count:1, reached_limit:false, workspace_epoch:"epoch".into() },
        "SettingsGuardResult":SettingsGuardResult { workspace_epoch:"epoch".into() },
        "Contact":request::<db::Contact>(json!({"id":1,"name":"Alice","publicKey":public,"fingerprint":fpr,"verified":true,"createdAt":1})),
        "ContactDeleteResult":request::<db::ContactDeleteResult>(json!({"deleted":true,"reason":null})),
        "Group":request::<db::Group>(json!({"id":"g","name":"group","creator":fpr,"members":[fpr],"membershipUnverified":false,"createdAt":1})),
        "Message":request::<db::Message>(json!({
            "id":1,"contactId":1,"groupId":null,"direction":"in","body":"text","msgId":"m","blocks":["a"],
            "signatureOk":true,"status":"local","senderFpr":fpr,"channel":"room","endpointId":"ep-1","createdAt":1
        })),
        "MessageInsertResult":request::<db::MessageInsertResult>(json!({
            "message":{
                "id":1,"contactId":1,"groupId":null,"direction":"in","body":"text","msgId":"m","blocks":["a"],
                "signatureOk":true,"status":"local","senderFpr":fpr,"channel":"room","endpointId":"ep-1","createdAt":1
            },
            "inserted":true
        })),
        "MessageReplaceResult":request::<db::MessageReplaceResult>(json!({
            "replaced":true,
            "message":{
                "id":1,"contactId":1,"groupId":null,"direction":"out","body":"text","msgId":"m","blocks":["a"],
                "signatureOk":true,"status":"sending","senderFpr":fpr,"channel":"room","endpointId":"ep-1","createdAt":1
            },
            "reason":null
        })),
        "MessageStatusUpdateResult":request::<db::MessageStatusUpdateResult>(json!({
            "updated":true,
            "currentStatus":"sent",
            "reason":null
        })),
        "MessageDeleteResult":request::<db::MessageDeleteResult>(json!({
            "deleted":true,
            "reason":null
        })),
        "MessagePageResult":request::<db::MessagePageResult>(json!({
            "items":[{
                "id":1,"contactId":1,"groupId":null,"direction":"in","body":"text","msgId":"m","blocks":["a"],
                "signatureOk":true,"status":"local","senderFpr":fpr,"channel":"room","endpointId":"ep-1","createdAt":1
            }],
            "nextAfterId":null,
            "hasMore":false,
            "maxId":1,
            "workspaceEpoch":"epoch"
        })),
        "PartialMessage":request::<PartialMessage>(json!({"msgId":"m","total":1,"received":"{}","contextContactId":1,"createdAt":1})),
        "PersistedFileTransfer":request::<PersistedFileTransfer>(json!({
            "storageId":"s","fileId":"f","senderFpr":fpr,"direction":"in","contactId":1,"groupId":null,
            "status":"ready","verified":true,"payload":"text","updatedAt":1
        })),
        "SettingEntry":request::<SettingEntry>(json!({"key":"test","value":"ok"})),
        "ReplacementContactInput":request::<ReplacementContactInput>(json!({
            "name":"Alice","publicKey":public,"fingerprint":fpr,"verified":true,"createdAt":1,
            "messages":[{"direction":"in","body":"text","msgId":"m","blocks":["a"],"signatureOk":true,
            "status":"local","senderFpr":fpr,"createdAt":1}]
        })),
        "AttachmentVerifiedMeta":request::<AttachmentVerifiedMeta>(json!({"format":"pga2","plainSize":1,"sha256":"a","totalChunks":1})),
        "AttachmentInfo":AttachmentInfo { exists:false, size:0, verified:false, legacy:false, format:None, plain_size:None, sha256:None, total_chunks:None },
        "AttachmentChunkResult":AttachmentChunkResult { data_b64:"AQ==".into(), total_size:1, eof:true },
    });
    let profile_summary = profiles::ProfileSummary {
        id: "default".into(),
        label: "默认身份".into(),
        fingerprint_prefix: Some("aabbccdd11223344".into()),
        created_at: 1,
        last_used_at: 2,
    };
    let profile_types = json!({
        "ProfileSummary": profile_summary,
        "ProfileRegistrySnapshot": profiles::ProfileRegistrySnapshot {
            active_profile_id: "default".into(),
            profiles: vec![profile_summary.clone()],
        },
        "ProfileSwitchResult": profiles::ProfileSwitchResult {
            active_profile_id: "default".into(),
            profiles: vec![profile_summary.clone()],
            lock_gen: 2,
        },
        "ProfileDeleteResult": profiles::ProfileDeleteResult {
            active_profile_id: "default".into(),
            profiles: vec![profile_summary],
            lock_gen: 2,
        },
        "SecurityPosture": mem_hardening::SecurityPosture {
            ram_encrypted_custody: true,
            kdf_default: "ARGON2ID".into(),
            core_dump_disabled: true,
            dumpable_disabled: false,
            debugger_attach_blocked: false,
            mlock_supported: true,
            backup_excluded: true,
            keystore_backend: "macos_keychain".into(),
        },
    });
    let mut types = json!({"String":"AQ==","u64":1u64,"usize":1usize,"bool":true,"()":(),
        "PlatformInfo":PlatformInfo { os:"android", arch:"aarch64" },
        "UpdateDownloadResult":updater::UpdateDownloadResult {
            path:"/tmp/updates/Pigeon_v26.12.27_test.dmg".into(),
            sha256:"a".repeat(64),
            size:1024,
            route:"gh-proxy.com".into(),
            verified:true,
        }});
    for group in [pgp_types, pq_types, db_types, profile_types] {
        types.as_object_mut().unwrap().extend(group.as_object().unwrap().clone());
    }
    let actual = json!({
        "types":types,
        "commands":{
            "core_create_wipe_verifier":verifier,
            "core_create_primary_passphrase_verifier":verifier,
            "core_pgp_binary_private_key_to_armored":pending,
            "core_pgp_binary_public_key_to_armored":public,
            "core_pgp_peek_signer_key_id":Some("A".repeat(16)),
            "core_pgp_safety_number_v1":pgp::safety_number_v1(&fpr,&fpr),
            "core_pgp_export_protected_private_key":PgpUnlockOutcome::Ok { value:"-----BEGIN PGP PRIVATE KEY BLOCK-----".to_string() },
            "core_pq_export_protected_keyring":json!({"v":2,"kdf":"ARGON2ID","enc":bundle::KEYRING_ENC_ALG_V2,"mKiB":32768,"t":3,"p":1,"salt":"AQ==","nonce":"AQ==","ct":"AQ=="}).to_string(),
        },
        "errors":{
            "pgp":PgpUnlockOutcome::<()>::PassphraseMismatch { reason:"incorrect".into() },
            "pq":PqUnlockOutcome::<()>::Corrupted { reason:"invalid".into() },
            "verifier":PassphraseVerifyOutcome::Corrupted { reason:"invalid".into() }
        }
    });
    let platform = core_get_platform_info();
    assert_eq!(to_value(platform).unwrap(), json!({"os":std::env::consts::OS,"arch":std::env::consts::ARCH}));
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/ipc_wire_contract.json");
    if std::env::var("PIGEON_WRITE_IPC_FIXTURE").as_deref() == Ok("1") {
        std::fs::write(&path, format!("{}\n", serde_json::to_string_pretty(&actual).unwrap())).unwrap();
    }
    let expected: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(actual, expected);
}
