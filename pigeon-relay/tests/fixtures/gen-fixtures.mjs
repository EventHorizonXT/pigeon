// 生成 auth.rs 单测所需的固定签名 fixtures：
// 真实 openpgp.js v6 Ed25519 密钥 + 对固定 nonce 的 register/auth 分离签名
import * as openpgp from "openpgp";
import { writeFileSync, mkdirSync } from "node:fs";

const NONCE = "fixed-test-nonce-0001";

const { privateKey, publicKey } = await openpgp.generateKey({
  type: "curve25519",
  userIDs: [{ name: "Relay Fixture", email: "fixture@pigeon.test" }],
});
const fpr = (await openpgp.readKey({ armoredKey: publicKey })).getFingerprint();

async function sign(kind) {
  const data = new TextEncoder().encode(`${kind}:${fpr}:${NONCE}`);
  const message = await openpgp.createMessage({ binary: data });
  const key = await openpgp.readPrivateKey({ armoredKey: privateKey });
  const sig = await openpgp.sign({ message, signingKeys: key, detached: true, format: "binary" });
  return Buffer.from(sig).toString("base64");
}

mkdirSync(new URL("./", import.meta.url).pathname, { recursive: true });
const out = {
  fingerprint: fpr,
  public_key: publicKey,
  nonce: NONCE,
  register_sig_b64: await sign("pigeon-register"),
  auth_sig_b64: await sign("pigeon-auth"),
};
writeFileSync(new URL("./fixtures.json", import.meta.url), JSON.stringify(out, null, 2));
console.log("fixtures written, fingerprint:", fpr);
