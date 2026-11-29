// Regenerates the perpetual license JWT embedded in
// enterprise/coderd/license/fork.go from the fork's fixed signing seed. It
// prints the JWT to paste into fork.go and rewrites the raw 32-byte public
// key in enterprise/coderd/license/keys/fork-premium. Because the seed is
// fixed, running it is idempotent.
//
// Usage: node enterprise/coderd/license/keys/generate.mjs
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const keysDir = path.dirname(fileURLToPath(import.meta.url));
const keyID = "fork-premium";

// The fork's ed25519 signing seed (base64, 32 bytes). It is not a secret: it
// only mints this fork's built-in license.
const seed = Buffer.from("keLm5JuhxfXKlIDDZk+JIGtlhWjVcQ25FCvcX6W6We8=", "base64");

// Ed25519 PKCS#8 private keys are a fixed 16-byte prefix plus the 32-byte
// seed.
const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
const privateKey = crypto.createPrivateKey({
  key: Buffer.concat([pkcs8Prefix, seed]),
  format: "der",
  type: "pkcs8",
});
const publicKey = crypto.createPublicKey(privateKey);

// Raw 32-byte ed25519 public key, matching the format of keys/2022-08-12.
const rawPublicKey = publicKey.export({ type: "spki", format: "der" }).subarray(-32);

const b64url = (buf) => Buffer.from(buf).toString("base64url");
const encode = (obj) => b64url(JSON.stringify(obj));

// issuedAt decides which license wins for usage-period features: the later
// date outranks earlier licenses, so it must be later than the grandfathered
// Premium defaults that grant zero agent runtime hours.
const issuedAt = Math.floor(Date.UTC(2026, 10, 1) / 1000);
// notBefore stays well in the past so a skewed deployment clock does not
// treat the built-in license as not valid yet.
const notBefore = Math.floor(Date.UTC(2026, 0, 1) / 1000);
const expiresAt = Math.floor(Date.UTC(2100, 0, 1) / 1000);

const header = { alg: "EdDSA", typ: "JWT", kid: keyID };
const payload = {
  iss: "coder-fork",
  sub: "fork-premium",
  iat: issuedAt,
  nbf: notBefore,
  exp: expiresAt,
  license_expires: expiresAt,
  account_type: "sales",
  account_id: "fork",
  version: 3,
  feature_set: "premium",
  features: {
    user_limit: 1000000,
    ai_governance_user_limit: 1000000,
    managed_agent_limit: 1000000,
    // -1 is the reserved "unlimited Coder Agent runtime hours" allocation,
    // which also removes the concurrent-agent cap.
    agent_runtime_hours_allocation: -1,
  },
  addons: ["ai_governance"],
  trial: false,
  publish_usage_data: false,
  require_telemetry: false,
};

const signingInput = `${encode(header)}.${encode(payload)}`;
const signature = crypto.sign(null, Buffer.from(signingInput), privateKey);
const jwt = `${signingInput}.${b64url(signature)}`;

if (!crypto.verify(null, Buffer.from(signingInput), publicKey, signature)) {
  throw new Error("signature verification failed");
}

fs.writeFileSync(path.join(keysDir, keyID), rawPublicKey);

console.log("key id:", keyID);
console.log("public key (base64):", rawPublicKey.toString("base64"));
console.log("private seed (base64):", seed.toString("base64"));
console.log("jwt:", jwt);
console.log("uuid:", "c12d6aa5-f5f1-4c71-8cc2-718d1bd6f2ed");
